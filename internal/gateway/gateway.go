// Package gateway lets a web browser read cmpute sites. It is an HTTP handler for the loopback
// interface that gives every site a host name, and so an origin, of its own:
//
//	http://<address>.localhost:<port>/  when the browser talks to the gateway directly
//	http://<address>.cmpute/            when the gateway is the browser's HTTP proxy
//
// The names without an address, localhost:<port> and cmpute, are the program's own page, which
// the gateway hands to the handler it was given for it (see package window).
//
// Pages come from anonymous publishers and are treated as hostile. Every response forbids
// scripts, forms, plugins and automatic redirects, and lets a page load only files of its own
// site, so a page cannot make the browser contact anything, inside cmpute or outside. As a proxy
// the gateway also refuses every address that is not a cmpute site; a browser that has no other
// way out (see package browse) cannot leave the network even when its user follows a link.
package gateway

import (
	"context"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/SaibotiX/cmpute/internal/node"
	"github.com/SaibotiX/cmpute/internal/site"
)

const (
	// freshFor is how long an opened site is served before the network is asked for a newer
	// version.
	freshFor = 30 * time.Second

	// openTimeout bounds finding a site, independently of the request that triggered it.
	openTimeout = 2 * time.Minute

	// maxOpen bounds the sites kept open.
	maxOpen = 64

	// policy confines a page: no scripts, forms, plugins, pop-ups or automatic redirects, and
	// nothing loaded from anywhere but the page's own site.
	policy = "sandbox allow-same-origin allow-downloads; default-src 'self' data:; " +
		"style-src 'self' 'unsafe-inline' data:; script-src 'none'; object-src 'none'; " +
		"base-uri 'self'; form-action 'none'; frame-ancestors 'self'"
)

// ownPolicy is for cmpute's own pages, which need inline style and forms. A form may lead to the
// page itself and to sites: the address form is answered with a redirect to one, and browsers hold
// the redirect to the rule of the form. suffix is what follows an address in this browser's URLs.
func ownPolicy(suffix string) string {
	sites := ""
	if suffix != "" {
		sites = " http://*" + suffix
	}
	return "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'" + sites + "; frame-ancestors 'none'"
}

// A Site is one version of a site, open for reading.
type Site interface {
	Size(name string) (int64, bool)
	ReadAt(ctx context.Context, name string, p []byte, off int64) (int, error)
}

// An Open finds the newest version of a site.
type Open func(ctx context.Context, address site.Address) (Site, error)

// A Gateway is an http.Handler.
type Gateway struct {
	open Open
	now  func() time.Time
	home http.Handler // the program's own page

	mu    sync.Mutex
	sites map[site.Address]*opened
}

// An opened is a site being opened or open; ready is closed once site and err are set.
type opened struct {
	ready chan struct{}
	site  Site
	err   error
	at    time.Time
}

// New returns a gateway that reads sites with open and serves the program's own page with home.
func New(open Open, now func() time.Time, home http.Handler) *Gateway {
	return &Gateway{open: open, now: now, home: home, sites: map[site.Address]*opened{}}
}

// A target is what a request's host name stands for.
type target struct {
	home   bool   // the gateway's own page
	label  string // otherwise: the first label of the host, which should be a site address
	suffix string // what follows an address in this browser's URLs: ".localhost:26781" or ".cmpute"
}

// resolve decides what a host name stands for. own is the port the gateway listens on: a local
// name means the gateway only with that port, because a browser using the gateway as its proxy
// also asks it for whatever else runs on the machine. Hosts that are neither the gateway nor a
// site are refused, which also defeats pages of the ordinary web that point their own name at
// 127.0.0.1.
func resolve(host, own string) (target, bool) {
	name, port := strings.ToLower(host), ""
	if h, p, err := net.SplitHostPort(name); err == nil {
		name, port = h, p
	}
	if label, ok := strings.CutSuffix(name, ".cmpute"); ok && !strings.Contains(label, ".") && port == "" {
		return target{label: label, suffix: ".cmpute"}, true
	}
	if name == "cmpute" && port == "" {
		return target{home: true, suffix: ".cmpute"}, true
	}
	if port != own {
		return target{}, false
	}
	switch name {
	case "localhost", "127.0.0.1", "::1":
		return target{home: true, suffix: ".localhost:" + port}, true
	}
	if label, ok := strings.CutSuffix(name, ".localhost"); ok && !strings.Contains(label, ".") {
		return target{label: label, suffix: ".localhost:" + port}, true
	}
	return target{}, false
}

// foreign reports whether a request was caused by a page of another site, other than by a user
// following a link there. Browsers say so themselves; refusing such requests keeps one site from
// probing or embedding another and so from learning what its visitor has open.
func foreign(r *http.Request) bool {
	switch r.Header.Get("Sec-Fetch-Site") {
	case "", "same-origin", "none":
		return false
	}
	return r.Header.Get("Sec-Fetch-Mode") != "navigate" || r.Header.Get("Sec-Fetch-Dest") != "document"
}

func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	header := w.Header()
	header.Set("Referrer-Policy", "no-referrer")
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("X-DNS-Prefetch-Control", "off")
	header.Set("Cross-Origin-Resource-Policy", "same-origin")
	header.Set("Cross-Origin-Opener-Policy", "same-origin")
	header.Set("Cache-Control", "no-store") // what is read stays out of the browser's disk cache
	header.Set("Content-Security-Policy", ownPolicy(""))

	own := ""
	if listening, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
		_, own, _ = net.SplitHostPort(listening.String())
	}
	to, ok := resolve(r.Host, own)
	switch {
	case r.Method == http.MethodConnect || !ok:
		Notice(w, http.StatusForbidden, "Outside cmpute",
			"This browser is confined to cmpute, and the address you asked for is not a cmpute "+
				"site. Sites in cmpute have addresses of 56 letters and digits and are opened "+
				"with http://, never https://.")
	case foreign(r):
		Notice(w, http.StatusForbidden, "Blocked",
			"A page tried to load something from another site. Pages in cmpute may only use "+
				"their own files.")
	case to.home && r.URL.Path != "/go":
		header.Set("Content-Security-Policy", ownPolicy(to.suffix))
		g.home.ServeHTTP(w, r) // which decides itself what may be asked of it, and how
	case r.Method != http.MethodGet && r.Method != http.MethodHead:
		header.Set("Allow", "GET, HEAD")
		Notice(w, http.StatusMethodNotAllowed, "Not possible", "Sites in cmpute can only be read.")
	case to.home:
		g.lead(w, r, to)
	default:
		g.serveSite(w, r, to)
	}
}

// lead answers the address form of the program's own page: it sends the browser to the site
// under the kind of name this browser uses. It takes a bare address as well as a pasted URL of
// either form.
func (g *Gateway) lead(w http.ResponseWriter, r *http.Request, to target) {
	text := strings.TrimSpace(r.URL.Query().Get("address"))
	text = strings.TrimPrefix(strings.ToLower(text), "http://")
	text, _, _ = strings.Cut(text, "/")
	text, _, _ = strings.Cut(text, ".")
	address, err := site.ParseAddress(text)
	if err != nil {
		Notice(w, http.StatusBadRequest, "Not an address", sentence(err))
		return
	}
	http.Redirect(w, r, "http://"+address.String()+to.suffix+"/", http.StatusSeeOther)
}

func (g *Gateway) serveSite(w http.ResponseWriter, r *http.Request, to target) {
	address, err := site.ParseAddress(to.label)
	if err != nil {
		Notice(w, http.StatusBadRequest, "Not an address", sentence(err))
		return
	}
	s, err := g.site(r.Context(), address)
	switch {
	case errors.Is(err, node.ErrNotFound):
		Notice(w, http.StatusNotFound, "Site not found",
			"The network holds no site with this address. It may not be published yet, or "+
				"nobody has kept it alive.")
		return
	case errors.Is(err, node.ErrBusy):
		Notice(w, http.StatusServiceUnavailable, "Busy",
			"The contributors this request needs give what their owners' computers can spare, "+
				"and right now that is used up. Try again in a moment.")
		return
	case errors.Is(err, node.ErrFewRelays):
		Notice(w, http.StatusServiceUnavailable, "Not connected yet",
			"This node knows too few contributors to hide your request among them. It keeps "+
				"looking; try again in a moment.")
		return
	case err != nil:
		Notice(w, http.StatusBadGateway, "The site could not be loaded", sentence(err))
		return
	}

	name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	if name == "" || strings.HasSuffix(r.URL.Path, "/") {
		name = path.Join(name, "index.html")
	}
	size, ok := s.Size(name)
	if !ok {
		if _, directory := s.Size(path.Join(name, "index.html")); directory {
			http.Redirect(w, r, "/"+name+"/", http.StatusMovedPermanently)
			return
		}
		Notice(w, http.StatusNotFound, "Page not found", "This site has no page at this address.")
		return
	}
	w.Header().Set("Content-Security-Policy", policy)
	w.Header().Set("Content-Type", contentType(name))
	http.ServeContent(w, r, "", time.Time{}, &file{ctx: r.Context(), site: s, name: name, size: size})
}

// site returns the open site for an address, opening it when it is not open or no longer fresh.
// Requests that arrive while a site is being opened wait for the same attempt.
func (g *Gateway) site(ctx context.Context, address site.Address) (Site, error) {
	g.mu.Lock()
	o := g.sites[address]
	settled := false
	if o != nil {
		select {
		case <-o.ready:
			settled = true
		default:
		}
	}
	loading := o == nil || (settled && (o.err != nil || g.now().Sub(o.at) >= freshFor))
	if loading {
		if len(g.sites) >= maxOpen {
			clear(g.sites)
		}
		o = &opened{ready: make(chan struct{})}
		g.sites[address] = o
	}
	g.mu.Unlock()

	if loading {
		// The first request for a site must not take the others down with it when its browser
		// tab is closed, so opening does not hang on that request.
		bounded, cancel := context.WithTimeout(context.WithoutCancel(ctx), openTimeout)
		o.site, o.err = g.open(bounded, address)
		cancel()
		o.at = g.now()
		close(o.ready)
	}
	select {
	case <-o.ready:
		return o.site, o.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// file adapts a file of a site to what http.ServeContent reads from.
type file struct {
	ctx    context.Context
	site   Site
	name   string
	size   int64
	offset int64
}

func (f *file) Read(p []byte) (int, error) {
	if f.offset >= f.size {
		return 0, io.EOF
	}
	n, err := f.site.ReadAt(f.ctx, f.name, p, f.offset)
	f.offset += int64(n)
	if n > 0 && errors.Is(err, io.EOF) {
		err = nil // the end is reported by the next call
	}
	return n, err
}

func (f *file) Seek(offset int64, whence int) (int64, error) {
	switch whence {
	case io.SeekCurrent:
		offset += f.offset
	case io.SeekEnd:
		offset += f.size
	}
	if offset < 0 {
		return 0, errors.New("gateway: seek before the start of a file")
	}
	f.offset = offset
	return offset, nil
}

// contentTypes maps file extensions to media types. The table is the gateway's own so that every
// machine serves a site the same way; anything unknown is offered as a download.
var contentTypes = map[string]string{
	".html": "text/html; charset=utf-8", ".htm": "text/html; charset=utf-8",
	".css": "text/css; charset=utf-8", ".txt": "text/plain; charset=utf-8",
	".md": "text/plain; charset=utf-8", ".csv": "text/csv; charset=utf-8",
	".json": "application/json", ".xml": "application/xml", ".pdf": "application/pdf",
	".zip": "application/zip", ".epub": "application/epub+zip",
	".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".gif": "image/gif",
	".webp": "image/webp", ".avif": "image/avif", ".svg": "image/svg+xml", ".ico": "image/x-icon",
	".mp4": "video/mp4", ".webm": "video/webm", ".mp3": "audio/mpeg", ".ogg": "audio/ogg",
	".opus": "audio/ogg", ".wav": "audio/wav", ".flac": "audio/flac",
	".woff": "font/woff", ".woff2": "font/woff2", ".ttf": "font/ttf", ".otf": "font/otf",
}

func contentType(name string) string {
	if known, ok := contentTypes[strings.ToLower(path.Ext(name))]; ok {
		return known
	}
	return "application/octet-stream"
}

// sentence turns an error into a sentence for a person.
func sentence(err error) string {
	text := err.Error()
	if text == "" {
		return "Something went wrong."
	}
	return strings.ToUpper(text[:1]) + text[1:] + "."
}

// Style is the look of every page that is cmpute's own and not a site's.
const Style = template.CSS(`body{font:16px/1.5 system-ui,sans-serif;max-width:42rem;margin:3rem auto;` +
	`padding:0 1rem;color:#1c1c1c;background:#fafafa}h1{font-size:1.4rem}h2{font-size:1.1rem;margin-top:2rem}` +
	`input[name=address]{font:inherit;padding:.4rem;width:100%;box-sizing:border-box;margin:.5rem 0}` +
	`button{font:inherit;padding:.4rem 1rem;margin:.3rem 0}small{color:#666}form p{margin:.3rem 0}` +
	`th{text-align:left;vertical-align:top;padding-right:1rem;font-weight:normal;color:#666}` +
	`td{padding-bottom:.4rem}summary{cursor:pointer;margin-top:2rem}`)

var noticePage = template.Must(template.New("notice").Parse(`<!doctype html>
<meta charset="utf-8"><title>{{.Title}} - cmpute</title><style>{{.Style}}</style>
<h1>{{.Title}}</h1><p>{{.Text}}</p><p><small>cmpute</small></p>
`))

// Notice shows a short message of cmpute itself in place of a page.
func Notice(w http.ResponseWriter, status int, title, text string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := noticePage.Execute(w, map[string]any{"Title": title, "Text": text, "Style": Style}); err != nil {
		fmt.Fprintln(w, "cmpute could not show this page.")
	}
}
