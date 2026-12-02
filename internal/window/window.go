// Package window is cmpute's own page in a web browser: what the person at the computer sees of
// the program and decides about it. Before the node starts for the first time the page says what
// cmpute does on the computer and takes the answer. Afterwards it shows what the node is doing,
// leads to sites, and holds the choice of how long cmpute runs.
//
// The page is served on the loopback interface, which every program and every user of the machine
// can reach and to which any web page can make a browser send requests. So whatever is the
// owner's, the answer, the settings and the view of the node, needs a key that only the browser
// cmpute opened for its owner holds, as a cookie. That browser comes in with a code the node
// handed out over the control socket, good for one browser and one time: the code travels in a
// file only the owner can read, never on a command line, where every user of the machine could
// see it. And whatever changes something is a request that no page of another site can make a
// browser send: a POST of a form that carries a token only the owner's page contains. What
// browsers say about where a request comes from is not relied on: the pages forbid referrers, and
// browsers then say nothing, to a page they do not consider secure even less.
package window

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"html/template"
	"net/http"
	"net/url"
	"strings"

	"github.com/SaibotiX/cmpute/internal/control"
	"github.com/SaibotiX/cmpute/internal/gateway"
)

// An Owner is the person the node belongs to, as far as the window is concerned.
type Owner interface {
	// Key returns the secret that makes a browser the owner's.
	Key() string
	// Redeem reports whether a code lets a browser in, and uses the code up.
	Redeem(code string) bool
	// Status describes the node, or what it waits for.
	Status() control.Status
	// Notice says what cmpute does on this computer, one paragraph per entry.
	Notice() []string
	Agree() error
	Decline()
	// SetStay chooses how long cmpute runs: one of control's Stay values.
	SetStay(mode string) error
	Stop()
}

// cookie is the name under which a browser keeps the owner's key.
const cookie = "cmpute"

// New returns the handler of cmpute's own pages.
func New(owner Owner) http.Handler { return &window{owner} }

type window struct{ owner Owner }

func (h *window) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	reading := r.Method == http.MethodGet || r.Method == http.MethodHead
	switch {
	case reading && r.URL.Path == "/":
		h.page(w, h.owns(r))
	case reading && r.URL.Path == "/enter":
		h.enter(w, r)
	case reading:
		gateway.Notice(w, http.StatusNotFound, "Not found", "cmpute has no such page.")
	case r.Method != http.MethodPost:
		w.Header().Set("Allow", "GET, HEAD, POST")
		gateway.Notice(w, http.StatusMethodNotAllowed, "Not possible", "cmpute's page does not take such a request.")
	case !h.owns(r) || !h.fromThisPage(w, r):
		gateway.Notice(w, http.StatusForbidden, "Not from cmpute's window",
			"Only the window that cmpute opens for its owner can change what cmpute does. Open it with: cmpute open")
	default:
		h.act(w, r)
	}
}

// owns reports whether a request comes from a browser that was given the owner's key.
func (h *window) owns(r *http.Request) bool {
	kept, err := r.Cookie(cookie)
	return err == nil && subtle.ConstantTimeCompare([]byte(kept.Value), []byte(h.owner.Key())) == 1
}

// token is what every form of the owner's page carries. Only who was shown that page can send
// it, and a page of another site is never shown it. It is derived from the key so that the key
// itself, which the cookie hides from whatever might read a page, is not written into one.
func (h *window) token() string {
	sum := sha256.Sum256([]byte("cmpute window form v1 " + h.owner.Key()))
	return hex.EncodeToString(sum[:16])
}

// fromThisPage reports whether a request was sent by a form of the owner's page.
func (h *window) fromThisPage(w http.ResponseWriter, r *http.Request) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<12)
	return subtle.ConstantTimeCompare([]byte(r.PostFormValue("token")), []byte(h.token())) == 1
}

// enter makes a browser the owner's: the link cmpute opens its window with carries a code, and
// the browser that brings it is given the key to keep. With an address the browser goes on to
// that site.
func (h *window) enter(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	if !h.owner.Redeem(query.Get("code")) {
		gateway.Notice(w, http.StatusForbidden, "This link is no longer good",
			"The link that opens cmpute's window works once, for the window it was made for. Open the window with: cmpute open")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: cookie, Value: h.owner.Key(), Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
	to := "/"
	if address := query.Get("address"); address != "" {
		to = "/go?address=" + url.QueryEscape(address)
	}
	// The browser came here from a page that is not cmpute's, the one in its profile. A cookie
	// as strict as this one is not sent along while such a visit is being redirected, so the
	// next page would not know the browser. A page of cmpute's own leads on instead: from here
	// the browser is at home.
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := enteredPage.Execute(w, map[string]any{"Style": gateway.Style, "To": to}); err != nil {
		w.Write([]byte("cmpute could not show this page."))
	}
}

// act carries out what the owner chose on the page and shows the page again.
func (h *window) act(w http.ResponseWriter, r *http.Request) {
	var err error
	switch r.URL.Path {
	case "/agree":
		err = h.owner.Agree()
	case "/decline":
		h.owner.Decline()
	case "/stay":
		err = h.owner.SetStay(r.PostFormValue("stay"))
	case "/stop":
		gateway.Notice(w, http.StatusOK, "cmpute has stopped",
			"It no longer uses this computer for anyone. You can close this window.")
		// The page leaves before the program is told to go, or it would be cut off with the
		// connections of a program that stops.
		http.NewResponseController(w).Flush()
		h.owner.Stop()
		return
	default:
		gateway.Notice(w, http.StatusNotFound, "Not found", "cmpute has no such page.")
		return
	}
	if err != nil {
		gateway.Notice(w, http.StatusInternalServerError, "That did not work", sentence(err))
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func sentence(err error) string {
	text := err.Error()
	if text == "" {
		return "Something went wrong."
	}
	return strings.ToUpper(text[:1]) + text[1:] + "."
}

// page shows the one page there is, in the state the node is in.
func (h *window) page(w http.ResponseWriter, owner bool) {
	status := h.owner.Status()
	data := map[string]any{"Style": gateway.Style, "Status": status}
	page := visitorPage
	if owner {
		data["Lines"], data["Token"] = status.Lines(), h.token()
	}
	switch {
	case !owner:
	case status.Waiting && status.Declined:
		page, data["Notice"] = declinedPage, h.owner.Notice()
	case status.Waiting:
		page, data["Notice"] = askPage, h.owner.Notice()
	case status.Failed != "":
		page = failedPage
	case status.Starting:
		page = startingPage
	default:
		page, data["Notice"] = ownerPage, h.owner.Notice()
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := page.Execute(w, data); err != nil {
		w.Write([]byte("cmpute could not show this page."))
	}
}

const head = `<!doctype html>
<meta charset="utf-8"><title>cmpute</title><style>{{.Style}}</style>
`

const addressForm = `<form action="/go" method="get">
<input name="address" autofocus required placeholder="The address of a site: 56 letters and digits" autocomplete="off">
<button>Open</button>
</form>
`

const notice = `{{range .Notice}}<p>{{.}}</p>
{{end}}`

const token = `<input type="hidden" name="token" value="{{.Token}}">`

var visitorPage = template.Must(template.New("visitor").Parse(head + `<h1>cmpute</h1>
{{if .Status.Waiting}}<p>cmpute has not started on this computer yet: it waits for its owner to agree to what it does
here. Open its window with: <code>cmpute open</code></p>
{{else if or .Status.Failed .Status.Starting}}<p>cmpute is not running on this computer right now.</p>
{{else}}<p>Enter the address of a site. It is fetched through three relays; no one along the way learns
both who you are and what you read.</p>
` + addressForm + `<p><small>Pages cannot run scripts or load anything from outside their own site. What cmpute does on
this computer, and its settings, are in the window that <code>cmpute open</code> opens.</small></p>
{{end}}`))

var askPage = template.Must(template.New("ask").Parse(head + `<h1>Before cmpute starts</h1>
<p>cmpute will use this computer for other people as well as for you. Please read what that
means. Nothing is used and nothing is sent until you agree.</p>
<h2>What cmpute does on this computer</h2>
` + notice + `<form action="/agree" method="post">` + token + `<button>I agree: start cmpute</button></form>
<form action="/decline" method="post">` + token + `<button>I do not agree</button></form>
`))

var declinedPage = template.Must(template.New("declined").Parse(head + `<h1>cmpute has not started</h1>
<p>It does not start until you agree to what it does on this computer.
This window closes in a minute.
You can open cmpute again whenever you like and decide then.</p>
<form action="/agree" method="post">` + token + `<button>I agree after all: start cmpute</button></form>
<h2>What cmpute does on this computer</h2>
` + notice))

var enteredPage = template.Must(template.New("entered").Parse(head + `<meta http-equiv="refresh" content="0; url={{.To}}">
<h1>cmpute</h1>
<p><a href="{{.To}}">Open cmpute</a></p>
`))

var failedPage = template.Must(template.New("failed").Parse(head + `<h1>cmpute could not start</h1>
<p>{{.Status.Failed}}</p>
<p>Nothing of it is running. It ends when you close this window, or in a minute; what it printed
is in the file <code>log</code> of its data directory.</p>
<form action="/stop" method="post">` + token + `<button>Close cmpute</button></form>
`))

var startingPage = template.Must(template.New("starting").Parse(head + `<meta http-equiv="refresh" content="1">
<h1>cmpute is starting</h1>
<p>This page shows what it is doing in a moment.</p>
`))

var ownerPage = template.Must(template.New("owner").Parse(head + `<h1>cmpute</h1>
` + addressForm + `<h2>This computer in the network</h2>
<table>
{{range .Lines}}<tr><th>{{index . 0}}</th><td>{{index . 1}}</td></tr>
{{end}}</table>
{{if .Status.Sites}}<h2>Your sites</h2>
<ul>
{{range .Status.Sites}}<li>{{if .Problem}}{{.Name}} <small>cannot be used: {{.Problem}}</small>{{else}}<a href="/go?address={{.Address}}">{{.Name}}</a> <small>{{.Address}}</small>{{end}}</li>
{{end}}</ul>
<p><small>A site is private until you give its address to someone: whoever has the address can read
the site, and pass the address on.</small></p>
{{end}}{{if .Status.Pinned}}<h2>Sites you keep alive</h2>
<ul>
{{range .Status.Pinned}}<li><a href="/go?address={{.}}">{{.}}</a></li>
{{end}}</ul>
{{end}}<h2>How long cmpute runs</h2>
<form action="/stay" method="post">` + token + `
<p><label><input type="radio" name="stay" value="window"{{if eq .Status.Stay "window"}} checked{{end}}>
Only while this window is open</label></p>
<p><label><input type="radio" name="stay" value="background"{{if eq .Status.Stay "background"}} checked{{end}}>
Until I stop it: it keeps running when this window is closed</label></p>
<p><label><input type="radio" name="stay" value="login"{{if eq .Status.Stay "login"}} checked{{end}}{{if not .Status.LoginSupported}} disabled{{end}}>
Always: it also starts by itself when I log in{{if not .Status.LoginSupported}} (not supported on this system){{end}}</label></p>
<button>Save</button>
</form>
<form action="/stop" method="post">` + token + `<button>Stop cmpute now</button></form>
<details><summary>What cmpute does on this computer</summary>
` + notice + `</details>
`))
