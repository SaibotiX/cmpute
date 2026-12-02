// Package control is what the owner of a node may ask of it and decide about it. The cmpute
// command reaches it over a Unix socket that only that user can open, as HTTP with JSON bodies;
// cmpute's window reaches the same Server through package window. Whoever may open the socket
// file controls the node; nothing of it is reachable over a network.
//
// The server also keeps what the owner decided next to the node: the keys of the sites they
// publish, in sites/<name>.key, the addresses of the sites they pinned, as file names in
// pinned/, and how long cmpute runs, in stay.
package control

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/SaibotiX/cmpute/internal/autostart"
	"github.com/SaibotiX/cmpute/internal/consent"
	"github.com/SaibotiX/cmpute/internal/governor"
	"github.com/SaibotiX/cmpute/internal/node"
	"github.com/SaibotiX/cmpute/internal/site"
)

// SocketPath returns where the control socket of a data directory lives. The operating system
// limits socket paths to about a hundred bytes, less than a data directory may need, so the
// socket is kept in the user's runtime directory under a name derived from the data directory.
// Where there is no runtime directory it lies in the data directory itself, and never in a
// directory shared with other users: whoever is first at the socket's place is taken for the
// node by its owner's commands.
func SocketPath(dir string) (string, error) {
	absolute, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(absolute); err == nil {
		absolute = resolved // one directory, one socket, however the directory is spelled
	}
	runtime := os.Getenv("XDG_RUNTIME_DIR")
	if runtime == "" {
		socket := filepath.Join(absolute, "control.sock")
		if len(socket) > maxSocketPath {
			return "", fmt.Errorf("the path of the data directory %s is too long for its control socket; choose a shorter one with -dir", dir)
		}
		return socket, nil
	}
	name := sha256.Sum256([]byte(absolute))
	socket := filepath.Join(runtime, "cmpute-"+hex.EncodeToString(name[:8])+".sock")
	if len(socket) > maxSocketPath {
		return "", fmt.Errorf("the path of the runtime directory %s (XDG_RUNTIME_DIR) is too long for a control socket", runtime)
	}
	return socket, nil
}

// maxSocketPath is what every system cmpute builds for accepts as the path of a socket.
const maxSocketPath = 100

// A Node is the part of a node its owner controls.
type Node interface {
	Status() node.Status
	Publish(ctx context.Context, key site.Key, files fs.FS) (node.Published, error)
	Pin(ctx context.Context, address site.Address) error
	Unpin(slot site.SlotID)
}

// How long cmpute runs, as its owner chose.
const (
	StayWindow     = "window"     // only while its window is open
	StayBackground = "background" // until its owner stops it; what a new node does
	StayLogin      = "login"      // the same, and it starts whenever its owner logs in
)

// Status is what `cmpute status` and cmpute's window show.
type Status struct {
	// Before the node runs. Waiting: the owner has not agreed to what cmpute does on this
	// computer; Declined: they said no and may still think again. Starting: they agreed, and
	// the node is on its way up. Failed: it could not start, and this is why; the program then
	// only stays to say so to whoever looks at its window.
	Waiting  bool
	Declined bool
	Starting bool
	Failed   string

	Stay           string // one of the Stay values
	LoginSupported bool   // StayLogin can be chosen on this system

	Network     string
	Reachable   bool   // other nodes connect to this one, so it relays and stores for the network
	Address     string // the address this node announces
	Relays      int
	StoredBytes int64
	StoredSites int
	StoredLimit int64          // the most replicas the node keeps right now, in bytes
	Unlimited   bool           // StoredLimit does not apply
	Giving      governor.State // the traffic the node handles for others
	Gateway     string         // where a browser finds the gateway
	Sites       []OwnSite
	Pinned      []string // addresses of other people's sites this node keeps alive
	Problem     string   // what the owner keeps next to the node and could not be read
}

// An OwnSite is a site whose key this node holds.
type OwnSite struct {
	Name    string
	Address string
	Problem string // why the key cannot be used, when it cannot; Address is empty then
}

// Published is the result of `cmpute publish`.
type Published struct {
	Name     string
	Address  string
	Created  bool // the site did not exist before and got a new key
	Seq      uint64
	Blocks   int
	Replicas int
}

type publishRequest struct{ Name, Directory string }

type pinRequest struct{ Address string }

type failure struct{ Error string }

// windowAnswer is what a command that opens a window is told: where a browser finds the gateway,
// the code that lets one browser in, and the name the program gave this window.
type windowAnswer struct {
	Gateway, Code string
	Window        int
}

type leaveRequest struct{ Window int }

// Left says what became of the program when a window of it was closed.
type Left struct {
	Entered  bool // a browser had opened cmpute's page in that window
	Stopping bool // the program stops with it
}

// A Server answers the owner's commands. It exists before the node does: until the owner has
// agreed to what cmpute does on their computer there is no node, only the question.
type Server struct {
	Dir     string               // the node's data directory
	Gateway string               // the address the gateway listens on
	Consent *consent.Gate        // the owner's answer to the notice
	Terms   func() consent.Terms // what the notice states about this node
	Login   autostart.Entry      // makes cmpute start when the owner logs in
	Quit    func()               // stops the program

	once sync.Once
	key  string

	mu      sync.Mutex
	node    Node
	failed  string            // why the node could not start
	windows map[int]*attached // the windows that are open, by the names the server gave them
	opened  int               // how many windows were opened so far
	halt    chan struct{}     // closed when the program is told to stop
	halted  bool
}

// attached is a window that a command holds open.
type attached struct {
	code    string // lets one browser in, once
	entered bool   // one has come in
}

// Serve hands the server the node, once it has started.
func (s *Server) Serve(n Node) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.node = n
}

// Fail records why the node could not start. The program has nothing left to do but to say so.
func (s *Server) Fail(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failed = err.Error()
}

// Watched reports whether a window is open: whether somebody is there to be told something.
func (s *Server) Watched() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.windows) > 0
}

var errNotStarted = errors.New("not started yet: cmpute waits for you to agree to what it does on this computer (cmpute open)")

// running returns the node, or says why there is none yet.
func (s *Server) running() (Node, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.node == nil {
		return nil, errNotStarted
	}
	return s.node, nil
}

// Key returns the secret that makes a web browser the owner's in cmpute's window. It is new at
// every start and leaves the program only as the cookie of a browser that came in with a code.
func (s *Server) Key() string {
	s.once.Do(func() { s.key = secret() })
	return s.key
}

func secret() string {
	random := make([]byte, 16)
	rand.Read(random)
	return hex.EncodeToString(random)
}

// A window is opened by a command of the owner, over the control socket, and stays open for as
// long as that command holds its connection. The program therefore knows whether it is being
// looked at, and keeps what its owner chose about that itself: however the command ends, by a
// closed window, a closed terminal or a crash, the connection ends with it.
//
// The command is given a code for its browser. The code lets one browser in, once, and is worth
// nothing afterwards: unlike the key it may be seen on its way, in a file of the browser's
// profile, by nobody but the owner.

// attach opens a window and returns its name and its code.
func (s *Server) attach() (id int, code string) {
	code = secret()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.windows == nil {
		s.windows = map[int]*attached{}
	}
	s.opened++
	s.windows[s.opened] = &attached{code: code}
	return s.opened, code
}

// Redeem reports whether code is the code of an open window that no browser has used yet, and
// uses it up.
func (s *Server) Redeem(code string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, w := range s.windows {
		if !w.entered && subtle.ConstantTimeCompare([]byte(w.code), []byte(code)) == 1 {
			w.entered = true
			return true
		}
	}
	return false
}

// leave closes a window and says what becomes of the program. With its last window gone, a
// program has no reason to stay that only waited for an answer or had only a failure to tell,
// and one whose owner chose so stops with its window.
func (s *Server) leave(id int) Left {
	s.mu.Lock()
	w := s.windows[id]
	delete(s.windows, id)
	last, failed := len(s.windows) == 0, s.failed != ""
	s.mu.Unlock()
	if w == nil {
		return Left{} // closed before: a command that says goodbye also hangs up
	}
	return Left{Entered: w.entered, Stopping: last && (failed || !s.Consent.Agreed() || s.stay() == StayWindow)}
}

// stopping returns the channel that is closed when the program is told to stop.
func (s *Server) stopping() chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.halt == nil {
		s.halt = make(chan struct{})
	}
	return s.halt
}

// Notice says what cmpute does on this computer, one paragraph per entry.
func (s *Server) Notice() []string { return consent.Notice(s.Terms()) }

// Agree records that the owner agreed to the notice; the node starts.
func (s *Server) Agree() error { return s.Consent.Agree() }

// Decline records that the owner did not agree; the program closes after a while.
func (s *Server) Decline() { s.Consent.Decline() }

// Stop ends the program.
func (s *Server) Stop() {
	halt := s.stopping()
	s.mu.Lock()
	first := !s.halted
	s.halted = true
	s.mu.Unlock()
	if first {
		close(halt)
		s.Quit()
	}
}

func (s *Server) stayFile() string { return filepath.Join(s.Dir, "stay") }

// stay reports how long cmpute runs. Whether it starts at login is read off the entry itself,
// which the desktop's own settings can remove behind cmpute's back.
func (s *Server) stay() string {
	if s.Login.Enabled() {
		return StayLogin
	}
	if text, err := os.ReadFile(s.stayFile()); err == nil && strings.TrimSpace(string(text)) == StayWindow {
		return StayWindow
	}
	return StayBackground
}

// SetStay chooses how long cmpute runs: one of the Stay values.
func (s *Server) SetStay(mode string) error {
	switch mode {
	case StayWindow:
		if err := s.Login.Disable(); err != nil {
			return err
		}
		return os.WriteFile(s.stayFile(), []byte(StayWindow+"\n"), 0o600)
	case StayBackground, StayLogin:
		change := s.Login.Disable
		if mode == StayLogin {
			change = s.Login.Enable
		}
		if err := change(); err != nil {
			return err
		}
		if err := os.Remove(s.stayFile()); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	return fmt.Errorf("%q is not a way for cmpute to run: choose %s, %s or %s", mode, StayWindow, StayBackground, StayLogin)
}

var siteName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// Listen opens the control socket of a data directory. It fails when another node already
// serves that directory.
func Listen(dir string) (net.Listener, error) {
	path, err := SocketPath(dir)
	if err != nil {
		return nil, err
	}
	if conn, err := net.Dial("unix", path); err == nil {
		conn.Close()
		return nil, fmt.Errorf("already running for %s", dir)
	}
	// Nobody answers: a socket file that is left over belongs to a node that has stopped.
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	listener, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		listener.Close()
		return nil, err
	}
	return listener, nil
}

// Handler returns the HTTP handler to serve on the control socket.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, r *http.Request) {
		respond(w, func() (any, error) { return s.Status(), nil })
	})
	mux.HandleFunc("GET /window", func(w http.ResponseWriter, r *http.Request) {
		// The answer is the beginning of a reply that lasts as long as the window does.
		id, code := s.attach()
		w.Header().Set("Content-Type", "application/json")
		said, sent := json.NewEncoder(w), http.NewResponseController(w)
		said.Encode(windowAnswer{Gateway: s.Gateway, Code: code, Window: id})
		sent.Flush()
		select {
		case <-r.Context().Done(): // the command is gone, with or without a goodbye
			if s.leave(id).Stopping {
				s.Stop()
			}
		case <-s.stopping(): // the program goes first, and says as what
			said.Encode(s.Status())
			sent.Flush()
		}
	})
	mux.HandleFunc("POST /leave", func(w http.ResponseWriter, r *http.Request) {
		var request leaveRequest
		var left Left
		respond(w, func() (any, error) {
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				return nil, err
			}
			left = s.leave(request.Window)
			return left, nil
		})
		http.NewResponseController(w).Flush() // as for stop: the answer leaves first
		if left.Stopping {
			s.Stop()
		}
	})
	mux.HandleFunc("POST /stop", func(w http.ResponseWriter, r *http.Request) {
		respond(w, func() (any, error) { return struct{}{}, nil })
		// The answer leaves before the program is told to go: a program that stops cuts its
		// connections, and would cut an answer still waiting to be sent with them.
		http.NewResponseController(w).Flush()
		s.Stop()
	})
	mux.HandleFunc("POST /publish", func(w http.ResponseWriter, r *http.Request) {
		var request publishRequest
		respond(w, func() (any, error) {
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				return nil, err
			}
			return s.publish(r.Context(), request)
		})
	})
	mux.HandleFunc("POST /pin", func(w http.ResponseWriter, r *http.Request) {
		var request pinRequest
		respond(w, func() (any, error) {
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				return nil, err
			}
			return struct{}{}, s.pin(r.Context(), request.Address)
		})
	})
	mux.HandleFunc("POST /unpin", func(w http.ResponseWriter, r *http.Request) {
		var request pinRequest
		respond(w, func() (any, error) {
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				return nil, err
			}
			return struct{}{}, s.unpin(request.Address)
		})
	})
	return mux
}

func respond(w http.ResponseWriter, work func() (any, error)) {
	result, err := work()
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		w.WriteHeader(http.StatusUnprocessableEntity)
		result = failure{Error: err.Error()}
	}
	json.NewEncoder(w).Encode(result)
}

func (s *Server) sitesDir() string  { return filepath.Join(s.Dir, "sites") }
func (s *Server) pinnedDir() string { return filepath.Join(s.Dir, "pinned") }

// ownSites lists the sites whose keys this node holds, by name. A file that cannot be the key of
// a site, such as a copy someone made next to it, is none; a key that cannot be read is a site
// with a problem. Neither keeps the others from being listed.
func (s *Server) ownSites() ([]OwnSite, error) {
	entries, err := os.ReadDir(s.sitesDir())
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	var sites []OwnSite
	for _, entry := range entries {
		name, isKey := strings.CutSuffix(entry.Name(), ".key")
		if !isKey || !siteName.MatchString(name) {
			continue
		}
		own := OwnSite{Name: name}
		if key, _, err := s.siteKey(name, false); err != nil {
			own.Problem = err.Error()
		} else {
			own.Address = key.Address().String()
		}
		sites = append(sites, own)
	}
	return sites, nil
}

// siteKey loads the key of a named site, creating the site when it does not exist and create
// is set.
func (s *Server) siteKey(name string, create bool) (key site.Key, created bool, err error) {
	if !siteName.MatchString(name) {
		return key, false, fmt.Errorf("%q cannot be a site name: use 1 to 32 lower-case letters, digits and hyphens", name)
	}
	path := filepath.Join(s.sitesDir(), name+".key")
	text, err := os.ReadFile(path)
	switch {
	case err == nil:
		if key, err = site.ParseKey(string(text)); err != nil {
			err = fmt.Errorf("%s: %w", path, err)
		}
		return key, false, err
	case !errors.Is(err, fs.ErrNotExist) || !create:
		return key, false, err
	}
	key = site.NewKey()
	if err := os.MkdirAll(s.sitesDir(), 0o700); err != nil {
		return key, false, err
	}
	return key, true, os.WriteFile(path, []byte(key.Encode()+"\n"), 0o600)
}

// Status describes the node, or what it waits for, and what its owner keeps next to it. It
// always has an answer: what could not be read is named in it, and the rest is there.
func (s *Server) Status() Status {
	status := Status{
		Waiting:        !s.Consent.Agreed(),
		Declined:       s.Consent.Declined(),
		Stay:           s.stay(),
		LoginSupported: s.Login.Supported(),
		Gateway:        s.Gateway,
	}
	s.mu.Lock()
	status.Failed = s.failed
	s.mu.Unlock()
	if running, err := s.running(); err != nil {
		status.Starting = !status.Waiting && status.Failed == ""
	} else {
		n := running.Status()
		status.Network, status.Reachable, status.Address, status.Relays = n.Network, n.Reachable, n.Address, n.Relays
		status.StoredBytes, status.StoredSites = n.StoredBytes, n.StoredSites
		status.StoredLimit, status.Unlimited, status.Giving = n.StoredLimit, n.Unlimited, n.Giving
	}
	var problems []string
	sites, err := s.ownSites()
	if err != nil {
		problems = append(problems, "your sites cannot be listed: "+err.Error())
	}
	status.Sites = sites
	entries, err := os.ReadDir(s.pinnedDir())
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		problems = append(problems, "the sites you keep alive cannot be listed: "+err.Error())
	}
	for _, entry := range entries {
		status.Pinned = append(status.Pinned, entry.Name())
	}
	status.Problem = strings.Join(problems, "; ")
	return status
}

func (s *Server) publish(ctx context.Context, request publishRequest) (Published, error) {
	info, err := os.Stat(request.Directory)
	if err != nil || !info.IsDir() || !filepath.IsAbs(request.Directory) {
		return Published{}, fmt.Errorf("%s is not a directory", request.Directory)
	}
	running, err := s.running()
	if err != nil {
		return Published{}, err
	}
	key, created, err := s.siteKey(request.Name, true)
	if err != nil {
		return Published{}, err
	}
	published, err := running.Publish(ctx, key, os.DirFS(request.Directory))
	if err != nil {
		return Published{}, err
	}
	return Published{
		Name:     request.Name,
		Address:  published.Address.String(),
		Created:  created,
		Seq:      published.Seq,
		Blocks:   published.Blocks,
		Replicas: published.Replicas,
	}, nil
}

func (s *Server) pin(ctx context.Context, text string) error {
	address, err := site.ParseAddress(text)
	if err != nil {
		return err
	}
	running, err := s.running()
	if err != nil {
		return err
	}
	if err := running.Pin(ctx, address); err != nil {
		return err
	}
	if err := os.MkdirAll(s.pinnedDir(), 0o700); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(s.pinnedDir(), address.String()), nil, 0o600)
}

func (s *Server) unpin(text string) error {
	address, err := site.ParseAddress(text)
	if err != nil {
		return err
	}
	own, err := s.ownSites()
	if err != nil {
		return err
	}
	if i := slices.IndexFunc(own, func(o OwnSite) bool { return o.Address == address.String() }); i >= 0 {
		return fmt.Errorf("this is your own site %q; a node keeps the sites it publishes", own[i].Name)
	}
	running, err := s.running()
	if err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(s.pinnedDir(), address.String())); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return errors.New("this site is not pinned")
		}
		return err
	}
	running.Unpin(address.Slot)
	return nil
}

// ErrNotRunning is what a command ends in when no program answers for the data directory. A
// program that answers with an error, or takes its time, runs.
var ErrNotRunning = errors.New("not running")

// answerTimeout is how long a question may take that the program answers from what it knows.
const answerTimeout = 10 * time.Second

// A Client sends commands to the node serving a data directory.
type Client struct {
	dir  string
	http *http.Client
}

func NewClient(dir string) *Client {
	return &Client{dir: dir, http: &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			socket, err := SocketPath(dir)
			if err != nil {
				return nil, err
			}
			var dialer net.Dialer
			return dialer.DialContext(ctx, "unix", socket)
		},
	}}}
}

// do sends one command; in is its JSON body, out receives the answer.
func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	var body strings.Builder
	if in != nil {
		if err := json.NewEncoder(&body).Encode(in); err != nil {
			return err
		}
	}
	request, err := http.NewRequestWithContext(ctx, method, "http://cmpute"+path, strings.NewReader(body.String()))
	if err != nil {
		return err
	}
	response, err := c.http.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("%w for %s; start it with: cmpute start", ErrNotRunning, c.dir)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		var failed failure
		if err := json.NewDecoder(response.Body).Decode(&failed); err != nil || failed.Error == "" {
			return fmt.Errorf("the node answered with status %d", response.StatusCode)
		}
		return errors.New(failed.Error)
	}
	return json.NewDecoder(response.Body).Decode(out)
}

// quick sends a command the program answers from what it knows, and does not wait for ever for
// a program that took the connection and says nothing.
func (c *Client) quick(ctx context.Context, method, path string, in, out any) error {
	bounded, cancel := context.WithTimeout(ctx, answerTimeout)
	defer cancel()
	err := c.do(bounded, method, path, in, out)
	if err != nil && ctx.Err() == nil && bounded.Err() != nil {
		return fmt.Errorf("cmpute runs for %s and has not answered for %v", c.dir, answerTimeout)
	}
	return err
}

func (c *Client) Status(ctx context.Context) (Status, error) {
	var status Status
	return status, c.quick(ctx, http.MethodGet, "/status", nil, &status)
}

// A Window is cmpute's window as the command that opened it holds it.
type Window struct {
	Gateway string          // where a browser finds the gateway
	Code    string          // lets one browser in, once
	Gone    <-chan struct{} // closed when the program has gone

	id     int
	client *Client
	hangUp context.CancelFunc

	mu   sync.Mutex
	last *Status // what the program was when it went, if it had the time to say
}

// Open opens a window. It stays open, and the program knows it, until Leave or Close: a command
// that is interrupted still says goodbye in order, and one that dies takes the connection with
// it.
func (c *Client) Open(ctx context.Context) (*Window, error) {
	held, hangUp := context.WithCancel(context.WithoutCancel(ctx))
	request, err := http.NewRequestWithContext(held, http.MethodGet, "http://cmpute/window", nil)
	if err != nil {
		hangUp()
		return nil, err
	}
	response, err := c.http.Do(request)
	if err != nil {
		hangUp()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("%w for %s; start it with: cmpute start", ErrNotRunning, c.dir)
	}
	said := json.NewDecoder(response.Body)
	var answer windowAnswer
	if err := said.Decode(&answer); err != nil || response.StatusCode != http.StatusOK {
		response.Body.Close()
		hangUp()
		return nil, errors.New("the program did not open a window; is it an older cmpute that is running?")
	}
	gone := make(chan struct{})
	w := &Window{Gateway: answer.Gateway, Code: answer.Code, Gone: gone, id: answer.Window, client: c, hangUp: hangUp}
	go func() {
		defer close(gone)
		defer response.Body.Close()
		for {
			var last Status
			if said.Decode(&last) != nil {
				return
			}
			w.mu.Lock()
			w.last = &last
			w.mu.Unlock()
		}
	}()
	return w, nil
}

// Last returns what the program was when it went: waiting, failed, or running and stopped. It
// has nothing to return while the program is there, or when it went without a word.
func (w *Window) Last() (Status, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.last == nil {
		return Status{}, false
	}
	return *w.last, true
}

// Leave closes the window and returns what the program does now.
func (w *Window) Leave(ctx context.Context) (Left, error) {
	var left Left
	err := w.client.quick(ctx, http.MethodPost, "/leave", leaveRequest{Window: w.id}, &left)
	w.hangUp()
	return left, err
}

// Close lets go of the window without a word, as a command that dies does. The program then
// decides by itself what becomes of it.
func (w *Window) Close() { w.hangUp() }

// Stop ends the program that serves the data directory.
func (c *Client) Stop(ctx context.Context) error {
	return c.quick(ctx, http.MethodPost, "/stop", nil, &struct{}{})
}

// Publish makes a directory the new version of the named site, creating the site on first use.
func (c *Client) Publish(ctx context.Context, name, directory string) (Published, error) {
	var published Published
	err := c.do(ctx, http.MethodPost, "/publish", publishRequest{Name: name, Directory: directory}, &published)
	return published, err
}

func (c *Client) Pin(ctx context.Context, address string) error {
	return c.do(ctx, http.MethodPost, "/pin", pinRequest{Address: address}, &struct{}{})
}

func (c *Client) Unpin(ctx context.Context, address string) error {
	return c.do(ctx, http.MethodPost, "/unpin", pinRequest{Address: address}, &struct{}{})
}
