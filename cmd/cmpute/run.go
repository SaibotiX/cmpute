package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/SaibotiX/cmpute/internal/autostart"
	"github.com/SaibotiX/cmpute/internal/consent"
	"github.com/SaibotiX/cmpute/internal/control"
	"github.com/SaibotiX/cmpute/internal/gateway"
	"github.com/SaibotiX/cmpute/internal/governor"
	"github.com/SaibotiX/cmpute/internal/node"
	"github.com/SaibotiX/cmpute/internal/onion"
	"github.com/SaibotiX/cmpute/internal/site"
	"github.com/SaibotiX/cmpute/internal/size"
	"github.com/SaibotiX/cmpute/internal/window"
)

// defaultSeeds are the nodes a new node of the public network joins through.
var defaultSeeds []string

const (
	defaultListen  = ":26780"
	defaultGateway = "127.0.0.1:26781"

	// leastBandwidth is the lowest limit a node's owner may set. Below it the largest single
	// request would have to wait longer than a relay makes anyone wait.
	leastBandwidth = 32 << 10
)

// options are what `cmpute run` and `cmpute start` are told on the command line.
type options struct {
	dir       string
	network   string
	seeds     []string
	listen    string
	advertise string
	gateway   string
	most      int64           // of disk for other people's sites; 0 lets the machine decide
	rate      int64           // of traffic for others in a second, at most; 0 lets the machine decide
	limits    governor.Limits // what follows from rate
	allowance int64
	agree     bool
	told      settings // what of this is the owner's lasting word, to be kept with the node
}

// A seedList collects the values of a flag that may be given several times. An empty value
// names no seed: it is how the owner takes back the ones given earlier.
type seedList []string

func (s *seedList) String() string { return strings.Join(*s, ",") }
func (s *seedList) Set(v string) error {
	if v != "" {
		*s = append(*s, v)
	}
	return nil
}

// parseRun reads the command line of run and start, together with what the node in the data
// directory was told at earlier starts (settings.go).
func parseRun(args []string, stderr io.Writer) (options, error) {
	set, dir := flags(args, stderr)
	var seeds seedList
	network := set.String("network", node.MainNetwork, "the `name` of the network to join; any other name than main is a private network")
	set.Var(&seeds, "seed", "`host:port` of a node to join the network through, optionally nodeid@host:port; may be repeated")
	listen := set.String("listen", defaultListen, "the `address` to accept other nodes on; the network uses this node once that port is reachable")
	advertise := set.String("advertise", "", "the public `ip:port` of this node, when it differs from what other nodes observe")
	storage := set.String("storage", "", "the most disk space to give to replicas of other people's sites, as a `size` like 10GiB; unless set, a tenth of what is free, at most "+size.Exact(governor.StorageMost))
	bandwidth := set.String("bandwidth", "", "the most traffic to carry for others in a second, in and out together, as a `size` like 4MiB; unless set, "+
		size.Exact(governor.Default.Busy)+" while this computer is in use, rising to "+size.Exact(governor.Default.Idle)+" while it is idle")
	allowance := set.String("allowance", size.Exact(node.DefaultAllowance), "the `size` a node that nobody can reach may upload through this one per day")
	gatewayAddr := set.String("gateway", defaultGateway, "the loopback `address` cmpute's window and the sites are served to browsers on")
	agree := set.Bool("agree", false, "you have read what cmpute does on this computer (it says so when started without this) and agree to it")
	if _, err := parse(set, args, 0, 0, args[0]+" [flags]"); err != nil {
		return options{}, err
	}
	told, err := loadSettings(*dir)
	if err != nil {
		return options{}, err
	}
	// A node's identity, its pins and its replicas belong to one network. Under another name
	// the same directory would carry them over to nodes that were never meant to see them.
	if was := told["network"]; len(was) == 1 && was[0] != *network && flagGiven(set, "network") {
		return options{}, usagef("%s holds a node of the network %q; a node of the network %q needs a data directory of its own (-dir)",
			*dir, was[0], *network)
	}
	if told, err = remember(set, *dir, told); err != nil {
		return options{}, err
	}
	told["network"] = []string{*network}
	o := options{
		dir: *dir, network: *network, seeds: seeds, listen: *listen, advertise: *advertise,
		gateway: *gatewayAddr, limits: governor.Default, agree: *agree, told: told,
	}
	if *storage != "" {
		if o.most, err = size.Parse(*storage); err != nil || o.most == 0 {
			return o, usagef("-storage needs a size above 0, like 10GiB; leave it out to let cmpute decide by the free disk space")
		}
	}
	if *bandwidth != "" {
		if o.rate, err = size.Parse(*bandwidth); err != nil || o.rate < leastBandwidth {
			return o, usagef("-bandwidth needs a size of at least %s, like 4MiB: a single request is larger than less would carry in time", size.Exact(leastBandwidth))
		}
		o.limits = governor.Capped(o.rate)
	}
	if o.allowance, err = size.Parse(*allowance); err != nil || o.allowance == 0 {
		return o, usagef("-allowance needs a size above 0, like 256MiB")
	}
	if host, _, err := net.SplitHostPort(o.gateway); err != nil || !isLoopback(host) {
		return o, usagef("-gateway must be a loopback address such as %s: every program on this computer can reach it, and no other computer may", defaultGateway)
	}
	if _, _, err := net.SplitHostPort(o.listen); err != nil {
		return o, usagef("-listen needs an address like %s", defaultListen)
	}
	if _, err := netip.ParseAddrPort(o.advertise); o.advertise != "" && err != nil {
		return o, usagef("-advertise needs the address as ip:port, like 203.0.113.7:26780: other nodes connect to exactly that, and no name is looked up")
	}
	if len(o.seeds) == 0 && o.network == node.MainNetwork {
		o.seeds = defaultSeeds
	}
	if len(o.seeds) == 0 && o.advertise == "" {
		return o, usagef("no node to join through is known: pass -seed host:port, " +
			"or start a network of your own with -advertise ip:port, the address others reach this node at")
	}
	return o, nil
}

func flagGiven(set *flag.FlagSet, name string) bool {
	given := false
	set.Visit(func(f *flag.Flag) { given = given || f.Name == name })
	return given
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// runNode is the program itself: it asks its owner once whether it may do its part on this
// computer, and then runs the node, its window and the owner's commands until it is stopped.
func runNode(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	o, err := parseRun(args, stderr)
	if err != nil {
		return err
	}
	// The control socket comes first: it tells whether cmpute already runs for this directory.
	if err := os.MkdirAll(o.dir, 0o700); err != nil {
		return err
	}
	socket, err := control.Listen(o.dir)
	if err != nil {
		return err
	}
	defer socket.Close()
	// This program is the node of the directory now, and what it was told holds from here on.
	if err := o.told.save(o.dir); err != nil {
		return err
	}
	gate, err := consent.Open(o.dir, time.Now)
	if err != nil {
		return err
	}
	if o.agree {
		if err := gate.Agree(); err != nil {
			return err
		}
	}

	// What the node gives is decided before it exists: the notice has to say it.
	machine := governor.Local()
	storage := governor.Storage(machine, o.dir, o.most)
	share := governor.New(machine, o.limits, time.Now)
	var current atomic.Pointer[node.Node]
	_, port, _ := net.SplitHostPort(o.listen)
	terms := func() consent.Terms {
		limit := storage(0)
		if n := current.Load(); n != nil {
			limit = n.Status().StoredLimit
		}
		return consent.Terms{
			Dir: o.dir, Storage: size.Round(limit), Port: port,
			Busy: size.Round(o.limits.Busy), Idle: size.Round(o.limits.Idle), Measured: share.State().Measured,
		}
	}

	running, quit := context.WithCancel(ctx)
	defer quit()
	self, _ := os.Executable() // without it, starting at login cannot be switched on, and says so
	home, err := filepath.Abs(o.dir)
	if err != nil {
		return err
	}
	pages, err := net.Listen("tcp", o.gateway)
	if err != nil {
		return fmt.Errorf("its window cannot be served on %s: %w", o.gateway, err)
	}
	served := pages.Addr().String()
	owner := &control.Server{
		Dir: o.dir, Gateway: served, Consent: gate, Terms: terms, Quit: quit,
		// What starts at login names the directory and nothing else: how the node runs is kept
		// there, and stays what its owner last said.
		Login: autostart.For(entryName(home), []string{self, "run", "-dir", home}),
	}
	read := func(ctx context.Context, address site.Address) (gateway.Site, error) {
		n := current.Load()
		if n == nil {
			return nil, errors.New("cmpute has not started yet: it waits for its owner to agree to what it does on this computer")
		}
		opened, err := n.Open(ctx, address)
		if err != nil {
			return nil, err // a nil *node.Site must not become a non-nil gateway.Site
		}
		return opened, nil
	}
	web := &http.Server{Handler: gateway.New(read, time.Now, window.New(owner)), ReadHeaderTimeout: 10 * time.Second}
	commands := &http.Server{Handler: owner.Handler(), ReadHeaderTimeout: 10 * time.Second}
	failed := make(chan error, 2)
	go func() { failed <- web.Serve(pages) }()
	go func() { failed <- commands.Serve(socket) }()
	defer finish(web)
	defer finish(commands)
	// However the program ends, by its owner's word, a signal or a failure, the windows that
	// are open are told first: their commands say it to the person in front of them.
	defer owner.Stop()

	share.Measure() // the notice says whether this computer can be measured at all
	if !gate.Agreed() {
		fmt.Fprintln(stdout, "What cmpute does on this computer")
		fmt.Fprintln(stdout)
		for _, paragraph := range consent.Notice(terms()) {
			fmt.Fprintln(stdout, wrap(paragraph, 76, "  "))
			fmt.Fprintln(stdout)
		}
		fmt.Fprintln(stdout, "cmpute waits for you to agree and uses nothing until then. Agree in its window,")
		fmt.Fprintln(stdout, `which "cmpute open" shows, or start it with: cmpute run -agree`)
		switch err := gate.Wait(running); {
		case running.Err() != nil:
			fmt.Fprintln(stdout, "cmpute is stopping.")
			return nil
		case err != nil:
			return err
		}
	}

	log := slog.New(slog.NewTextHandler(stderr, nil))
	n, err := node.Start(node.Config{
		Network:   o.network,
		Dir:       o.dir,
		Seeds:     o.seeds,
		Listen:    o.listen,
		Advertise: o.advertise,
		Allowance: o.allowance,
		Storage:   storage,
		Governor:  share,
		Log:       log,
	})
	if err != nil {
		// Whoever looks at the window is told there: this program may run where nothing it
		// prints is read. It stays for that, until the window is closed, a minute at most.
		if owner.Watched() {
			owner.Fail(err)
			select {
			case <-running.Done():
			case <-time.After(consent.Grace):
			}
		}
		return err
	}
	defer n.Close()
	current.Store(n)
	owner.Serve(n)

	fmt.Fprintf(stdout, "cmpute %s is running on the network %q.\n", version(), o.network)
	fmt.Fprintf(stdout, "  gives:   %s\n", trafficText(o.limits, share.State().Measured))
	fmt.Fprintf(stdout, "           %s of disk at most for replicas of other people's sites\n", size.Round(n.Status().StoredLimit))
	fmt.Fprintf(stdout, "           both once other nodes reach this one on %s (cmpute status tells)\n", n.Addr())
	fmt.Fprintf(stdout, "  window:  cmpute open    (served on http://%s/)\n", served)
	fmt.Fprintf(stdout, "  data:    %s\n", o.dir)

	go announceConnection(running, n, log)
	done := make(chan struct{})
	go func() {
		n.Run(running)
		close(done)
	}()
	select {
	case <-running.Done():
		fmt.Fprintln(stdout, "cmpute is stopping.")
	case err = <-failed:
	}
	quit()
	<-done
	return err
}

// finish ends a server of the program without cutting off whoever is being answered: the page
// that says cmpute has stopped, the answer to "cmpute stop". What does not end by itself in a
// few seconds, such as a large file being read, is cut then.
func finish(server *http.Server) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if server.Shutdown(ctx) != nil {
		server.Close()
	}
}

// trafficText says in words what the limits of a node's traffic for others are.
func trafficText(limits governor.Limits, measured bool) string {
	switch {
	case limits.Busy == limits.Idle:
		return size.Round(limits.Idle) + " of traffic a second for others, at most"
	case !measured:
		return size.Round(limits.Busy) + " of traffic a second for others, its least: how busy this computer is cannot be measured here"
	}
	return size.Round(limits.Busy) + " of traffic a second for others while this computer is in use, up to " +
		size.Round(limits.Idle) + " while it is idle"
}

// wrap breaks a paragraph into lines of at most width characters, each after indent.
func wrap(paragraph string, width int, indent string) string {
	var lines []string
	line := indent
	for _, word := range strings.Fields(paragraph) {
		if len(line) > len(indent) && len(line)+1+len(word) > width {
			lines = append(lines, line)
			line = indent
		}
		if len(line) > len(indent) {
			line += " "
		}
		line += word
	}
	return strings.Join(append(lines, line), "\n")
}

// announceConnection tells the owner once when the node knows enough contributors to work.
func announceConnection(ctx context.Context, n *node.Node, log *slog.Logger) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if relays := n.Status().Relays; relays >= onion.Hops {
				log.Info("connected to the network", "contributors", relays)
				return
			}
		}
	}
}
