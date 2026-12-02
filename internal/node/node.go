package node

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/SaibotiX/cmpute/internal/directory"
	"github.com/SaibotiX/cmpute/internal/governor"
	"github.com/SaibotiX/cmpute/internal/link"
	"github.com/SaibotiX/cmpute/internal/onion"
	"github.com/SaibotiX/cmpute/internal/site"
	"github.com/SaibotiX/cmpute/internal/store"
)

// MainNetwork is the name of the public network. Any other name is a private network: it admits
// private addresses and any number of nodes per address, and never mixes with another network.
const MainNetwork = "main"

// Config is everything a node is started with.
type Config struct {
	Network string   // network name; MainNetwork for the public one
	Dir     string   // data directory
	Seeds   []string // "host:port" of nodes to join through, optionally "nodeid@host:port"

	Listen    string // address to accept links on
	Advertise string // public "ip:port" to announce; empty to use what peers observe
	Allowance int64  // bytes a day a node nobody can reach may upload here; 0 for the default

	// What the node gives of its machine. Storage says how many bytes of replicas it may keep,
	// given how many it keeps; nil is any amount. Governor meters the traffic it handles for
	// others; nil is no limit.
	Storage  func(used int64) int64
	Governor *governor.Governor

	Now func() time.Time
	Log *slog.Logger
}

// A Node is safe for concurrent use.
type Node struct {
	cfg      Config
	log      *slog.Logger
	key      ed25519.PrivateKey // signs this node's descriptors
	identity *link.Identity
	id       directory.NodeID
	dir      *directory.Directory
	replicas *store.Store // what the network asked this node to keep
	pins     *store.Store // what this node's owner chose to keep alive; never shown to peers
	listener net.Listener
	replay   *onion.Replay
	cache    *blockCache
	stop     context.CancelFunc // ends everything running on behalf of peers
	running  context.Context

	mu        sync.Mutex
	links     map[directory.NodeID]*peer // the link this node opened to a peer and asks it on
	open      map[*link.Link]*peer       // every link: also the ones peers opened, and spare ones
	onionKeys []*ecdh.PrivateKey         // newest first; the previous one is still honoured
	rotated   time.Time
	self      *directory.Descriptor // this node's own descriptor, once it knows its address
	observed  []observation         // where recent sync partners saw this node, one entry each
	reached   time.Time             // when another node last used a link it had opened to this one
	unheeded  time.Time             // the first offer of itself a partner heard and after which nobody came
	retry     time.Time             // when a node that nobody reaches announces itself again
	kept      bool                  // the identity key is on disk
	guard     directory.NodeID      // the relay all of this node's own requests enter through
	limited   overload              // that relay, while it turns requests away as beyond its limit
	avoid     map[directory.NodeID]time.Time
	budgets   map[netip.Addr]*budget
	synced    map[site.SlotID]map[directory.NodeID]uint64 // repair: what peers are known to hold
	audited   time.Time                                   // repair: when synced was last emptied
	newest    map[site.SlotID]*site.Record                // the newest version seen of each site
}

// A peer is a link with the bookkeeping the node needs.
type peer struct {
	link    *link.Link
	used    time.Time
	inbound bool // the other side opened the link, which proves that this node can be reached
}

// Start brings a node up: it opens its stores and starts accepting links. It does not contact
// anyone; Sync does.
func Start(cfg Config) (*Node, error) {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	if cfg.Allowance == 0 {
		cfg.Allowance = DefaultAllowance
	}
	if cfg.Governor == nil {
		cfg.Governor = governor.Unlimited()
	}
	if cfg.Network == "" || strings.ContainsAny(cfg.Network, "/ \t\n") {
		return nil, fmt.Errorf("%q is not a network name", cfg.Network)
	}
	if err := os.MkdirAll(cfg.Dir, 0o700); err != nil {
		return nil, err
	}
	n := &Node{
		cfg:     cfg,
		log:     cfg.Log,
		dir:     directory.New(cfg.Network != MainNetwork, cfg.Now),
		replay:  onion.NewReplay(cfg.Now),
		cache:   newBlockCache(cacheBlocks),
		links:   map[directory.NodeID]*peer{},
		open:    map[*link.Link]*peer{},
		avoid:   map[directory.NodeID]time.Time{},
		budgets: map[netip.Addr]*budget{},
		synced:  map[site.SlotID]map[directory.NodeID]uint64{},
		newest:  map[site.SlotID]*site.Record{},
	}
	n.running, n.stop = context.WithCancel(context.Background())

	var err error
	if n.key, n.kept, err = n.loadIdentity(); err != nil {
		return nil, err
	}
	if n.identity, err = link.NewIdentity(n.key); err != nil {
		return nil, err
	}
	n.id = directory.IDOf(n.identity.Public())
	if n.pins, err = store.Open(filepath.Join(cfg.Dir, "pins"), nil, cfg.Now); err != nil {
		return nil, err
	}
	if n.replicas, err = store.Open(filepath.Join(cfg.Dir, "replicas"), cfg.Storage, cfg.Now); err != nil {
		return nil, err
	}
	n.loadGuard()
	if err := n.rotateOnionKey(); err != nil {
		return nil, err
	}
	if n.listener, err = net.Listen("tcp", cfg.Listen); err != nil {
		return nil, fmt.Errorf("cannot accept connections on %s: %w", cfg.Listen, err)
	}
	go n.accept()
	return n, nil
}

// A node is known to the network by its identity key only while other nodes can reach it: the
// directory lists it under that key, and which sites it holds follows from it. A node that
// nobody reaches has no use for a lasting identity, and one would let every node it talks to
// recognise it again, on whatever network it turns up. So the key goes to disk when another node
// first connects to this one, and is forgotten again after a run in which the node offered
// itself and nobody came for as long as it takes to tell (reachableFor).
func (n *Node) identityFile() string { return filepath.Join(n.cfg.Dir, "node.key") }

// loadIdentity returns the key kept from an earlier run, or a new one that exists only in memory.
func (n *Node) loadIdentity() (key ed25519.PrivateKey, kept bool, err error) {
	text, err := os.ReadFile(n.identityFile())
	if errors.Is(err, fs.ErrNotExist) {
		_, key, err = ed25519.GenerateKey(rand.Reader)
		return key, false, err
	}
	if err != nil {
		return nil, false, err
	}
	seed, err := hex.DecodeString(strings.TrimSpace(string(text)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, false, fmt.Errorf("%s is damaged; delete it to start with a new node identity", n.identityFile())
	}
	return ed25519.NewKeyFromSeed(seed), true, nil
}

// keepIdentity writes the key to disk, once.
func (n *Node) keepIdentity() {
	n.mu.Lock()
	kept := n.kept
	n.kept = true
	n.mu.Unlock()
	if kept {
		return
	}
	if err := os.WriteFile(n.identityFile(), []byte(hex.EncodeToString(n.key.Seed())+"\n"), 0o600); err != nil {
		n.log.Warn("the node's identity could not be kept; it starts with a new one next time", "error", err)
	}
}

// Close takes the node off the network.
func (n *Node) Close() {
	n.stop()
	n.listener.Close()
	n.mu.Lock()
	links := make([]*link.Link, 0, len(n.open))
	for l := range n.open {
		links = append(links, l)
	}
	unreached := n.inVain(n.cfg.Now()) >= reachableFor
	n.mu.Unlock()
	if unreached {
		os.Remove(n.identityFile())
	}
	for _, l := range links {
		l.Close()
	}
}

// Addr returns the address the node accepts links on.
func (n *Node) Addr() net.Addr { return n.listener.Addr() }

// The intervals of a running node.
const (
	syncInterval     = time.Minute
	joinInterval     = 5 * time.Second // while too few relays are known to send a request
	repairInterval   = 10 * time.Minute
	refreshInterval  = 6 * time.Hour
	firstMaintenance = 30 * time.Second // after start, once the directory had time to fill
	roundTimeout     = 5 * time.Minute
)

// Run keeps the node in step with the network until ctx ends: it syncs the directory, restores
// replicas and re-offers pinned sites, each on its own interval.
func (n *Node) Run(ctx context.Context) {
	// A failure that lasts is said once, and once more when it is over: a node that is offline
	// fails the same way every few seconds, and its log would hold nothing else.
	var said sync.Mutex
	failing := map[string]string{}
	round := func(name string, work func(context.Context) error) {
		bounded, cancel := context.WithTimeout(ctx, roundTimeout)
		defer cancel()
		err := work(bounded)
		if ctx.Err() != nil {
			return
		}
		now := ""
		if err != nil {
			now = err.Error()
		}
		said.Lock()
		before := failing[name]
		failing[name] = now
		said.Unlock()
		switch {
		case now != "" && now != before:
			n.log.Warn(name+" failed", "error", err)
		case now == "" && before != "":
			n.log.Info(name + " works again")
		}
	}
	var wg sync.WaitGroup
	every := func(first time.Duration, interval func() time.Duration, name string, work func(context.Context) error) {
		wg.Go(func() {
			timer := time.NewTimer(first)
			defer timer.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-timer.C:
					round(name, work)
					timer.Reset(interval())
				}
			}
		})
	}
	fixed := func(d time.Duration) func() time.Duration { return func() time.Duration { return d } }
	every(0, func() time.Duration {
		if len(n.others()) < onion.Hops {
			return joinInterval
		}
		return syncInterval
	}, "directory sync", n.Sync)
	every(firstMaintenance, fixed(refreshInterval), "refreshing pinned sites", n.Refresh)
	every(firstMaintenance, fixed(repairInterval), "replica repair", n.Repair)
	every(time.Minute, fixed(time.Minute), "closing idle links", func(context.Context) error {
		n.closeIdleLinks()
		return nil
	})
	every(0, fixed(measureInterval), "measuring the machine", func(context.Context) error {
		n.cfg.Governor.Measure()
		return nil
	})
	wg.Wait()
}

// Status describes the node for its owner.
type Status struct {
	Network     string
	Reachable   bool   // another node connected to this one lately
	Address     string // the address announced to the network
	Relays      int    // contributors known and alive, besides this node
	StoredBytes int64  // replicas kept for the network
	StoredSites int
	StoredLimit int64          // how many bytes of replicas the node keeps at most right now
	Unlimited   bool           // StoredLimit does not apply: the node keeps any amount
	Giving      governor.State // the traffic the node handles for others
	Pinned      []site.SlotID  // sites this node keeps alive
}

// Status reports the node's current state.
func (n *Node) Status() Status {
	address, known := n.publicAddr() // also before the node announced itself to anybody
	n.mu.Lock()
	status := Status{Network: n.cfg.Network, Reachable: n.reachable(n.cfg.Now())}
	if known {
		status.Address = address.String()
	}
	n.mu.Unlock()
	status.Relays = len(n.others())
	status.StoredBytes = n.replicas.Used()
	status.StoredSites = len(n.replicas.Slots())
	limit, limited := n.replicas.Limit()
	status.StoredLimit, status.Unlimited = limit, !limited
	status.Giving = n.cfg.Governor.State()
	for _, info := range n.pins.Slots() {
		status.Pinned = append(status.Pinned, info.Slot)
	}
	return status
}
