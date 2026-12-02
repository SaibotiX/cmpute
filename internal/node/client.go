package node

import (
	"container/list"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/SaibotiX/cmpute/internal/directory"
	"github.com/SaibotiX/cmpute/internal/link"
	"github.com/SaibotiX/cmpute/internal/onion"
	"github.com/SaibotiX/cmpute/internal/site"
	"github.com/SaibotiX/cmpute/internal/store"
)

const (
	attempts    = 4   // paths tried for one request before it fails
	cacheBlocks = 512 // blocks of sites being read that are kept in memory

	// unvouched is how many requests in a row may end without a reply that a relay of the path
	// vouches for, an unreadable reply or none in time, before the entry relay they went through
	// is given up. It is below attempts, so that the request that meets such an entry relay still
	// gets through, and above one, so that a single relay further down cannot make a node change
	// its entry by spoiling or keeping what it carries.
	unvouched = 3

	// requestTimeout is how long one path may take to answer. A relay that swallows requests
	// then costs a wait, not a hang.
	requestTimeout = time.Minute
)

// What a request to the network can end in, besides an answer.
var (
	ErrFewRelays  = errors.New("too few contributors are known to hide a request")
	ErrNotFound   = errors.New("the network does not have it")
	ErrStale      = errors.New("the network already holds a newer version")
	ErrOverBudget = errors.New("the upload allowance of a node that others cannot reach is used up")
	ErrBusy       = errors.New("the contributors this request needs are at their limit; try again in a moment")
	ErrClock      = errors.New("the relays reject this node's requests as outdated: is this computer's clock right?")
)

// randomIndex returns a uniformly random index below n from the system's secure source. Paths
// must not be predictable.
func randomIndex(n int) int {
	var b [8]byte
	rand.Read(b[:])
	return int(binary.BigEndian.Uint64(b[:]) % uint64(n))
}

func shuffle[T any](items []T) {
	for i := len(items) - 1; i > 0; i-- {
		j := randomIndex(i + 1)
		items[i], items[j] = items[j], items[i]
	}
}

func hexID(text string) (directory.NodeID, error) {
	var id directory.NodeID
	raw, err := hex.DecodeString(strings.TrimSpace(text))
	if err != nil || len(raw) != len(id) {
		return id, errors.New("not a node ID")
	}
	return directory.NodeID(raw), nil
}

// The guard is the one relay all of this node's requests enter through. Keeping it for as long
// as it lives means only one relay ever sees this node send requests, instead of a new one,
// possibly hostile, each time.
func (n *Node) guardFile() string { return filepath.Join(n.cfg.Dir, "guard") }

func (n *Node) loadGuard() {
	if text, err := os.ReadFile(n.guardFile()); err == nil {
		if id, err := hexID(string(text)); err == nil {
			n.guard = id
		}
	}
}

// answers reports whether a contributor replies when it is asked something itself, as opposed to
// something it has to pass on. It is asked for directory news, which every node may ask for; the
// reply is not used. The question is this node's own and no part of what it gives to others.
func (n *Node) answers(ctx context.Context, d *directory.Descriptor) bool {
	bounded, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	_, _, err := n.send(bounded, d, methodSync, n.syncRequest(nil))
	return err == nil
}

// dropGuard gives up a guard that failed; the next request chooses another. What the node held
// against it is forgotten with it, should it ever be chosen again.
func (n *Node) dropGuard(id directory.NodeID) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.guard == id {
		n.guard = directory.NodeID{}
	}
	if n.limited.entry == id {
		n.limited = overload{}
	}
}

// path picks the three relays of a request: the guard, then two at random, from different
// network groups where the network allows.
func (n *Node) path() ([onion.Hops]*directory.Descriptor, error) {
	var path [onion.Hops]*directory.Descriptor
	relays := n.relays()
	if len(relays) < onion.Hops {
		// Avoiding a relay is a preference. When it leaves too few, a relay that failed a
		// moment ago is still better than no path at all.
		relays = n.others()
	}
	if len(relays) < onion.Hops {
		return path, fmt.Errorf("%w: %d known, %d needed", ErrFewRelays, len(relays), onion.Hops)
	}
	shuffle(relays)
	n.mu.Lock()
	guard := n.guard
	n.mu.Unlock()
	for _, d := range relays {
		if d.ID() == guard {
			path[0] = d
		}
	}
	if path[0] == nil {
		path[0] = relays[0]
		guard = path[0].ID()
		n.mu.Lock()
		n.guard = guard
		n.mu.Unlock()
		if err := os.WriteFile(n.guardFile(), []byte(hex.EncodeToString(guard[:])+"\n"), 0o600); err != nil {
			n.log.Warn("the entry relay could not be remembered", "error", err)
		}
	}
	chosen := 1
	groups := map[netip.Prefix]bool{directory.Group(path[0].Addr.Addr()): true}
	for _, diverse := range []bool{true, false} {
		for _, d := range relays {
			group := directory.Group(d.Addr.Addr())
			taken := d == path[0] || d == path[1]
			if chosen == onion.Hops || taken || (diverse && groups[group]) {
				continue
			}
			path[chosen], groups[group] = d, true
			chosen++
		}
	}
	return path, nil
}

// request sends one command through three relays and returns the exit's answer. A path that
// fails is replaced, and the relay that seems responsible is avoided for a while.
func (n *Node) request(ctx context.Context, class int, command []byte) (answer uint8, data []byte, err error) {
	var (
		last    error
		expired int
		doubts  int              // requests in a row that ended without a reply a relay vouches for
		doubted directory.NodeID // the entry relay they went through
		moved   bool             // the entry relay was given up for staying at its limit
	)
	for attempt := 0; attempt < attempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return 0, nil, err
		}
		path, err := n.path()
		if err != nil {
			return 0, nil, err
		}
		var hops [onion.Hops]onion.Hop
		for i, d := range path {
			hops[i] = onion.Hop{ID: d.ID(), Key: d.Onion}
		}
		packet, opener, err := onion.Build(hops, class, command, onion.Expiry(n.cfg.Now()))
		if err != nil {
			return 0, nil, err // no other path helps: the directory lists only keys that can be used
		}
		entry := path[0].ID()
		// doubt counts a request that ended without a reply a relay vouches for. Any relay of the
		// path may be the cause. The two picked for this request are avoided for a moment; when
		// requests through others fare no better, what the failures share is the entry relay.
		doubt := func() {
			for _, d := range path[1:] {
				n.shun(d.ID(), avoidSuspect)
			}
			if doubted != entry {
				doubts, doubted = 0, entry
			}
			if doubts++; doubts == unvouched {
				n.shun(entry, avoidSuspect)
				n.dropGuard(entry)
			}
		}
		if _, err := n.connect(ctx, path[0]); err != nil {
			n.dropGuard(entry)
			last = fmt.Errorf("the entry relay cannot be reached: %w", err)
			continue
		}
		bounded, cancel := context.WithTimeout(ctx, requestTimeout)
		status, reply, err := n.send(bounded, path[0], methodOnion, packet)
		cancel()
		if ctx.Err() != nil {
			return 0, nil, ctx.Err()
		}
		if errors.Is(err, context.DeadlineExceeded) {
			// Some relay of the path kept the request, and the silence does not say which. The
			// entry relay is asked directly: one that keeps silent then too is given up at once,
			// and one that answers is no likelier the culprit than the relays behind it.
			answered := n.answers(ctx, path[0])
			if ctx.Err() != nil {
				return 0, nil, ctx.Err()
			}
			if answered {
				doubt()
			} else {
				n.dropGuard(entry)
			}
			last = errors.New("the path did not answer in time")
			continue
		}
		if err == nil && status == link.Busy {
			// The entry relay gives what its owner's machine can spare, and right now that is
			// used up. It is not at fault and it will pass: the node keeps the relay and asks
			// again in a moment.
			last = ErrBusy
			if attempt < attempts-1 {
				if pause(ctx, busyPause) != nil {
					return 0, nil, ctx.Err()
				}
				continue
			}
			// The request got nowhere. When requests have got nowhere through this relay for
			// longer than the node's patience, it enters elsewhere from now on, and this request
			// starts over there, once.
			if n.overloaded(entry) && !moved {
				n.shun(entry, avoidSuspect)
				n.dropGuard(entry)
				moved, attempt = true, -1
			}
			continue
		}
		if err != nil || status != link.OK {
			n.shun(entry, avoidSuspect)
			n.dropGuard(entry)
			last = errors.New("the entry relay did not carry the request")
			continue
		}
		n.relieved(entry)
		hop, payload, err := opener.Open(reply)
		if err != nil || len(payload) == 0 {
			doubt() // any relay of the path may have spoiled the reply
			last = errors.New("the reply was damaged on its way back")
			continue
		}
		doubts = 0
		code, data := payload[0], payload[1:]
		if hop == onion.Hops-1 && code == answerBusy {
			// The exit found nobody who could say: contributors that may hold what was asked for
			// are at their limit. Nobody is at fault, and a moment later it may be otherwise.
			last = ErrBusy
			if attempt < attempts-1 && pause(ctx, busyPause) != nil {
				return 0, nil, ctx.Err()
			}
			continue
		}
		if hop == onion.Hops-1 {
			return code, data, nil
		}
		// A relay before the exit says why the request went no further.
		switch {
		case code == answerOverBudget && hop == 0:
			return 0, nil, ErrOverBudget
		case code == answerExpired:
			// Either this node's clock is wrong or that relay's. A relay further down the path,
			// reached through others that found the packet valid, is the likelier culprit. An
			// entry relay is only given up, not avoided: if the next ones agree with it, the
			// clock that is wrong is this node's.
			expired++
			if hop == 0 {
				n.dropGuard(entry)
			} else {
				n.shun(path[hop].ID(), avoidSuspect)
			}
		case code == answerUnreachable:
			n.shun(path[hop+1].ID(), avoidUnreachable)
		default:
			// The next relay broke the link, turned the packet away or is at its limit, and the
			// relay before it says so. Only that one is avoided: nothing points at a relay further
			// on, and avoiding bystanders soon leaves a small network without relays to choose.
			n.shun(path[hop+1].ID(), avoidSuspect)
		}
		last = fmt.Errorf("relay %d of the path could not pass the request on", hop+1)
	}
	if expired == attempts {
		return 0, nil, ErrClock
	}
	if errors.Is(last, ErrBusy) {
		return 0, nil, ErrBusy
	}
	if usable, known := len(n.relays()), len(n.others()); usable < onion.Hops {
		return 0, nil, fmt.Errorf("%w: %d of the %d known can be used right now, %d are needed",
			ErrFewRelays, usable, known, onion.Hops)
	}
	return 0, nil, fmt.Errorf("the request failed on %d different paths: %w", attempts, last)
}

// fetchRecord returns the newest version of a slot this node can learn of: from the network, from
// what it stores itself, or from what it saw earlier. A version once seen is never replaced by an
// older one, so a relay cannot roll a site back.
func (n *Node) fetchRecord(ctx context.Context, slot site.SlotID) (*site.Record, error) {
	newest := n.pins.Record(slot)
	consider := func(record *site.Record) {
		if record != nil && (newest == nil || record.Seq > newest.Seq) {
			newest = record
		}
	}
	consider(n.replicas.Record(slot))
	n.mu.Lock()
	consider(n.newest[slot])
	n.mu.Unlock()

	answer, data, err := n.request(ctx, onion.Small, append([]byte{commandGetRecord}, slot[:]...))
	switch {
	case err != nil && newest == nil:
		return nil, err
	case err == nil && answer == answerOK:
		if record, err := site.DecodeRecord(data); err == nil && record.Slot() == slot {
			consider(record)
		}
	}
	if newest == nil {
		return nil, ErrNotFound
	}
	n.mu.Lock()
	n.newest[slot] = newest
	n.mu.Unlock()
	return newest, nil
}

// fetchBlock returns a stored block of a slot: from memory, from this node's own stores, or from
// the network. An exit that returns something else than the block asked for is not believed.
func (n *Node) fetchBlock(ctx context.Context, slot site.SlotID, id site.BlockID) ([]byte, error) {
	if block := n.cache.get(id); block != nil {
		return block, nil
	}
	for _, s := range []*store.Store{n.pins, n.replicas} {
		if block, err := s.Block(slot, id); err == nil && block != nil {
			return block, nil
		}
	}
	command := append(append([]byte{commandGetBlock}, slot[:]...), id[:]...)
	var last error = ErrNotFound
	for range attempts {
		answer, data, err := n.request(ctx, onion.Small, command)
		if err != nil {
			return nil, err
		}
		if answer == answerOK && site.IDOf(data) == id {
			n.cache.put(id, data)
			return data, nil
		}
		if answer != answerNotFound {
			last = errors.New("an exit answered with a block that was not asked for")
		}
	}
	return nil, last
}

// storeRecord offers a record to the replicas of its slot. It returns how many accepted it and
// which of its blocks at least one of them still lacks.
func (n *Node) storeRecord(ctx context.Context, record *site.Record) (accepted int, missing []bool, err error) {
	answer, data, err := n.request(ctx, onion.Large, append([]byte{commandPutRecord}, record.Encode()...))
	switch {
	case err != nil:
		return 0, nil, err
	case answer == answerStale:
		return 0, nil, ErrStale
	case answer != answerOK || len(data) == 0:
		return 0, nil, errors.New("the exit could not offer the site to its replicas")
	}
	missing, ok := unpackBits(data[1:], len(record.Blocks))
	if !ok {
		return 0, nil, errors.New("the exit answered out of protocol")
	}
	return int(data[0]), missing, nil
}

// storeBlock hands a block to the replicas of a slot that wait for it.
func (n *Node) storeBlock(ctx context.Context, slot site.SlotID, block []byte) error {
	command := append(append([]byte{commandPutBlock}, slot[:]...), block...)
	answer, _, err := n.request(ctx, onion.Large, command)
	if err == nil && answer != answerOK {
		err = errors.New("the exit could not pass the block to the replicas")
	}
	return err
}

// A Site is one version of a site, open for reading.
type Site struct {
	Address site.Address
	Seq     uint64
	reader  *site.Reader
}

// Open finds the newest version of a site and prepares it for reading. Blocks are fetched when a
// read first needs them.
func (n *Node) Open(ctx context.Context, address site.Address) (*Site, error) {
	record, err := n.fetchRecord(ctx, address.Slot)
	if err != nil {
		return nil, err
	}
	reader, err := site.NewReader(ctx, len(record.Blocks), func(ctx context.Context, index int) ([]byte, error) {
		stored, err := n.fetchBlock(ctx, address.Slot, record.Blocks[index])
		if err != nil {
			return nil, err
		}
		return address.Open(stored)
	})
	if err != nil {
		return nil, err
	}
	return &Site{Address: address, Seq: record.Seq, reader: reader}, nil
}

// Size reports the length of a file and whether the site has it.
func (s *Site) Size(name string) (int64, bool) { return s.reader.Size(name) }

// ReadAt reads from a file like io.ReaderAt.
func (s *Site) ReadAt(ctx context.Context, name string, p []byte, off int64) (int, error) {
	return s.reader.ReadAt(ctx, name, p, off)
}

// A blockCache keeps the most recently used blocks in memory. Nothing a node merely reads is
// written to its disk.
type blockCache struct {
	mu       sync.Mutex
	capacity int
	order    *list.List // most recently used first; values are site.BlockID
	entries  map[site.BlockID]cached
}

type cached struct {
	block []byte
	at    *list.Element
}

func newBlockCache(capacity int) *blockCache {
	return &blockCache{capacity: capacity, order: list.New(), entries: map[site.BlockID]cached{}}
}

func (c *blockCache) get(id site.BlockID) []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[id]
	if !ok {
		return nil
	}
	c.order.MoveToFront(entry.at)
	return entry.block
}

func (c *blockCache) put(id site.BlockID, block []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.entries[id]; ok {
		return
	}
	c.entries[id] = cached{block: block, at: c.order.PushFront(id)}
	for len(c.entries) > c.capacity {
		oldest := c.order.Back()
		delete(c.entries, c.order.Remove(oldest).(site.BlockID))
	}
}
