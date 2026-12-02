package node

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/SaibotiX/cmpute/internal/directory"
	"github.com/SaibotiX/cmpute/internal/link"
	"github.com/SaibotiX/cmpute/internal/wire"
)

const (
	reissueInterval  = time.Hour     // a node signs a new descriptor this often
	onionKeyLifetime = 6 * time.Hour // then a new onion key replaces the one being announced
	syncPartners     = 3             // nodes asked for news in one sync
	newsLimit        = 256           // descriptors per reply
	syncRounds       = 16            // replies taken from one partner in one sync
	probeParallel    = 16            // new contributors verified at a time
	probesPerAddress = 2             // new contributors verified at one address per batch of news
	observations     = 8             // sync partners remembered for telling this node's address
	maxDigest        = link.MaxPayload - 1 - directory.DescriptorSize

	// reachableFor is how long a node counts as reachable after another node used a link it had
	// opened to it. announceRetry is how often a node that nobody reaches offers itself again:
	// each offer makes the partner try to connect, so a node behind a router that forwards no
	// port must not ask all the time. releaseAfter is how long nobody may have come before a
	// node gives up what it keeps for the network: by then no directory lists it any more, and
	// the sites it held have long been restored elsewhere.
	reachableFor  = 15 * time.Minute
	announceRetry = 15 * time.Minute
	releaseAfter  = 24 * time.Hour
)

// rotateOnionKey replaces the announced onion key. The previous key is honoured until the next
// rotation, longer than any descriptor naming it lives; after that, packets recorded on the wire
// can no longer be opened even with this node's keys.
func (n *Node) rotateOnionKey() error {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	n.onionKeys = append([]*ecdh.PrivateKey{key}, n.onionKeys...)
	n.onionKeys = n.onionKeys[:min(2, len(n.onionKeys))]
	n.rotated = n.cfg.Now()
	n.self = nil
	return nil
}

// publicAddr is the address this node announces: the configured one, or the address most sync
// partners saw it from, with the port it listens on.
func (n *Node) publicAddr() (netip.AddrPort, bool) {
	if n.cfg.Advertise != "" {
		addr, err := netip.ParseAddrPort(n.cfg.Advertise)
		return addr, err == nil
	}
	listening, err := netip.ParseAddrPort(n.listener.Addr().String())
	if err != nil {
		return netip.AddrPort{}, false
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	// On a tie the older observation stands: a partner that disagrees has to outnumber the rest.
	votes, best := map[netip.Addr]int{}, netip.Addr{}
	for _, o := range n.observed {
		votes[o.addr]++
		if votes[o.addr] > votes[best] {
			best = o.addr
		}
	}
	return netip.AddrPortFrom(best, listening.Port()), best.IsValid()
}

// An observation is the address one sync partner sees this node at.
type observation struct {
	by   directory.NodeID
	addr netip.Addr
}

// descriptor returns this node's current descriptor, issuing a new one when the last has aged,
// the address changed or the onion key was rotated. It is nil while the node does not know its
// public address.
func (n *Node) descriptor() *directory.Descriptor {
	addr, ok := n.publicAddr()
	if !ok {
		return nil
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	now := n.cfg.Now()
	if n.self == nil || n.self.Addr != addr || now.Sub(n.self.Issued) >= reissueInterval {
		n.self = directory.Issue(n.key, [32]byte(n.onionKeys[0].PublicKey().Bytes()), addr, now)
		// A node is part of its own directory: it can be responsible for a slot itself, and it
		// is from here that the first node of a network is handed to the second.
		n.dir.Add(n.self)
	}
	return n.self
}

// A partner is a node to sync with: a known contributor, or a seed known only by address.
type partner struct {
	known   *directory.Descriptor
	address string
	id      *directory.NodeID
}

func parseSeed(seed string) (partner, error) {
	name, address, pinned := strings.Cut(seed, "@")
	if !pinned {
		return partner{address: seed}, nil
	}
	raw, err := hexID(name)
	if err != nil {
		return partner{}, fmt.Errorf("seed %q: the part before @ must be a node ID of 64 hex digits", seed)
	}
	return partner{address: address, id: &raw}, nil
}

// partners picks the nodes for one sync: known contributors at random, and the seeds as long as
// too few contributors are known.
func (n *Node) partners() ([]partner, error) {
	known := n.relays()
	shuffle(known)
	var chosen []partner
	for _, d := range known[:min(syncPartners, len(known))] {
		chosen = append(chosen, partner{known: d})
	}
	if len(chosen) < syncPartners {
		for _, seed := range n.cfg.Seeds {
			p, err := parseSeed(seed)
			if err != nil {
				return nil, err
			}
			already := slices.ContainsFunc(chosen, func(c partner) bool {
				return c.known != nil && c.known.Addr.String() == p.address
			})
			if !already {
				chosen = append(chosen, p)
			}
		}
	}
	return chosen, nil
}

// reachable reports whether another node connected to this one lately; callers hold the lock.
// The node goes by what it sees arrive and not by what a partner tells it: a partner that only
// said so could make a node behind a router believe it is a contributor, announce itself all the
// time and keep an identity it should forget.
func (n *Node) reachable(now time.Time) bool {
	return !n.reached.IsZero() && now.Sub(n.reached) < reachableFor
}

// inVain reports for how long this node has offered itself without anybody coming: the time
// since the first offer a partner heard and no node answered by connecting. It is zero while
// there is no such offer, also when no partner can be asked at all: a node alone in its network
// has no reason to think that it cannot be reached. Callers hold the lock.
func (n *Node) inVain(now time.Time) time.Duration {
	if n.unheeded.IsZero() || !n.unheeded.After(n.reached) {
		return 0
	}
	return now.Sub(n.unheeded)
}

// offer returns the descriptor this node announces to a sync partner now, or nil. A node that
// others reach announces itself at every sync, which is also how its new descriptors spread. A
// node that nobody reaches does so only every announceRetry.
func (n *Node) offer() *directory.Descriptor {
	now := n.cfg.Now()
	n.mu.Lock()
	due := n.reachable(now) || !now.Before(n.retry)
	n.mu.Unlock()
	if !due {
		return nil
	}
	return n.descriptor()
}

// Sync exchanges directory news with a few nodes. The node announces itself on the way and
// learns from the answers at which address the network sees it. A partner that can connect to
// that address lists the node as a contributor, and other nodes then use it as a relay and a
// replica.
func (n *Node) Sync(ctx context.Context) error {
	n.mu.Lock()
	rotate := n.cfg.Now().Sub(n.rotated) >= onionKeyLifetime
	n.mu.Unlock()
	if rotate {
		if err := n.rotateOnionKey(); err != nil {
			return err
		}
	}
	partners, err := n.partners()
	if err != nil {
		return err
	}
	if len(partners) == 0 {
		return nil // the first node of a network: there is nobody to ask until others join it
	}
	var (
		reached int
		offered bool
		last    error
	)
	for _, p := range partners {
		announced, err := n.syncWith(ctx, p)
		offered = offered || announced
		if err != nil {
			last = err
			continue
		}
		reached++
	}
	if offered {
		// Every partner of this round had its chance. If none connected, the next offer waits.
		now := n.cfg.Now()
		n.mu.Lock()
		if !n.reachable(now) {
			n.retry = now.Add(announceRetry)
		}
		n.mu.Unlock()
	}
	if reached == 0 {
		return fmt.Errorf("none of %d nodes could be reached: %w", len(partners), last)
	}
	return nil
}

// syncRequest is what this node sends to exchange directory news: the descriptor it announces,
// if any, and a digest of the contributors it knows.
func (n *Node) syncRequest(announced *directory.Descriptor) []byte {
	var w wire.Writer
	if announced != nil {
		w.U8(1)
		w.Raw(announced.Encode())
	} else {
		w.U8(0)
	}
	digest := n.dir.Digest()
	w.Raw(digest[:min(len(digest), maxDigest)])
	return w.Bytes()
}

// syncWith exchanges news with one partner and reports whether this node announced itself to it.
func (n *Node) syncWith(ctx context.Context, p partner) (offered bool, err error) {
	var l *link.Link
	if p.known != nil {
		l, err = n.connect(ctx, p.known)
	} else {
		l, err = n.dial(ctx, p.address, p.id)
	}
	if err != nil {
		return false, err
	}
	defer n.release(l)
	by := directory.IDOf(l.Peer())
	for range syncRounds {
		// A partner hears the offer once, however often it is asked: each time it would try to
		// connect to this node.
		var announced *directory.Descriptor
		if !offered {
			announced = n.offer()
			offered = announced != nil
		}
		sent := n.cfg.Now()
		callCtx, cancel := context.WithTimeout(ctx, callTimeout)
		status, reply, err := l.Call(callCtx, methodSync, n.syncRequest(announced))
		cancel()
		if err != nil {
			return offered, err
		}
		if status != link.OK {
			return offered, fmt.Errorf("the node refused to sync (status %d)", status)
		}
		r := wire.NewReader(reply)
		var seen [16]byte
		r.Fill(seen[:])
		more := r.U8() == 1
		news := r.Rest()
		if r.Err() != nil || len(news)%directory.DescriptorSize != 0 {
			return offered, errors.New("the node sent a malformed sync reply")
		}
		n.mu.Lock()
		// A partner has one say, however many replies it gives: otherwise a single one that keeps
		// a sync going could announce this node at an address of its choosing.
		n.observed = slices.DeleteFunc(n.observed, func(o observation) bool { return o.by == by })
		n.observed = append(n.observed, observation{by, netip.AddrFrom16(seen).Unmap()})
		n.observed = n.observed[max(0, len(n.observed)-observations):]
		if announced != nil && !n.unheeded.After(n.reached) {
			n.unheeded = sent // the partner heard it; whoever comes from now on answers it
		}
		n.mu.Unlock()
		n.learn(ctx, news)

		// Go again while the partner has more, and once more when this reply taught the node the
		// address it can now announce.
		if !more && (offered || n.offer() == nil) {
			break
		}
	}
	return offered, nil
}

// learn takes in descriptors a partner sent. A newer issue from a known node at its known address
// is taken as it is; a new node or address only after this node connected to it. On the public
// network one batch causes at most a few connections to any one address, so a partner cannot
// turn this node's diligence against a third party.
func (n *Node) learn(ctx context.Context, news []byte) {
	var unverified []*directory.Descriptor
	perAddress := map[netip.Addr]int{}
	for ; len(news) > 0; news = news[directory.DescriptorSize:] {
		d, err := directory.Decode(news[:directory.DescriptorSize])
		if err != nil || d.ID() == n.id {
			continue
		}
		switch n.dir.Judge(d) {
		case directory.Refresh:
			n.dir.Add(d)
		case directory.Verify:
			perAddress[d.Addr.Addr()]++
			if n.cfg.Network != MainNetwork || perAddress[d.Addr.Addr()] <= probesPerAddress {
				unverified = append(unverified, d)
			}
		}
	}
	each(unverified, probeParallel, func(d *directory.Descriptor) {
		if err := n.probe(ctx, d); err == nil {
			n.dir.Add(d)
		}
	})
}

// serveSync answers a sync request: it takes in the caller's descriptor, if it sent one and can
// be reached at the address in it, and returns the address it sees the caller at and what the
// caller's digest lacks.
func (n *Node) serveSync(ctx context.Context, caller ed25519.PublicKey, remote netip.Addr, payload []byte) (uint8, []byte) {
	r := wire.NewReader(payload)
	announces := r.U8()
	var announced *directory.Descriptor
	if announces == 1 {
		d, err := directory.Decode(r.Raw(directory.DescriptorSize))
		if err != nil || !bytes.Equal(d.Identity[:], caller) {
			return statusRefused, nil
		}
		announced = d
	}
	digest := r.Rest()
	if r.Err() != nil || announces > 1 {
		return statusRefused, nil
	}
	n.descriptor() // a node lists itself among the news it gives
	if announced != nil {
		// The caller is listed only if it is there when this node asks. For a new node or a new
		// address that takes a connection to the address announced. For a newer descriptor of a
		// listed node an answer will do, over the link this node has to it or a new one: taken
		// at its word, a contributor that went behind a router would stay listed for as long as
		// it runs, since it goes on announcing itself.
		switch n.dir.Judge(announced) {
		case directory.Refresh:
			if n.answers(ctx, announced) {
				n.dir.Add(announced)
			}
		case directory.Verify:
			if n.probe(ctx, announced) == nil {
				n.dir.Add(announced)
			}
		}
	}
	news, more, err := n.dir.News(digest, newsLimit)
	if err != nil {
		return statusRefused, nil
	}
	var reply wire.Writer
	seen := remote.As16()
	reply.Raw(seen[:])
	reply.U8(flag(more))
	for _, d := range news {
		reply.Raw(d.Encode())
	}
	return link.OK, reply.Bytes()
}

func flag(set bool) uint8 {
	if set {
		return 1
	}
	return 0
}
