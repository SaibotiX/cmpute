package node

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/SaibotiX/cmpute/internal/directory"
	"github.com/SaibotiX/cmpute/internal/link"
)

const (
	dialTimeout = 10 * time.Second // to connect and complete the handshake
	callTimeout = 15 * time.Second // for one request to a peer that is not part of an onion path
	idleTimeout = 10 * time.Minute // after which an unused link is closed
	maxLinks    = 2048             // links a node keeps; beyond that it accepts no more

	// How long a node is avoided after it could not be reached, and after it was on a path that
	// failed without a clear culprit.
	avoidUnreachable = time.Minute
	avoidSuspect     = 15 * time.Second
)

// accept turns incoming connections into links until the listener closes.
func (n *Node) accept() {
	for {
		raw, err := n.listener.Accept()
		if err != nil {
			return
		}
		n.mu.Lock()
		crowded := len(n.open) >= maxLinks
		n.mu.Unlock()
		if crowded {
			raw.Close()
			continue
		}
		go func() {
			ctx, cancel := context.WithTimeout(n.running, dialTimeout)
			defer cancel()
			if conn, key, err := n.identity.Secure(ctx, raw, n.cfg.Network, false); err == nil {
				n.adopt(conn, key, true)
			}
		}()
	}
}

// adopt starts serving a secured connection. inbound says that the peer opened it. A link this
// node opened becomes the one it asks that peer on, unless it has one already; a link the peer
// opened only brings the peer's requests. Each side asks over a connection it made itself: that
// costs a second link between two nodes that use each other, and it is what lets a node see
// that others reach it for as long as they use it, however long links live.
func (n *Node) adopt(conn net.Conn, key ed25519.PublicKey, inbound bool) *link.Link {
	id := directory.IDOf(key)
	p := &peer{used: n.cfg.Now(), inbound: inbound && id != n.id}
	p.link = link.New(conn, key, n.handler(p, id, key, remoteIP(conn)))
	n.mu.Lock()
	if n.running.Err() != nil {
		n.mu.Unlock()
		p.link.Close()
		return p.link
	}
	n.open[p.link] = p
	if current := n.links[id]; !inbound && (current == nil || isDown(current.link)) {
		n.links[id] = p
	}
	if p.inbound {
		n.reached = p.used
	}
	n.mu.Unlock()
	if p.inbound {
		n.keepIdentity()
	}
	go func() {
		<-p.link.Done()
		n.mu.Lock()
		delete(n.open, p.link)
		if n.links[id] == p {
			delete(n.links, id)
		}
		n.mu.Unlock()
	}()
	return p.link
}

func isDown(l *link.Link) bool {
	select {
	case <-l.Done():
		return true
	default:
		return false
	}
}

func remoteIP(conn net.Conn) netip.Addr {
	if at, err := netip.ParseAddrPort(conn.RemoteAddr().String()); err == nil {
		return at.Addr().Unmap()
	}
	return netip.Addr{}
}

// handler serves the requests of one peer.
func (n *Node) handler(p *peer, id directory.NodeID, key ed25519.PublicKey, remote netip.Addr) link.Handler {
	return func(ctx context.Context, method uint8, payload []byte) (uint8, []byte) {
		n.mu.Lock()
		p.used = n.cfg.Now()
		if p.inbound {
			n.reached = p.used
		}
		n.mu.Unlock()
		if method == methodSync {
			return n.serveSync(ctx, key, remote, payload)
		}
		if !n.admit(ctx, len(payload)) {
			return link.Busy, nil
		}
		var (
			status uint8
			reply  []byte
		)
		if method == methodOnion {
			status, reply = n.serveOnion(ctx, id, remote, payload)
		} else {
			status, reply = n.serveReplica(ctx, id, method, payload)
		}
		n.cfg.Governor.Spend(len(reply))
		return status, reply
	}
}

// dial opens a link to an address. With want set, the node that answers must be that one.
func (n *Node) dial(ctx context.Context, address string, want *directory.NodeID) (*link.Link, error) {
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	var dialer net.Dialer
	raw, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	conn, key, err := n.identity.Secure(ctx, raw, n.cfg.Network, true)
	if err != nil {
		return nil, err
	}
	id := directory.IDOf(key)
	if id == n.id {
		conn.Close()
		return nil, fmt.Errorf("%s is this node itself", address)
	}
	if want != nil && id != *want {
		conn.Close()
		return nil, fmt.Errorf("a different node than expected answered at %s", address)
	}
	return n.adopt(conn, key, false), nil
}

// connect returns the link to a contributor, opening one if there is none.
func (n *Node) connect(ctx context.Context, d *directory.Descriptor) (*link.Link, error) {
	id := d.ID()
	if id == n.id {
		return nil, errors.New("a node does not connect to itself")
	}
	n.mu.Lock()
	if p := n.links[id]; p != nil {
		p.used = n.cfg.Now()
		n.mu.Unlock()
		return p.link, nil
	}
	n.mu.Unlock()
	l, err := n.dial(ctx, d.Addr.String(), &id)
	if err != nil {
		n.shun(id, avoidUnreachable)
		return nil, err
	}
	return l, nil
}

// probe checks that the node of a descriptor answers at the address the descriptor names. A link
// that already exists proves nothing about that address, so probe always dials.
func (n *Node) probe(ctx context.Context, d *directory.Descriptor) error {
	id := d.ID()
	l, err := n.dial(ctx, d.Addr.String(), &id)
	if err != nil {
		return err
	}
	n.release(l)
	return nil
}

// release closes a link this node opened unless it is the one it asks its peer on. Probes and
// first contacts dial without knowing whether a link exists; the extra one must not linger.
func (n *Node) release(l *link.Link) {
	id := directory.IDOf(l.Peer())
	n.mu.Lock()
	spare := n.links[id] == nil || n.links[id].link != l
	n.mu.Unlock()
	if spare {
		l.Close()
	}
}

// send makes one request to a contributor. The link in use may have been closed by the other
// side a moment ago, as idle links are; then a new one is opened and the request sent again.
func (n *Node) send(ctx context.Context, d *directory.Descriptor, method uint8, payload []byte) (uint8, []byte, error) {
	for retried := false; ; retried = true {
		l, err := n.connect(ctx, d)
		if err != nil {
			return 0, nil, err
		}
		status, reply, err := l.Call(ctx, method, payload)
		if !errors.Is(err, link.ErrClosed) || retried {
			return status, reply, err
		}
		n.mu.Lock()
		if p := n.links[d.ID()]; p != nil && p.link == l {
			delete(n.links, d.ID())
		}
		n.mu.Unlock()
	}
}

// call is send with a time limit, for requests that are not part of an onion path and so have
// no deadline of their own. A contributor that does not answer in time is avoided for a while,
// so that one frozen replica slows down one request and not every request. What is sent this way
// is sent for others, as an exit or in repair, and counts towards what the node gives.
func (n *Node) call(ctx context.Context, d *directory.Descriptor, method uint8, payload []byte) (uint8, []byte, error) {
	bounded, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	n.cfg.Governor.Spend(len(payload))
	status, reply, err := n.send(bounded, d, method, payload)
	n.cfg.Governor.Spend(len(reply))
	if err != nil && ctx.Err() == nil {
		n.shun(d.ID(), avoidUnreachable)
	}
	return status, reply, err
}

// shun makes the node avoid a contributor for a while.
func (n *Node) shun(id directory.NodeID, duration time.Duration) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if until := n.cfg.Now().Add(duration); until.After(n.avoid[id]) {
		n.avoid[id] = until
	}
}

// others returns every contributor alive in the directory except this node.
func (n *Node) others() []*directory.Descriptor {
	nodes := n.dir.Nodes()
	others := nodes[:0]
	for _, d := range nodes {
		if d.ID() != n.id {
			others = append(others, d)
		}
	}
	return others
}

// relays returns the contributors this node prefers to use right now: all others except the
// ones it avoids.
func (n *Node) relays() []*directory.Descriptor {
	nodes := n.others()
	now := n.cfg.Now()
	n.mu.Lock()
	defer n.mu.Unlock()
	usable := nodes[:0]
	for _, d := range nodes {
		if until, avoided := n.avoid[d.ID()]; !avoided || !now.Before(until) {
			usable = append(usable, d)
		}
	}
	return usable
}

// closeIdleLinks closes links nobody used for a while, and forgets what has run its course: upload
// budgets that are full again and nodes that no longer need avoiding.
func (n *Node) closeIdleLinks() {
	now := n.cfg.Now()
	var idle []*link.Link
	n.mu.Lock()
	for l, p := range n.open {
		if now.Sub(p.used) >= idleTimeout {
			idle = append(idle, l)
		}
	}
	for addr, b := range n.budgets {
		if b.level(now, n.cfg.Allowance) >= float64(n.cfg.Allowance) {
			delete(n.budgets, addr)
		}
	}
	for id, until := range n.avoid {
		if !now.Before(until) {
			delete(n.avoid, id)
		}
	}
	n.mu.Unlock()
	for _, l := range idle {
		l.Close()
	}
}

// each runs work for every item, at most limit at a time, and waits for all of them.
func each[T any](items []T, limit int, work func(T)) {
	var wg sync.WaitGroup
	slots := make(chan struct{}, limit)
	for _, item := range items {
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			work(item)
		})
	}
	wg.Wait()
}
