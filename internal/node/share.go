package node

import (
	"context"
	"time"

	"github.com/SaibotiX/cmpute/internal/directory"
)

// What a node does for others it does within the share of the machine its governor allows.
// Every byte of a request it serves, of the answer, and of what it sends and receives to produce
// that answer is counted. The directory is exempt: without it the node is no part of the
// network. So are the node's own requests, which its owner decides about.

const (
	// measureInterval is how often the governor looks at the machine.
	measureInterval = 5 * time.Second

	// busyPause is how long a node waits before it asks an entry relay again that was at its
	// limit. entryPatience is for how long requests may get nowhere through such a relay, every
	// try of each turned away and none carried in between, before the node chooses another.
	// Relays reach their limit whenever their owners use their machines, and a node that left
	// each time would soon have entered through many relays, any of which may be hostile. But a
	// relay that answers "not now" for ever must not hold a node for ever either.
	busyPause     = 2 * time.Second
	entryPatience = 10 * time.Minute
)

// admit decides about a request a peer asks this node to serve: it goes ahead at once, after the
// wait the governor asks for, or not at all. A peer that stops waiting gets no service either.
func (n *Node) admit(ctx context.Context, size int) bool {
	wait, ok := n.cfg.Governor.Admit(size)
	if !ok {
		return false
	}
	return wait == 0 || pause(ctx, wait) == nil
}

// pace holds back work nobody is waiting for, such as repair, until the node is no longer ahead
// of its rate. Asked before every piece of such work, it keeps the node from sending faster than
// its owner agreed to, and from turning others away for the sake of its own housekeeping.
func (n *Node) pace(ctx context.Context) error {
	if ahead := n.cfg.Governor.Ahead(); ahead > 0 {
		return pause(ctx, ahead)
	}
	return ctx.Err()
}

func pause(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// An overload is an entry relay through which requests got nowhere because it was at its limit,
// and since when.
type overload struct {
	entry directory.NodeID
	since time.Time
}

// overloaded notes that a request got nowhere through the entry relay, which turned every try of
// it away, and reports whether that has been so for longer than entryPatience.
func (n *Node) overloaded(entry directory.NodeID) bool {
	now := n.cfg.Now()
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.limited.entry != entry || n.limited.since.IsZero() {
		n.limited = overload{entry, now}
	}
	return now.Sub(n.limited.since) >= entryPatience
}

// relieved notes that the entry relay carried a request.
func (n *Node) relieved(entry directory.NodeID) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.limited.entry == entry {
		n.limited = overload{}
	}
}
