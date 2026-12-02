package node

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/SaibotiX/cmpute/internal/directory"
	"github.com/SaibotiX/cmpute/internal/link"
	"github.com/SaibotiX/cmpute/internal/onion"
	"github.com/SaibotiX/cmpute/internal/site"
)

// DefaultAllowance is what a relay lets a node upload that is not a contributor, because no
// other node can reach it: this many bytes at once, regained over a day. It is room for two
// sites of the largest size. Contributors are not metered, because their own uploads cannot be
// told from the ones they relay, and reading is never metered.
const DefaultAllowance = 2 * site.MaxBlocks * site.BlockSize

// A budget is what is left of the allowance of one client address at this relay.
type budget struct {
	bytes float64
	at    time.Time
}

// level is the budget at a moment: what was left, plus what was regained since, up to allowance.
func (b *budget) level(now time.Time, allowance int64) float64 {
	regained := now.Sub(b.at).Hours() / 24 * float64(allowance)
	return min(float64(allowance), b.bytes+regained)
}

// charge takes size bytes from a client's budget and reports whether the budget covered them.
func (n *Node) charge(client netip.Addr, size int) bool {
	now := n.cfg.Now()
	n.mu.Lock()
	defer n.mu.Unlock()
	b := n.budgets[client]
	if b == nil {
		b = &budget{bytes: float64(n.cfg.Allowance), at: now}
		n.budgets[client] = b
	}
	b.bytes, b.at = b.level(now, n.cfg.Allowance), now
	if b.bytes < float64(size) {
		return false
	}
	b.bytes -= float64(size)
	return true
}

// serveOnion carries an onion packet one relay further, or answers it when this node is the
// exit. Whatever happens after the packet was accepted comes back as a sealed reply of the usual
// size, so the relays before this one cannot tell an error from an answer.
func (n *Node) serveOnion(ctx context.Context, from directory.NodeID, remote netip.Addr, packet []byte) (uint8, []byte) {
	n.mu.Lock()
	keys := n.onionKeys
	n.mu.Unlock()
	p, err := onion.Peel(keys, packet)
	if err != nil {
		return statusRefused, nil
	}
	answer := func(code uint8, data []byte) (uint8, []byte) {
		reply, err := p.Seal(append([]byte{code}, data...))
		if err != nil {
			return statusRefused, nil
		}
		return link.OK, reply
	}
	switch err := n.replay.Admit(p); {
	case errors.Is(err, onion.ErrExpired):
		return answer(answerExpired, nil) // tells the sender that its clock is wrong
	case err != nil:
		return statusRefused, nil
	}
	// A peer that is not a contributor relays for nobody: what it sends is its own.
	if p.Large() && n.dir.Get(from) == nil && !n.charge(remote, len(packet)) {
		return answer(answerOverBudget, nil)
	}
	ctx, cancel := context.WithTimeout(ctx, p.Deadline().Sub(n.cfg.Now()))
	defer cancel()

	if p.Exit() {
		return answer(n.execute(ctx, p.Payload))
	}
	next := n.dir.Get(p.Next)
	if next == nil || p.Next == n.id {
		return answer(answerUnreachable, nil)
	}
	if _, err := n.connect(ctx, next); err != nil {
		return answer(answerUnreachable, nil)
	}
	n.cfg.Governor.Spend(len(p.Packet))
	status, reply, err := n.send(ctx, next, methodOnion, p.Packet)
	n.cfg.Governor.Spend(len(reply))
	if err != nil || status != link.OK {
		return answer(answerFailed, nil) // also when the next relay is at its limit
	}
	wrapped, err := p.Wrap(reply)
	if err != nil {
		return answer(answerFailed, nil)
	}
	return link.OK, wrapped
}
