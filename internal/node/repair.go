package node

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/SaibotiX/cmpute/internal/directory"
	"github.com/SaibotiX/cmpute/internal/site"
	"github.com/SaibotiX/cmpute/internal/store"
)

// auditInterval is how long this node trusts what it remembers about the replicas of others
// before it asks them again.
const auditInterval = time.Hour

// Repair compares every site this node holds with the contributors now responsible for it:
// those that lack the version get it, a newer version they have is taken over, and a site this
// node is no longer responsible for is released once the responsible ones are complete. Run
// regularly, it restores the replicas lost when nodes leave and moves sites to nodes that join.
//
// A contributor that cannot be reached, or that fails halfway, is the ordinary case repair exists
// for: it is tried again next time and is not an error. Repair fails only when this node's own
// store does.
func (n *Node) Repair(ctx context.Context) error {
	// What peers are remembered to hold is trusted only for a while: a replica can lose its disk.
	n.mu.Lock()
	now := n.cfg.Now()
	if now.Sub(n.audited) >= auditInterval {
		n.synced, n.audited = map[site.SlotID]map[directory.NodeID]uint64{}, now
	}
	forsaken := n.inVain(now) >= releaseAfter
	n.mu.Unlock()
	if forsaken {
		// The network has not reached this node for so long that nothing it keeps can be asked
		// for or handed over. Its owner gave room to the network, not to copies of no use.
		for _, info := range n.replicas.Slots() {
			n.replicas.Remove(info.Slot)
		}
		return nil
	}
	var failures []error
	for _, info := range n.replicas.Slots() {
		if info.Seq == 0 {
			continue // an unfinished upload; its publisher completes it
		}
		// Repair is nobody's request: it takes what the node's share leaves, here and before
		// every block it sends or fetches. What a round cannot finish, the next goes on with:
		// the blocks that arrived are kept.
		if n.pace(ctx) != nil {
			break
		}
		if err := n.repairSlot(ctx, info.Slot); err != nil {
			failures = append(failures, fmt.Errorf("site %s: %w", info.Slot, err))
		}
		if ctx.Err() != nil {
			break
		}
	}
	return errors.Join(failures...)
}

func (n *Node) repairSlot(ctx context.Context, slot site.SlotID) error {
	responsible := n.dir.Closest(placement(slot), candidates)
	nearest := responsible[:min(Replicas, len(responsible))]
	mine := false
	for _, d := range responsible {
		mine = mine || d.ID() == n.id
	}
	var failures []error
	complete := 0 // of the nearest, how many hold at least this node's version
	for _, d := range nearest {
		if d.ID() == n.id {
			complete++
			continue
		}
		done, err := n.repairWith(ctx, slot, remote{n, d})
		var local *storeError
		switch {
		case errors.As(err, &local):
			failures = append(failures, err)
		case err != nil:
			n.log.Debug("a replica could not be repaired now", "site", slot, "node", d.Addr, "error", err)
		case done:
			complete++
		}
	}
	if !mine && complete == len(nearest) && len(nearest) == Replicas {
		n.replicas.Remove(slot)
		n.mu.Lock()
		delete(n.synced, slot)
		n.mu.Unlock()
	}
	return errors.Join(failures...)
}

// repairWith brings this node and one holder to the same version of a slot and reports whether
// the holder then has it completely.
func (n *Node) repairWith(ctx context.Context, slot site.SlotID, h holder) (bool, error) {
	seq := n.replicas.Seq(slot)
	n.mu.Lock()
	known := n.synced[slot][h.id()]
	n.mu.Unlock()
	if known >= seq {
		return true, nil
	}
	theirs, err := h.seq(ctx, slot)
	if err != nil {
		return false, err
	}
	switch {
	case theirs > seq:
		if err := n.pull(ctx, slot, h); err != nil {
			return false, err
		}
	case theirs < seq:
		if pushed, err := n.push(ctx, slot, h); err != nil || !pushed {
			return false, err
		}
		theirs = seq
	}
	n.mu.Lock()
	if n.synced[slot] == nil {
		n.synced[slot] = map[directory.NodeID]uint64{}
	}
	n.synced[slot][h.id()] = theirs
	n.mu.Unlock()
	return true, nil
}

// A storeError is a failure of this node's own store, as opposed to one of a peer.
type storeError struct{ error }

func (e *storeError) Unwrap() error { return e.error }

// push gives a holder this node's version of a slot. It reports false when the holder will not
// take it: it is full, or sees itself as not responsible.
func (n *Node) push(ctx context.Context, slot site.SlotID, h holder) (bool, error) {
	record := n.replicas.Record(slot)
	if record == nil {
		return false, nil
	}
	outcome, missing, err := h.offer(ctx, record)
	if err != nil || outcome != store.Accepted {
		if errors.Is(err, errHolder) {
			err = nil // the holder refused; that is its right
		}
		return false, err
	}
	for _, id := range distinct(record, missing) {
		if err := n.pace(ctx); err != nil {
			return false, err
		}
		block, err := n.replicas.Block(slot, id)
		if err != nil {
			return false, &storeError{err}
		}
		if block == nil {
			return false, nil // the block was found damaged; the version is no longer complete here
		}
		if _, err := h.add(ctx, slot, block); err != nil {
			return false, err
		}
	}
	return true, nil
}

// pull takes over the newer version a holder has.
func (n *Node) pull(ctx context.Context, slot site.SlotID, h holder) error {
	record, err := h.record(ctx, slot)
	if err != nil || record == nil {
		return err
	}
	outcome, missing, err := n.replicas.Offer(record)
	if err != nil {
		return &storeError{err}
	}
	if outcome != store.Accepted {
		return nil
	}
	for _, id := range distinct(record, missing) {
		if err := n.pace(ctx); err != nil {
			return err
		}
		block, err := h.block(ctx, slot, id)
		if err != nil {
			return err
		}
		if block == nil {
			return errors.New("a replica announced a version it does not hold completely")
		}
		if _, err := n.replicas.AddBlock(slot, block); err != nil {
			return &storeError{err}
		}
	}
	return nil
}
