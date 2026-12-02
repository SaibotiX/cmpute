package node

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/SaibotiX/cmpute/internal/directory"
	"github.com/SaibotiX/cmpute/internal/link"
	"github.com/SaibotiX/cmpute/internal/site"
	"github.com/SaibotiX/cmpute/internal/store"
	"github.com/SaibotiX/cmpute/internal/wire"
)

// A holder is a contributor that may hold a slot: this node's own replica store, or another
// node's reached over a link. Exits and repair work on holders without caring which it is.
type holder interface {
	id() directory.NodeID
	seq(ctx context.Context, slot site.SlotID) (uint64, error)
	record(ctx context.Context, slot site.SlotID) (*site.Record, error) // nil when it has none
	offer(ctx context.Context, record *site.Record) (store.Outcome, []bool, error)
	block(ctx context.Context, slot site.SlotID, id site.BlockID) ([]byte, error) // nil when it has none
	wants(ctx context.Context, slot site.SlotID, id site.BlockID) (bool, error)
	add(ctx context.Context, slot site.SlotID, block []byte) (bool, error)
}

// holders returns the contributors responsible for a slot, most responsible first, leaving out
// the ones this node currently avoids.
func (n *Node) holders(slot site.SlotID) []holder {
	usable := map[directory.NodeID]bool{n.id: true}
	for _, d := range n.relays() {
		usable[d.ID()] = true
	}
	var holders []holder
	for _, d := range n.dir.Closest(placement(slot), candidates) {
		switch id := d.ID(); {
		case !usable[id]:
		case id == n.id:
			holders = append(holders, local{n})
		default:
			holders = append(holders, remote{n, d})
		}
	}
	return holders
}

// responsible reports whether this node is among the contributors that may hold a slot.
func (n *Node) responsible(slot site.SlotID) bool {
	return slices.ContainsFunc(n.dir.Closest(placement(slot), candidates),
		func(d *directory.Descriptor) bool { return d.ID() == n.id })
}

// local is this node as a holder.
type local struct{ n *Node }

func (h local) id() directory.NodeID { return h.n.id }

func (h local) seq(_ context.Context, slot site.SlotID) (uint64, error) {
	return h.n.replicas.Seq(slot), nil
}

func (h local) record(_ context.Context, slot site.SlotID) (*site.Record, error) {
	return h.n.replicas.Record(slot), nil
}

func (h local) offer(_ context.Context, record *site.Record) (store.Outcome, []bool, error) {
	return h.n.replicas.Offer(record)
}

func (h local) block(_ context.Context, slot site.SlotID, id site.BlockID) ([]byte, error) {
	return h.n.replicas.Block(slot, id)
}

func (h local) wants(_ context.Context, slot site.SlotID, id site.BlockID) (bool, error) {
	return h.n.replicas.Need(slot, id) == store.Wanted, nil
}

func (h local) add(_ context.Context, slot site.SlotID, block []byte) (bool, error) {
	return h.n.replicas.AddBlock(slot, block)
}

// remote is another contributor as a holder.
type remote struct {
	n *Node
	d *directory.Descriptor
}

var (
	errHolder = errors.New("the replica answered out of protocol")
	errBusy   = errors.New("the replica is at its limit")
)

func (h remote) id() directory.NodeID { return h.d.ID() }

// ask sends one replica request and returns the reply for the statuses the caller expects.
func (h remote) ask(ctx context.Context, method uint8, payload []byte, expected ...uint8) (uint8, []byte, error) {
	status, reply, err := h.n.call(ctx, h.d, method, payload)
	if err != nil {
		return 0, nil, err
	}
	if status == link.Busy {
		return 0, nil, errBusy // it gives what its machine can spare; that says nothing of what it holds
	}
	if !slices.Contains(expected, status) {
		return 0, nil, fmt.Errorf("%w (status %d)", errHolder, status)
	}
	return status, reply, nil
}

func (h remote) seq(ctx context.Context, slot site.SlotID) (uint64, error) {
	_, reply, err := h.ask(ctx, methodStat, slot[:], link.OK)
	if err != nil {
		return 0, err
	}
	r := wire.NewReader(reply)
	seq := r.U64()
	return seq, r.Done()
}

func (h remote) record(ctx context.Context, slot site.SlotID) (*site.Record, error) {
	status, reply, err := h.ask(ctx, methodGetRecord, slot[:], link.OK, statusNotFound)
	if err != nil || status == statusNotFound {
		return nil, err
	}
	record, err := site.DecodeRecord(reply)
	if err != nil || record.Slot() != slot {
		return nil, errHolder
	}
	return record, nil
}

func (h remote) offer(ctx context.Context, record *site.Record) (store.Outcome, []bool, error) {
	status, reply, err := h.ask(ctx, methodPutRecord, record.Encode(), link.OK, statusStale, statusFull)
	switch {
	case err != nil:
		return 0, nil, err
	case status == statusStale:
		// The holder has to show the version it has instead. Only the owner can make one, so
		// without this check any holder could turn every publication away.
		newer, err := site.DecodeRecord(reply)
		if err != nil || newer.Slot() != record.Slot() || newer.Seq < record.Seq ||
			bytes.Equal(newer.Encode(), record.Encode()) {
			return 0, nil, errHolder
		}
		return store.Stale, nil, nil
	case status == statusFull:
		return store.Full, nil, nil
	}
	missing, ok := unpackBits(reply, len(record.Blocks))
	if !ok {
		return 0, nil, errHolder
	}
	return store.Accepted, missing, nil
}

func (h remote) block(ctx context.Context, slot site.SlotID, id site.BlockID) ([]byte, error) {
	status, reply, err := h.ask(ctx, methodGetBlock, append(slot[:], id[:]...), link.OK, statusNotFound)
	if err != nil || status == statusNotFound {
		return nil, err
	}
	if site.IDOf(reply) != id {
		return nil, errHolder
	}
	return reply, nil
}

func (h remote) wants(ctx context.Context, slot site.SlotID, id site.BlockID) (bool, error) {
	_, reply, err := h.ask(ctx, methodWantBlock, append(slot[:], id[:]...), link.OK)
	return err == nil && len(reply) == 1 && reply[0] == 1, err
}

func (h remote) add(ctx context.Context, slot site.SlotID, block []byte) (bool, error) {
	_, reply, err := h.ask(ctx, methodPutBlock, append(slot[:], block...), link.OK)
	return err == nil && len(reply) == 1 && reply[0] == 1, err
}

// serveReplica answers the replica requests of another contributor. A node speaks about a slot
// only while it is among the contributors that may hold it: what it keeps for other reasons, and
// that it keeps anything of a slot at all, stays invisible.
func (n *Node) serveReplica(_ context.Context, from directory.NodeID, method uint8, payload []byte) (uint8, []byte) {
	if n.dir.Get(from) == nil {
		return statusRefused, nil // replicas are filled and read by contributors acting as exits
	}
	if method == methodPutRecord {
		record, err := site.DecodeRecord(payload)
		if err != nil || !n.responsible(record.Slot()) {
			return statusRefused, nil
		}
		switch outcome, missing, err := n.replicas.Offer(record); {
		case err != nil:
			n.log.Error("storing a record failed", "error", err)
			return statusFull, nil
		case outcome == store.Stale:
			if newer := n.replicas.Newest(record.Slot()); newer != nil {
				return statusStale, newer.Encode()
			}
			return statusRefused, nil // the version it lost to is gone again; the offer may be repeated
		case outcome == store.Full:
			return statusFull, nil
		default:
			return link.OK, packBits(missing)
		}
	}

	r := wire.NewReader(payload)
	var slot site.SlotID
	r.Fill(slot[:])
	if r.Err() != nil {
		return statusRefused, nil
	}
	responsible := n.responsible(slot)
	switch method {
	case methodStat:
		var reply wire.Writer
		if responsible && r.Done() == nil {
			reply.U64(n.replicas.Seq(slot))
		} else {
			reply.U64(0)
		}
		return link.OK, reply.Bytes()
	case methodGetRecord:
		if !responsible || r.Done() != nil {
			return statusNotFound, nil
		}
		if record := n.replicas.Record(slot); record != nil {
			return link.OK, record.Encode()
		}
		return statusNotFound, nil
	case methodGetBlock, methodWantBlock:
		var id site.BlockID
		r.Fill(id[:])
		if r.Done() != nil {
			return statusRefused, nil
		}
		if method == methodWantBlock {
			return link.OK, []byte{flag(responsible && n.replicas.Need(slot, id) == store.Wanted)}
		}
		if !responsible {
			return statusNotFound, nil
		}
		block, err := n.replicas.Block(slot, id)
		if err != nil {
			n.log.Error("reading a block failed", "error", err)
		}
		if block == nil {
			return statusNotFound, nil
		}
		return link.OK, block
	case methodPutBlock:
		if !responsible {
			return statusRefused, nil
		}
		added, err := n.replicas.AddBlock(slot, r.Rest())
		if err != nil {
			n.log.Error("storing a block failed", "error", err)
		}
		return link.OK, []byte{flag(added)}
	default:
		return statusRefused, nil
	}
}
