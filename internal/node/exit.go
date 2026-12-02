package node

import (
	"context"
	"errors"
	"sync"

	"github.com/SaibotiX/cmpute/internal/site"
	"github.com/SaibotiX/cmpute/internal/store"
	"github.com/SaibotiX/cmpute/internal/wire"
)

// How many holders an exit asks at a time. A read stops at the first batch with an answer, so
// the common case costs a few requests and a lost replica only a little time.
const (
	recordBatch = 3 // more than one, so that a replica lagging a version behind is outvoted
	blockBatch  = 2
)

// execute answers the request of an onion packet this node is the exit of.
func (n *Node) execute(ctx context.Context, request []byte) (uint8, []byte) {
	if len(request) == 0 {
		return answerRejected, nil
	}
	r := wire.NewReader(request[1:])
	switch request[0] {
	case commandGetRecord:
		var slot site.SlotID
		r.Fill(slot[:])
		if r.Done() != nil {
			return answerRejected, nil
		}
		record, busy := n.networkRecord(ctx, slot)
		switch {
		case record != nil:
			return answerOK, record.Encode()
		case busy:
			return answerBusy, nil
		}
		return answerNotFound, nil

	case commandPutRecord:
		record, err := site.DecodeRecord(r.Rest())
		if err != nil {
			return answerRejected, nil
		}
		accepted, missing, stale, busy := n.networkOffer(ctx, record)
		switch {
		case stale:
			return answerStale, nil
		case accepted == 0 && busy:
			return answerBusy, nil
		}
		return answerOK, append([]byte{uint8(accepted)}, packBits(missing)...)

	case commandGetBlock:
		var slot site.SlotID
		var id site.BlockID
		r.Fill(slot[:])
		r.Fill(id[:])
		if r.Done() != nil {
			return answerRejected, nil
		}
		block, busy := n.networkBlock(ctx, slot, id)
		switch {
		case block != nil:
			return answerOK, block
		case busy:
			return answerBusy, nil
		}
		return answerNotFound, nil

	case commandPutBlock:
		var slot site.SlotID
		r.Fill(slot[:])
		block := r.Rest()
		if r.Err() != nil || len(block) != site.BlockSize {
			return answerRejected, nil
		}
		return answerOK, []byte{uint8(n.networkAdd(ctx, slot, block))}
	}
	return answerRejected, nil
}

// A holder at its limit is alive and cannot say what it holds. An exit that finds nothing and
// met such holders reports that, busy, and not that there is nothing: to the reader a site that
// "does not exist" and one whose keepers are short of their share for a moment are far apart.

// networkRecord returns the newest version of a slot that the nearest responding holders have.
func (n *Node) networkRecord(ctx context.Context, slot site.SlotID) (newest *site.Record, busy bool) {
	holders := n.holders(slot)
	var mu sync.Mutex
	for len(holders) > 0 && newest == nil {
		batch := holders[:min(recordBatch, len(holders))]
		holders = holders[len(batch):]
		each(batch, len(batch), func(h holder) {
			record, err := h.record(ctx, slot)
			mu.Lock()
			defer mu.Unlock()
			busy = busy || errors.Is(err, errBusy)
			if err == nil && record != nil && (newest == nil || record.Seq > newest.Seq) {
				newest = record
			}
		})
	}
	return newest, busy
}

// networkBlock returns a block from the nearest holder that has it.
func (n *Node) networkBlock(ctx context.Context, slot site.SlotID, id site.BlockID) (found []byte, busy bool) {
	holders := n.holders(slot)
	var mu sync.Mutex
	for len(holders) > 0 && found == nil {
		batch := holders[:min(blockBatch, len(holders))]
		holders = holders[len(batch):]
		each(batch, len(batch), func(h holder) {
			block, err := h.block(ctx, slot, id)
			mu.Lock()
			defer mu.Unlock()
			busy = busy || errors.Is(err, errBusy)
			if err == nil && block != nil {
				found = block
			}
		})
	}
	return found, busy
}

// networkOffer presents a record to the holders of its slot, nearest first, until Replicas of
// them accepted it or none is left. It returns how many accepted, which blocks at least one of
// them still lacks, whether a holder already has a newer version, and whether one was at its
// limit.
func (n *Node) networkOffer(ctx context.Context, record *site.Record) (accepted int, missing []bool, stale, busy bool) {
	holders := n.holders(record.Slot())
	missing = make([]bool, len(record.Blocks))
	var mu sync.Mutex
	for len(holders) > 0 && accepted < Replicas && !stale {
		batch := holders[:min(Replicas-accepted, len(holders))]
		holders = holders[len(batch):]
		each(batch, len(batch), func(h holder) {
			outcome, lacking, err := h.offer(ctx, record)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				busy = busy || errors.Is(err, errBusy)
				return
			}
			switch outcome {
			case store.Stale:
				stale = true
			case store.Accepted:
				accepted++
				for i, lacks := range lacking {
					missing[i] = missing[i] || lacks
				}
			}
		})
	}
	return accepted, missing, stale, busy
}

// networkAdd gives a block to every holder of the slot that waits for it and returns how many
// stored it.
func (n *Node) networkAdd(ctx context.Context, slot site.SlotID, block []byte) int {
	id := site.IDOf(block)
	var (
		mu     sync.Mutex
		stored int
	)
	holders := n.holders(slot)
	each(holders, len(holders), func(h holder) {
		if wanted, err := h.wants(ctx, slot, id); err != nil || !wanted {
			return
		}
		if added, err := h.add(ctx, slot, block); err == nil && added {
			mu.Lock()
			stored++
			mu.Unlock()
		}
	})
	return stored
}
