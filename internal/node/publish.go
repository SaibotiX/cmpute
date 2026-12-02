package node

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"sync"

	"github.com/SaibotiX/cmpute/internal/site"
	"github.com/SaibotiX/cmpute/internal/store"
)

const (
	uploadRounds   = 6 // times a site is re-offered until every replica has every block
	uploadParallel = 4 // blocks travelling at a time
	seqRetries     = 3 // sequence numbers tried when an earlier attempt left one taken
)

// Published reports a finished publication.
type Published struct {
	Address  site.Address
	Seq      uint64
	Blocks   int
	Replicas int // contributors that hold the complete version
}

// Publish makes the files of a directory the new version of the key's site. The version is
// first kept on this node, which goes on re-offering it, and then uploaded to its replicas.
func (n *Node) Publish(ctx context.Context, key site.Key, files fs.FS) (Published, error) {
	address := key.Address()
	seq := uint64(1)
	switch current, err := n.fetchRecord(ctx, address.Slot); {
	case err == nil:
		seq = current.Seq + 1
	case !errors.Is(err, ErrNotFound):
		return Published{}, err
	}

	// The record lists every block, so it exists only after the files were packed once. The
	// store wants the record first; packing is deterministic, so the files are packed twice.
	var record *site.Record
	for try := 0; ; try++ {
		var err error
		if record, err = site.Build(key, seq, files, func(site.BlockID, []byte) error { return nil }); err != nil {
			return Published{}, err
		}
		outcome, _, err := n.pins.Offer(record)
		if err != nil {
			return Published{}, err
		}
		if outcome == store.Accepted {
			break
		}
		if try == seqRetries {
			return Published{}, errors.New("this node holds a conflicting unfinished version of the site")
		}
		seq++ // an interrupted earlier publication left this number taken
	}
	again, err := site.Build(key, seq, files, func(_ site.BlockID, stored []byte) error {
		_, err := n.pins.AddBlock(address.Slot, stored)
		return err
	})
	if err != nil {
		return Published{}, err
	}
	if !bytes.Equal(again.Encode(), record.Encode()) || n.pins.Seq(address.Slot) != seq {
		return Published{}, errors.New("the files changed while they were being published; publish again")
	}
	replicas, err := n.upload(ctx, address.Slot)
	if err != nil {
		return Published{}, err
	}
	return Published{Address: address, Seq: seq, Blocks: len(record.Blocks), Replicas: replicas}, nil
}

// distinct returns the block IDs of record marked in wanted, each once.
func distinct(record *site.Record, wanted []bool) []site.BlockID {
	var ids []site.BlockID
	seen := map[site.BlockID]bool{}
	for i, id := range record.Blocks {
		if wanted[i] && !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	return ids
}

// upload brings the replicas of a pinned site up to the pinned version and returns how many
// hold it completely.
func (n *Node) upload(ctx context.Context, slot site.SlotID) (int, error) {
	record := n.pins.Record(slot)
	if record == nil {
		return 0, errors.New("this node does not hold a complete version of the site")
	}
	for range uploadRounds {
		accepted, missing, err := n.storeRecord(ctx, record)
		if err != nil {
			return 0, err
		}
		if accepted == 0 {
			return 0, errors.New("no contributor took the site: the responsible ones are full or unreachable")
		}
		lacking := distinct(record, missing)
		if len(lacking) == 0 {
			return accepted, nil
		}
		var (
			mu     sync.Mutex
			failed error
		)
		each(lacking, uploadParallel, func(id site.BlockID) {
			block, err := n.pins.Block(slot, id)
			if err == nil && block == nil {
				err = errors.New("a block of the site is missing on this node")
			}
			if err == nil {
				err = n.storeBlock(ctx, slot, block)
			}
			if err != nil {
				mu.Lock()
				failed = err
				mu.Unlock()
			}
		})
		if failed != nil {
			return 0, failed
		}
	}
	return 0, fmt.Errorf("the replicas still lack blocks after %d rounds", uploadRounds)
}

// Pin makes this node keep a site alive: it stores the current version and re-offers it to the
// network from now on, following new versions as the owner publishes them.
func (n *Node) Pin(ctx context.Context, address site.Address) error {
	record, err := n.fetchRecord(ctx, address.Slot)
	if err != nil {
		return err
	}
	return n.keep(ctx, record)
}

// keep copies a version into this node's pins, fetching the blocks it lacks.
func (n *Node) keep(ctx context.Context, record *site.Record) error {
	slot := record.Slot()
	outcome, missing, err := n.pins.Offer(record)
	if err != nil || outcome != store.Accepted {
		return err // a version that is not older is kept already
	}
	var (
		mu     sync.Mutex
		failed error
	)
	each(distinct(record, missing), uploadParallel, func(id site.BlockID) {
		block, err := n.fetchBlock(ctx, slot, id)
		if err == nil {
			_, err = n.pins.AddBlock(slot, block)
		}
		if err != nil {
			mu.Lock()
			failed = err
			mu.Unlock()
		}
	})
	return failed
}

// Unpin stops keeping a site alive and deletes this node's copy.
func (n *Node) Unpin(slot site.SlotID) { n.pins.Remove(slot) }

// Refresh re-offers every pinned site to the network, after taking over any newer version its
// owner published. It restores a site whose replicas were all lost.
func (n *Node) Refresh(ctx context.Context) error {
	var failures []error
	for _, info := range n.pins.Slots() {
		record, err := n.fetchRecord(ctx, info.Slot)
		if err == nil && record.Seq > n.pins.Seq(info.Slot) {
			err = n.keep(ctx, record)
		}
		if err == nil && n.pins.Seq(info.Slot) > 0 {
			_, err = n.upload(ctx, info.Slot)
		}
		if err != nil && !errors.Is(err, ErrStale) { // a newer version is taken over next time
			failures = append(failures, fmt.Errorf("site %s: %w", info.Slot, err))
		}
	}
	return errors.Join(failures...)
}
