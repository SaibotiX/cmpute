// Package store keeps site versions on disk. Per slot it holds the current version, which is
// always complete, an incoming newer version whose blocks are still arriving, and the blocks the
// two refer to. A version becomes current only once every block is present, so readers never see
// a half-published site.
//
// Layout: <dir>/<slot>/current and incoming hold records, blocks/<hex id> the blocks, and the
// modification time of the empty file touched records when the slot was last used.
package store

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/SaibotiX/cmpute/internal/site"
)

// Retention is how long a slot is kept after its last use. A full store makes room only by
// dropping slots unused for longer, so nothing recently published or read can be flushed out.
const Retention = 30 * 24 * time.Hour

// touchInterval limits how often a slot's last use is written to disk.
const touchInterval = time.Hour

// An Outcome says what became of an offered record.
type Outcome int

const (
	Accepted Outcome = iota // the record is held; the store may still lack some of its blocks
	Stale                   // the store holds or awaits a different version that is not older
	Full                    // there is no room and nothing old enough to drop
)

// A Need says how the store relates to a block.
type Need int

const (
	Unlisted Need = iota // no record held for the slot lists the block
	Wanted               // an incoming record lists the block and it has not arrived
	Present              // the block is stored
)

// Info summarises one slot.
type Info struct {
	Slot    site.SlotID
	Seq     uint64 // sequence number of the current version; 0 while none is complete
	Bytes   int64
	Touched time.Time
}

// A Store is safe for concurrent use.
type Store struct {
	dir   string
	limit func(used int64) int64 // bytes the store may hold, given what it holds; nil for no limit
	now   func() time.Time

	mu      sync.Mutex
	slots   map[site.SlotID]*slot
	used    int64 // bytes of stored records and blocks
	pending int64 // bytes promised to the missing blocks of incoming versions
}

type slot struct {
	current  *site.Record
	incoming *site.Record
	blocks   map[site.BlockID]struct{} // blocks on disk
	bytes    int64                     // this slot's share of Store.used
	pending  int64                     // this slot's share of Store.pending
	touched  time.Time
	saved    time.Time // the touch time last written to disk
}

// Open loads the store kept in dir, creating it if needed. limit says how many bytes the store
// may hold, given how many it holds; it is asked whenever a new version wants room, so it may
// follow the disk as it fills. A nil limit is none.
func Open(dir string, limit func(used int64) int64, now func() time.Time) (*Store, error) {
	s := &Store{dir: dir, limit: limit, now: now, slots: map[site.SlotID]*slot{}}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		if err := s.load(entry.Name()); err != nil {
			return nil, fmt.Errorf("store: loading %s: %w", entry.Name(), err)
		}
	}
	return s, nil
}

// load restores one slot directory. What cannot be trusted is dropped and will be fetched again:
// an unreadable record, a current version with a block missing, a slot directory with no record.
func (s *Store) load(name string) error {
	dir := filepath.Join(s.dir, name)
	sl := &slot{blocks: map[site.BlockID]struct{}{}}
	entries, err := os.ReadDir(filepath.Join(dir, "blocks"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	for _, entry := range entries {
		// Only a name of a block's length is decoded: Decode writes past id for a longer one.
		var id site.BlockID
		if name := entry.Name(); len(name) == hex.EncodedLen(len(id)) {
			if _, err := hex.Decode(id[:], []byte(name)); err == nil {
				sl.blocks[id] = struct{}{}
			}
		}
	}
	sl.current, sl.incoming = readRecord(dir, "current"), readRecord(dir, "incoming")
	var id site.SlotID
	switch {
	case sl.current != nil:
		id = sl.current.Slot()
	case sl.incoming != nil:
		id = sl.incoming.Slot()
	default:
		return os.RemoveAll(dir)
	}
	if id.String() != name {
		return os.RemoveAll(dir)
	}
	if info, err := os.Stat(filepath.Join(dir, "touched")); err == nil {
		sl.touched = info.ModTime()
	} else {
		sl.touched = s.now()
	}
	sl.saved = sl.touched
	s.slots[id] = sl
	if sl.current != nil && len(sl.missing(sl.current)) > 0 {
		if err := s.demote(id, sl); err != nil {
			return err
		}
	}
	s.sweep(id, sl)
	s.account(sl)
	return nil
}

func readRecord(dir, name string) *site.Record {
	raw, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return nil
	}
	record, err := site.DecodeRecord(raw)
	if err != nil {
		return nil
	}
	return record
}

// missing returns the distinct blocks of record that are not on disk.
func (sl *slot) missing(record *site.Record) map[site.BlockID]struct{} {
	lacking := map[site.BlockID]struct{}{}
	for _, id := range record.Blocks {
		if _, ok := sl.blocks[id]; !ok {
			lacking[id] = struct{}{}
		}
	}
	return lacking
}

func (sl *slot) lists(id site.BlockID) bool {
	return (sl.current != nil && slices.Contains(sl.current.Blocks, id)) ||
		(sl.incoming != nil && slices.Contains(sl.incoming.Blocks, id))
}

// account brings the store's totals up to date after a slot changed; callers hold the lock.
// Pending is the room promised to the blocks an incoming version still lacks.
func (s *Store) account(sl *slot) {
	s.used, s.pending = s.used-sl.bytes, s.pending-sl.pending
	sl.bytes, sl.pending = int64(len(sl.blocks))*site.BlockSize, 0
	for _, record := range []*site.Record{sl.current, sl.incoming} {
		if record != nil {
			sl.bytes += int64(len(record.Encode()))
		}
	}
	if sl.incoming != nil {
		sl.pending = int64(len(sl.missing(sl.incoming))) * site.BlockSize
	}
	s.used, s.pending = s.used+sl.bytes, s.pending+sl.pending
}

func (s *Store) slotDir(id site.SlotID) string { return filepath.Join(s.dir, id.String()) }

func (s *Store) blockPath(slot site.SlotID, id site.BlockID) string {
	return filepath.Join(s.slotDir(slot), "blocks", hex.EncodeToString(id[:]))
}

// sweep deletes the blocks no held record lists.
func (s *Store) sweep(id site.SlotID, sl *slot) {
	for block := range sl.blocks {
		if !sl.lists(block) {
			os.Remove(s.blockPath(id, block))
			delete(sl.blocks, block)
		}
	}
}

// demote turns a current version that lost a block back into an incoming one, unless a newer
// version is already arriving, so that it stops being served and gets completed again.
func (s *Store) demote(id site.SlotID, sl *slot) error {
	dir := s.slotDir(id)
	if sl.incoming == nil {
		sl.incoming = sl.current
		if err := os.Rename(filepath.Join(dir, "current"), filepath.Join(dir, "incoming")); err != nil {
			return err
		}
	} else if err := os.Remove(filepath.Join(dir, "current")); err != nil {
		return err
	}
	sl.current = nil
	return nil
}

// Offer presents a record to the store. For an accepted record, missing reports per index of
// record.Blocks whether that block has yet to arrive.
func (s *Store) Offer(record *site.Record) (outcome Outcome, missing []bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := record.Slot()
	sl := s.slots[id]
	if sl == nil {
		sl = &slot{blocks: map[site.BlockID]struct{}{}}
	}
	encoded := record.Encode()
	for _, held := range []*site.Record{sl.current, sl.incoming} {
		switch {
		case held == nil || record.Seq > held.Seq:
			continue
		case bytes.Equal(encoded, held.Encode()):
			s.touch(id, sl)
			return Accepted, bitmap(record, sl), nil
		default:
			return Stale, nil, nil
		}
	}

	// A new version: it needs room for its record and for the blocks not already here, and it
	// takes over the room promised to the version it supersedes.
	need := int64(len(encoded)) + int64(len(sl.missing(record)))*site.BlockSize - sl.pending
	if !s.makeRoom(need, id) {
		return Full, nil, nil
	}
	if err := os.MkdirAll(filepath.Join(s.slotDir(id), "blocks"), 0o700); err != nil {
		return 0, nil, err
	}
	if err := writeFile(filepath.Join(s.slotDir(id), "incoming"), encoded); err != nil {
		return 0, nil, err
	}
	sl.incoming = record
	s.slots[id] = sl
	s.sweep(id, sl)
	if err := s.settle(id, sl); err != nil {
		return 0, nil, err
	}
	s.touch(id, sl)
	return Accepted, bitmap(record, sl), nil
}

func bitmap(record *site.Record, sl *slot) []bool {
	missing := make([]bool, len(record.Blocks))
	for i, id := range record.Blocks {
		_, present := sl.blocks[id]
		missing[i] = !present
	}
	return missing
}

// settle promotes a complete incoming version to current and brings the totals up to date.
func (s *Store) settle(id site.SlotID, sl *slot) error {
	defer s.account(sl)
	if sl.incoming == nil || len(sl.missing(sl.incoming)) > 0 {
		return nil
	}
	dir := s.slotDir(id)
	if err := os.Rename(filepath.Join(dir, "incoming"), filepath.Join(dir, "current")); err != nil {
		return err
	}
	sl.current, sl.incoming = sl.incoming, nil
	s.sweep(id, sl)
	return nil
}

// makeRoom reports whether need more bytes fit, dropping slots unused for longer than Retention,
// least recently used first, if that is what it takes. The slot being written is never dropped.
func (s *Store) makeRoom(need int64, writing site.SlotID) bool {
	fits := func() bool { return s.limit == nil || s.used+s.pending+need <= s.limit(s.used) }
	if fits() {
		return true
	}
	var old []site.SlotID
	for id, sl := range s.slots {
		if id != writing && s.now().Sub(sl.touched) > Retention {
			old = append(old, id)
		}
	}
	slices.SortFunc(old, func(a, b site.SlotID) int {
		return s.slots[a].touched.Compare(s.slots[b].touched)
	})
	for _, id := range old {
		if fits() {
			break
		}
		s.remove(id)
	}
	return fits()
}

// AddBlock stores a block if an incoming version of the slot is waiting for it, and reports
// whether it did.
func (s *Store) AddBlock(slotID site.SlotID, stored []byte) (bool, error) {
	if len(stored) != site.BlockSize {
		return false, nil
	}
	id := site.IDOf(stored)
	s.mu.Lock()
	defer s.mu.Unlock()
	sl := s.slots[slotID]
	if sl == nil || sl.incoming == nil || !slices.Contains(sl.incoming.Blocks, id) {
		return false, nil
	}
	if _, present := sl.blocks[id]; present {
		return false, nil
	}
	if err := writeFile(s.blockPath(slotID, id), stored); err != nil {
		return false, err
	}
	sl.blocks[id] = struct{}{}
	return true, s.settle(slotID, sl)
}

// Need reports how the store relates to a block of a slot.
func (s *Store) Need(slotID site.SlotID, id site.BlockID) Need {
	s.mu.Lock()
	defer s.mu.Unlock()
	sl := s.slots[slotID]
	if sl == nil {
		return Unlisted
	}
	if _, present := sl.blocks[id]; present {
		return Present
	}
	if sl.incoming != nil && slices.Contains(sl.incoming.Blocks, id) {
		return Wanted
	}
	return Unlisted
}

// Record returns the current version of a slot, or nil when the store has no complete one.
func (s *Store) Record(slotID site.SlotID) *site.Record {
	s.mu.Lock()
	defer s.mu.Unlock()
	sl := s.slots[slotID]
	if sl == nil || sl.current == nil {
		return nil
	}
	s.touch(slotID, sl)
	return sl.current
}

// Newest returns the newest version of a slot the store holds, complete or still arriving, or
// nil when it holds none. It is the version that makes an older one offered to the store stale.
func (s *Store) Newest(slotID site.SlotID) *site.Record {
	s.mu.Lock()
	defer s.mu.Unlock()
	sl := s.slots[slotID]
	if sl == nil {
		return nil
	}
	if sl.incoming != nil {
		return sl.incoming // accepted only because it is newer than the current one
	}
	return sl.current
}

// Seq returns the sequence number of a slot's current version, or 0 when there is none.
func (s *Store) Seq(slotID site.SlotID) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sl := s.slots[slotID]; sl != nil && sl.current != nil {
		return sl.current.Seq
	}
	return 0
}

// Block returns a stored block, or nil when the store does not have it. A block that no longer
// matches its name is deleted; the version it belonged to stops being current until it is back.
func (s *Store) Block(slotID site.SlotID, id site.BlockID) ([]byte, error) {
	s.mu.Lock()
	sl := s.slots[slotID]
	if sl == nil {
		s.mu.Unlock()
		return nil, nil
	}
	_, present := sl.blocks[id]
	if present {
		s.touch(slotID, sl)
	}
	s.mu.Unlock()
	if !present {
		return nil, nil
	}

	stored, err := os.ReadFile(s.blockPath(slotID, id))
	if err == nil && site.IDOf(stored) == id {
		return stored, nil
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	// Missing or damaged on disk.
	s.mu.Lock()
	defer s.mu.Unlock()
	sl = s.slots[slotID]
	if sl == nil {
		return nil, nil
	}
	if _, still := sl.blocks[id]; !still {
		return nil, nil
	}
	defer s.account(sl)
	os.Remove(s.blockPath(slotID, id))
	delete(sl.blocks, id)
	if sl.current != nil && slices.Contains(sl.current.Blocks, id) {
		if err := s.demote(slotID, sl); err != nil {
			return nil, err
		}
		s.sweep(slotID, sl)
	}
	return nil, nil
}

// Slots lists every slot, in slot order.
func (s *Store) Slots() []Info {
	s.mu.Lock()
	defer s.mu.Unlock()
	infos := make([]Info, 0, len(s.slots))
	for id, sl := range s.slots {
		info := Info{Slot: id, Bytes: sl.bytes, Touched: sl.touched}
		if sl.current != nil {
			info.Seq = sl.current.Seq
		}
		infos = append(infos, info)
	}
	slices.SortFunc(infos, func(a, b Info) int { return bytes.Compare(a.Slot[:], b.Slot[:]) })
	return infos
}

// Used reports the bytes the store occupies.
func (s *Store) Used() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.used
}

// Limit reports how many bytes the store may hold right now; limited is false when there is no
// limit.
func (s *Store) Limit() (bytes int64, limited bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.limit == nil {
		return 0, false
	}
	return s.limit(s.used), true
}

// Remove deletes a slot and everything stored for it.
func (s *Store) Remove(slotID site.SlotID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.remove(slotID)
}

func (s *Store) remove(id site.SlotID) {
	sl := s.slots[id]
	if sl == nil {
		return
	}
	os.RemoveAll(s.slotDir(id))
	s.used, s.pending = s.used-sl.bytes, s.pending-sl.pending
	delete(s.slots, id)
}

// touch marks a slot as used now; callers hold the lock.
func (s *Store) touch(id site.SlotID, sl *slot) {
	sl.touched = s.now()
	if sl.touched.Sub(sl.saved) < touchInterval && !sl.saved.IsZero() {
		return
	}
	marker := filepath.Join(s.slotDir(id), "touched")
	if err := os.WriteFile(marker, nil, 0o600); err == nil {
		os.Chtimes(marker, sl.touched, sl.touched)
		sl.saved = sl.touched
	}
}

// writeFile replaces path atomically, so a crash never leaves a partial record or block behind.
func writeFile(path string, data []byte) error {
	temporary := path + ".tmp"
	if err := os.WriteFile(temporary, data, 0o600); err != nil {
		return err
	}
	return os.Rename(temporary, path)
}
