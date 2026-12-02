package site

import (
	"crypto/ed25519"
	"errors"
	"fmt"

	"github.com/SaibotiX/cmpute/internal/wire"
)

const recordContext = "cmpute record v1"

// A Record announces one version of a site: the owner's public key, a sequence number that grows
// with every version, and the ordered blocks of the version, all signed by the owner. It contains
// nothing secret and is what storing nodes check before they accept blocks.
type Record struct {
	PublicKey [ed25519.PublicKeySize]byte
	Seq       uint64
	Blocks    []BlockID
	signature [ed25519.SignatureSize]byte
}

// Slot returns the slot the record belongs to.
func (r *Record) Slot() SlotID { return slotOf(r.PublicKey[:]) }

func (r *Record) body() *wire.Writer {
	var w wire.Writer
	w.Raw(r.PublicKey[:])
	w.U64(r.Seq)
	w.U32(uint32(len(r.Blocks)))
	for i := range r.Blocks {
		w.Raw(r.Blocks[i][:])
	}
	return &w
}

// Encode returns the record's canonical bytes.
func (r *Record) Encode() []byte {
	w := r.body()
	w.Raw(r.signature[:])
	return w.Bytes()
}

func signRecord(key Key, seq uint64, blocks []BlockID) *Record {
	signer := key.signer()
	r := &Record{Seq: seq, Blocks: blocks}
	copy(r.PublicKey[:], signer.Public().(ed25519.PublicKey))
	copy(r.signature[:], ed25519.Sign(signer, append([]byte(recordContext), r.body().Bytes()...)))
	return r
}

// DecodeRecord parses a record and verifies its shape and signature.
func DecodeRecord(raw []byte) (*Record, error) {
	rd := wire.NewReader(raw)
	r := &Record{}
	rd.Fill(r.PublicKey[:])
	r.Seq = rd.U64()
	count := rd.U32()
	if rd.Err() == nil && (count == 0 || count > MaxBlocks) {
		return nil, fmt.Errorf("site: a record lists 1 to %d blocks, this one lists %d", MaxBlocks, count)
	}
	if rd.Err() == nil && rd.Len() != int(count)*len(BlockID{})+len(r.signature) {
		return nil, errors.New("site: the record has the wrong length")
	}
	r.Blocks = make([]BlockID, count)
	for i := range r.Blocks {
		rd.Fill(r.Blocks[i][:])
	}
	rd.Fill(r.signature[:])
	if err := rd.Done(); err != nil {
		return nil, fmt.Errorf("site: malformed record: %w", err)
	}
	if r.Seq == 0 {
		return nil, errors.New("site: a record's sequence number starts at 1")
	}
	signed := append([]byte(recordContext), r.body().Bytes()...)
	if !ed25519.Verify(r.PublicKey[:], signed, r.signature[:]) {
		return nil, errors.New("site: the record's signature is invalid")
	}
	return r, nil
}
