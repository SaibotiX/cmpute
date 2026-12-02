// Package wire encodes and decodes the fixed big-endian layouts cmpute uses on links and on disk.
package wire

import (
	"encoding/binary"
	"errors"
)

// Decoding failures. A Reader keeps the first one and returns zero values afterwards, so a parser
// reads every field and checks once at the end.
var (
	ErrTruncated = errors.New("wire: input ends early")
	ErrTrailing  = errors.New("wire: unexpected bytes after the last field")
)

// A Writer appends fields to a buffer.
type Writer struct{ buf []byte }

func (w *Writer) U8(v uint8)   { w.buf = append(w.buf, v) }
func (w *Writer) U16(v uint16) { w.buf = binary.BigEndian.AppendUint16(w.buf, v) }
func (w *Writer) U32(v uint32) { w.buf = binary.BigEndian.AppendUint32(w.buf, v) }
func (w *Writer) U64(v uint64) { w.buf = binary.BigEndian.AppendUint64(w.buf, v) }

// Raw appends a field whose length both sides know.
func (w *Writer) Raw(b []byte) { w.buf = append(w.buf, b...) }

// Bytes returns everything written so far.
func (w *Writer) Bytes() []byte { return w.buf }

// A Reader consumes fields from untrusted input.
type Reader struct {
	buf []byte
	err error
}

func NewReader(b []byte) *Reader { return &Reader{buf: b} }

// Raw returns the next n bytes without copying them, or nil after a failure.
func (r *Reader) Raw(n int) []byte {
	if r.err != nil {
		return nil
	}
	if n < 0 || n > len(r.buf) {
		r.err = ErrTruncated
		return nil
	}
	field := r.buf[:n:n]
	r.buf = r.buf[n:]
	return field
}

func (r *Reader) U8() uint8 {
	if b := r.Raw(1); b != nil {
		return b[0]
	}
	return 0
}

func (r *Reader) U16() uint16 {
	if b := r.Raw(2); b != nil {
		return binary.BigEndian.Uint16(b)
	}
	return 0
}

func (r *Reader) U32() uint32 {
	if b := r.Raw(4); b != nil {
		return binary.BigEndian.Uint32(b)
	}
	return 0
}

func (r *Reader) U64() uint64 {
	if b := r.Raw(8); b != nil {
		return binary.BigEndian.Uint64(b)
	}
	return 0
}

// Fill copies the next len(dst) bytes into dst, which is left untouched after a failure.
func (r *Reader) Fill(dst []byte) {
	if b := r.Raw(len(dst)); b != nil {
		copy(dst, b)
	}
}

// Rest returns everything not yet consumed.
func (r *Reader) Rest() []byte { return r.Raw(len(r.buf)) }

// Len reports how many bytes are left.
func (r *Reader) Len() int { return len(r.buf) }

// Err reports the first failure.
func (r *Reader) Err() error { return r.err }

// Done reports the first failure, or ErrTrailing when input is left over.
func (r *Reader) Done() error {
	if r.err == nil && len(r.buf) > 0 {
		r.err = ErrTrailing
	}
	return r.err
}
