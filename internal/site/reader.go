package site

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"

	"github.com/SaibotiX/cmpute/internal/wire"
)

// A Fetch returns the decrypted block at an index of one version.
type Fetch func(ctx context.Context, index int) ([]byte, error)

// A Reader reads the files of one version, fetching only the blocks a read touches.
type Reader struct {
	fetch Fetch
	files map[string]packed
}

// NewReader loads the manifest of a version of the given number of blocks.
func NewReader(ctx context.Context, blocks int, fetch Fetch) (*Reader, error) {
	r := &Reader{fetch: fetch, files: map[string]packed{}}
	header := make([]byte, manifestHeader)
	if err := r.readStream(ctx, header, 0); err != nil {
		return nil, err
	}
	rd := wire.NewReader(header)
	if string(rd.Raw(len(manifestMagic))) != manifestMagic {
		return nil, errors.New("site: not a cmpute site, or made by a newer version of cmpute")
	}
	size, count := int64(rd.U32()), rd.U32()
	end := int64(blocks) * DataSize
	if size < int64(manifestHeader) || size > MaxManifestSize || size > end {
		return nil, errors.New("site: the site's index is damaged")
	}
	manifest := make([]byte, size-int64(manifestHeader))
	if err := r.readStream(ctx, manifest, int64(manifestHeader)); err != nil {
		return nil, err
	}
	rd = wire.NewReader(manifest)
	for range count {
		file := packed{name: string(rd.Raw(int(rd.U16())))}
		file.offset, file.length = int64(rd.U64()), int64(rd.U64())
		if rd.Err() != nil {
			break
		}
		_, duplicate := r.files[file.name]
		inside := file.offset >= size && file.length >= 0 && file.offset <= end && file.length <= end-file.offset
		if duplicate || !inside || !fs.ValidPath(file.name) {
			return nil, errors.New("site: the site's index is damaged")
		}
		r.files[file.name] = file
	}
	if err := rd.Done(); err != nil {
		return nil, fmt.Errorf("site: the site's index is damaged: %w", err)
	}
	return r, nil
}

// Size reports the length of a file and whether the version contains it.
func (r *Reader) Size(name string) (int64, bool) {
	file, ok := r.files[name]
	return file.length, ok
}

// ReadAt fills p with the bytes of a file starting at off. It returns io.EOF when the file ends
// before p is full, like io.ReaderAt.
func (r *Reader) ReadAt(ctx context.Context, name string, p []byte, off int64) (int, error) {
	file, ok := r.files[name]
	if !ok {
		return 0, fs.ErrNotExist
	}
	if off < 0 || off > file.length {
		return 0, io.EOF
	}
	n := int(min(int64(len(p)), file.length-off))
	if err := r.readStream(ctx, p[:n], file.offset+off); err != nil {
		return 0, err
	}
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

// readStream fills p from the version's stream at off, which the caller keeps inside the stream.
func (r *Reader) readStream(ctx context.Context, p []byte, off int64) error {
	for len(p) > 0 {
		block, err := r.fetch(ctx, int(off/DataSize))
		if err != nil {
			return err
		}
		if len(block) != DataSize {
			return errors.New("site: a decrypted block has the wrong size")
		}
		n := copy(p, block[off%DataSize:])
		p, off = p[n:], off+int64(n)
	}
	return nil
}
