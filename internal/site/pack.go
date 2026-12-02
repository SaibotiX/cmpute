package site

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strings"

	"github.com/SaibotiX/cmpute/internal/wire"
)

// The manifest opens the stream: the magic, its own length, the file count, then per file a
// length-prefixed name, the offset of its bytes in the stream and their count.
const (
	manifestMagic  = "cmpute site\x01"
	manifestHeader = len(manifestMagic) + 4 + 4
	maxNameLength  = 1024

	// MaxManifestSize bounds what a reader must fetch before it can open a site.
	MaxManifestSize = 4 << 20
)

type packed struct {
	name   string
	offset int64
	length int64
}

// Build packs the files of fsys into encrypted blocks, hands each block to emit in stream order,
// and returns the signed record of the resulting version. Files and directories whose names start
// with a dot are left out, and so is everything that is not a regular file, so a version never
// leaks repository metadata or follows a link out of the site.
func Build(key Key, seq uint64, fsys fs.FS, emit func(BlockID, []byte) error) (*Record, error) {
	files, err := collect(fsys)
	if err != nil {
		return nil, err
	}
	manifest, total, err := layout(files)
	if err != nil {
		return nil, err
	}
	if limit := int64(MaxBlocks) * DataSize; total > limit {
		return nil, fmt.Errorf("the site is %.1f MiB, more than the %.1f MiB one site can hold",
			float64(total)/(1<<20), float64(limit)/(1<<20))
	}

	var (
		seal   = newSealer(key.Address().read)
		ids    []BlockID
		block  = make([]byte, 0, DataSize)
		pos    int64 // stream bytes written so far
		buffer = make([]byte, 32<<10)
	)
	flush := func() error {
		filled := len(block)
		block = block[:DataSize]
		clear(block[filled:])
		stored := seal.seal(block)
		ids = append(ids, IDOf(stored))
		block = block[:0]
		return emit(ids[len(ids)-1], stored)
	}
	write := func(p []byte) error {
		for len(p) > 0 {
			n := copy(block[len(block):DataSize], p)
			block, p, pos = block[:len(block)+n], p[n:], pos+int64(n)
			if len(block) == DataSize {
				if err := flush(); err != nil {
					return err
				}
			}
		}
		return nil
	}

	if err := write(manifest); err != nil {
		return nil, err
	}
	for _, file := range files {
		if err := write(make([]byte, file.offset-pos)); err != nil { // alignment gap
			return nil, err
		}
		if err := copyFile(fsys, file, buffer, write); err != nil {
			return nil, err
		}
	}
	if len(block) > 0 {
		if err := flush(); err != nil {
			return nil, err
		}
	}
	return signRecord(key, seq, ids), nil
}

// collect lists the publishable files of fsys in name order.
func collect(fsys fs.FS) ([]packed, error) {
	var files []packed
	err := fs.WalkDir(fsys, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if name != "." && strings.HasPrefix(d.Name(), ".") {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if len(name) > maxNameLength {
			return fmt.Errorf("the file name %q is longer than %d bytes", name, maxNameLength)
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		files = append(files, packed{name: name, length: info.Size()})
		return nil
	})
	slices.SortFunc(files, func(a, b packed) int { return strings.Compare(a.name, b.name) })
	return files, err
}

// layout assigns every file its place in the stream and returns the encoded manifest and the
// stream's length. A file of at least one block starts on a block boundary, so its blocks do not
// change when other files do.
func layout(files []packed) (manifest []byte, total int64, err error) {
	size := manifestHeader
	for _, file := range files {
		size += 2 + len(file.name) + 8 + 8
	}
	if size > MaxManifestSize {
		return nil, 0, fmt.Errorf("the site has too many files: its index of %d bytes exceeds %d",
			size, MaxManifestSize)
	}
	total = int64(size)
	var w wire.Writer
	w.Raw([]byte(manifestMagic))
	w.U32(uint32(size))
	w.U32(uint32(len(files)))
	for i := range files {
		if gap := total % DataSize; files[i].length >= DataSize && gap != 0 {
			total += DataSize - gap
		}
		files[i].offset = total
		total += files[i].length
		w.U16(uint16(len(files[i].name)))
		w.Raw([]byte(files[i].name))
		w.U64(uint64(files[i].offset))
		w.U64(uint64(files[i].length))
	}
	return w.Bytes(), total, nil
}

// copyFile streams one file into the pack and insists on the length the layout was made for.
func copyFile(fsys fs.FS, file packed, buffer []byte, write func([]byte) error) error {
	f, err := fsys.Open(file.name)
	if err != nil {
		return err
	}
	defer f.Close()
	var copied int64
	for {
		n, err := f.Read(buffer)
		copied += int64(n)
		if copied > file.length {
			break
		}
		if werr := write(buffer[:n]); werr != nil {
			return werr
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
	}
	if copied != file.length {
		return fmt.Errorf("%s changed while it was being published", file.name)
	}
	return nil
}
