//go:build linux

package onboard

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	iofs "io/fs"
	"os"
	"path"
	"strings"
	"syscall"

	"github.com/diskfs/go-diskfs/backend"
	"github.com/diskfs/go-diskfs/filesystem/squashfs"
)

// The installer's root filesystem (a squashfs, zstd in Admiral's builds)
// is read in Go, never loop-mounted: stock JetPack's kernel has squashfs
// with zlib and xz only, so a kernel mount fails there ("wrong fs type").

// installerRoot is the installer's root filesystem opened read-only.
type installerRoot struct {
	f  *os.File
	fs *squashfs.FileSystem
}

// squashfs superblock fields the open checks before parsing anything.
const (
	squashfsMagic         = "hsqs"
	squashfsSuperblock    = 96
	squashfsBytesUsedAt   = 40
	installerRootCacheMax = 8 << 20 // decompressed block cache
)

// openInstallerRoot opens the squashfs image at img (never through a
// symlink). dataSize > 0 is the image's data size from the verity
// manifest: only that many bytes are read, so the hash tree after the
// data is never parsed as squashfs.
func openInstallerRoot(img string, dataSize int64) (r *installerRoot, err error) {
	f, err := openNoFollow(img)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = f.Close()
		}
	}()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	size := st.Size()
	if dataSize > 0 && dataSize < size {
		size = dataSize
	}
	sec := io.NewSectionReader(f, 0, size)
	sb := make([]byte, squashfsSuperblock)
	if _, err := sec.ReadAt(sb, 0); err != nil {
		return nil, errors.New("not a squashfs image (too short)")
	}
	if string(sb[:4]) != squashfsMagic {
		return nil, errors.New("not a squashfs image")
	}
	if used := binary.LittleEndian.Uint64(sb[squashfsBytesUsedAt:]); used > uint64(size) { // #nosec G115 -- size is a non-negative file size
		return nil, fmt.Errorf("the squashfs needs %d bytes but only %d are its data", used, size)
	}
	defer recoverRead(&err)
	fsys, err := squashfs.Read(&sectionStorage{SectionReader: sec}, size, 0, 0)
	if err != nil {
		return nil, err
	}
	fsys.SetCacheSize(installerRootCacheMax)
	return &installerRoot{f: f, fs: fsys}, nil
}

// Close releases the image file.
func (r *installerRoot) Close() error { return r.f.Close() }

// readFile reads at most limit bytes of the regular file at p (absolute
// in the image). Like readNoFollow on a mount, a symlink at p is refused
// (ELOOP); a symlink on the way to p is refused too, since in the image it
// could point anywhere. A missing file is an os.ErrNotExist error.
func (r *installerRoot) readFile(p string, limit int64) (b []byte, err error) {
	defer recoverRead(&err)
	rel := strings.Trim(path.Clean("/"+p), "/")
	parts := strings.Split(rel, "/")
	if rel == "" {
		return nil, &os.PathError{Op: "open", Path: p, Err: syscall.EISDIR}
	}
	dir := "."
	for i, name := range parts {
		ents, err := r.fs.ReadDir(dir)
		if err != nil {
			return nil, &os.PathError{Op: "open", Path: p, Err: err}
		}
		var e iofs.DirEntry
		for _, d := range ents {
			if d.Name() == name {
				e = d
				break
			}
		}
		if e == nil {
			return nil, &os.PathError{Op: "open", Path: p, Err: os.ErrNotExist}
		}
		t := e.Type()
		switch last := i == len(parts)-1; {
		case t&iofs.ModeSymlink != 0:
			return nil, &os.PathError{Op: "open", Path: p, Err: syscall.ELOOP}
		case !last && !t.IsDir():
			return nil, &os.PathError{Op: "open", Path: p, Err: syscall.ENOTDIR}
		case last && !t.IsRegular():
			return nil, &os.PathError{Op: "open", Path: p, Err: errors.New("not a regular file")}
		}
		dir = path.Join(dir, name)
	}
	f, err := r.fs.OpenFile(rel, os.O_RDONLY)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: p, Err: err}
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, limit))
}

// recoverRead turns a panic of the squashfs parser on a malformed image
// into an error.
func recoverRead(err *error) {
	if v := recover(); v != nil {
		*err = fmt.Errorf("malformed squashfs: %v", v)
	}
}

// sectionStorage is a read-only backend.Storage over an io.SectionReader.
type sectionStorage struct {
	*io.SectionReader
}

var errReadOnly = errors.New("read-only")

func (s *sectionStorage) Close() error                            { return nil }
func (s *sectionStorage) Stat() (iofs.FileInfo, error)            { return nil, errors.ErrUnsupported }
func (s *sectionStorage) Sys() (*os.File, error)                  { return nil, errors.ErrUnsupported }
func (s *sectionStorage) Writable() (backend.WritableFile, error) { return nil, errReadOnly }
func (s *sectionStorage) Path() string                            { return "" }
