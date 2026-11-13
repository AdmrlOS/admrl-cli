//go:build linux

package onboard

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// DefaultHost is the running system.
func DefaultHost() *Host {
	var u unix.Utsname
	kernel := ""
	if unix.Uname(&u) == nil {
		kernel = unix.ByteSliceToString(u.Release[:])
	}
	return &Host{
		Euid:     os.Geteuid,
		GOARCH:   runtime.GOARCH,
		Kernel:   kernel,
		Hostname: os.Hostname,
		StatDev: func(path string) (uint64, error) {
			var st unix.Stat_t
			if err := unix.Stat(path, &st); err != nil {
				return 0, err
			}
			return st.Dev, nil
		},
		Statfs: func(path string) (int64, int64, int64, error) {
			var s unix.Statfs_t
			if err := unix.Statfs(path, &s); err != nil {
				return 0, 0, 0, err
			}
			bs := int64(s.Bsize)
			return int64(s.Type), int64(s.Bavail) * bs, int64(s.Blocks) * bs, nil // #nosec G115 -- block counts of a real filesystem fit int64
		},
		OpenDisk: func(path string) (DiskReader, error) {
			return os.Open(path) // #nosec G304 -- a whole-disk device chosen by the preflight
		},
	}
}

// Fiemap returns the extents of the open file f, syncing it first
// (FIEMAP_FLAG_SYNC).
func Fiemap(f *os.File) ([]FsExtent, error) {
	const batch = 256
	var out []FsExtent
	var start uint64
	for {
		buf := encodeFiemapRequest(start, batch, FiemapFlagSync)
		_, _, e := unix.Syscall(unix.SYS_IOCTL, f.Fd(), uintptr(FSIocFiemap), uintptr(unsafe.Pointer(&buf[0]))) // #nosec G103 -- FIEMAP needs the raw buffer; layout in fiemap.go
		if e != 0 {
			if errors.Is(e, unix.EOPNOTSUPP) || errors.Is(e, unix.ENOTTY) {
				return nil, fmt.Errorf("the filesystem does not report file extents (FIEMAP): %w", e)
			}
			return nil, fmt.Errorf("FIEMAP: %w", e)
		}
		got, err := decodeFiemapReply(buf)
		if err != nil {
			return nil, err
		}
		if len(got) == 0 {
			return out, nil
		}
		out = append(out, got...)
		last := got[len(got)-1]
		if last.Flags&FiemapExtentLast != 0 {
			return out, nil
		}
		start = last.Logical + last.Length
	}
}

// dropCache drops clean cached pages of a block device so reads come from
// the disk, not from a cache filled before the file was written.
func dropCache(f *os.File) {
	_ = unix.Fadvise(int(f.Fd()), 0, 0, unix.FADV_DONTNEED) // #nosec G115 -- fd fits int
}
