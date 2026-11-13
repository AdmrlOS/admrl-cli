package onboard

import (
	"encoding/binary"
	"fmt"
	"strings"
)

// FIEMAP ABI (linux/fiemap.h). Laid out by hand so the request and reply
// are plain byte slices, tested without a kernel.
//
//	struct fiemap {              // 32 bytes
//	    __u64 fm_start;          //  0
//	    __u64 fm_length;         //  8
//	    __u32 fm_flags;          // 16
//	    __u32 fm_mapped_extents; // 20
//	    __u32 fm_extent_count;   // 24
//	    __u32 fm_reserved;       // 28
//	    struct fiemap_extent fm_extents[];
//	};
//	struct fiemap_extent {       // 56 bytes
//	    __u64 fe_logical;        //  0
//	    __u64 fe_physical;       //  8
//	    __u64 fe_length;         // 16
//	    __u64 fe_reserved64[2];  // 24
//	    __u32 fe_flags;          // 40
//	    __u32 fe_reserved[3];    // 44
//	};
const (
	fiemapHeaderSize = 32
	fiemapExtentSize = 56

	// FSIocFiemap is _IOWR('f', 11, struct fiemap): the same on every
	// Linux architecture (the struct is 32 bytes).
	FSIocFiemap = 0xC020660B

	FiemapFlagSync = 0x00000001
	FiemapMaxOff   = ^uint64(0)
)

// Extent flags.
const (
	FiemapExtentLast          = 0x00000001
	FiemapExtentUnknown       = 0x00000002
	FiemapExtentDelalloc      = 0x00000004
	FiemapExtentEncoded       = 0x00000008
	FiemapExtentDataEncrypted = 0x00000080
	FiemapExtentNotAligned    = 0x00000100
	FiemapExtentDataInline    = 0x00000200
	FiemapExtentDataTail      = 0x00000400
	FiemapExtentUnwritten     = 0x00000800
	FiemapExtentMerged        = 0x00001000
	FiemapExtentShared        = 0x00002000
)

// fiemapRefused are the flags that make an extent unusable for reading the
// file back from the raw disk (contract 6.1).
const fiemapRefused = FiemapExtentUnknown | FiemapExtentDelalloc | FiemapExtentEncoded | FiemapExtentDataEncrypted |
	FiemapExtentNotAligned | FiemapExtentDataInline | FiemapExtentDataTail | FiemapExtentUnwritten

var fiemapFlagNames = []struct {
	bit  uint32
	name string
}{
	{FiemapExtentUnknown, "UNKNOWN"}, {FiemapExtentDelalloc, "DELALLOC"}, {FiemapExtentEncoded, "ENCODED"},
	{FiemapExtentDataEncrypted, "DATA_ENCRYPTED"}, {FiemapExtentNotAligned, "NOT_ALIGNED"},
	{FiemapExtentDataInline, "DATA_INLINE"}, {FiemapExtentDataTail, "DATA_TAIL"}, {FiemapExtentUnwritten, "UNWRITTEN"},
}

// FsExtent is one extent as the filesystem reports it, offsets relative to
// the filesystem's block device.
type FsExtent struct {
	Logical, Physical, Length uint64
	Flags                     uint32
}

// encodeFiemapRequest builds the ioctl buffer for up to count extents from
// logical offset start to the end of the file.
func encodeFiemapRequest(start uint64, count uint32, flags uint32) []byte {
	b := make([]byte, fiemapHeaderSize+int(count)*fiemapExtentSize)
	binary.NativeEndian.PutUint64(b[0:], start)
	binary.NativeEndian.PutUint64(b[8:], FiemapMaxOff-start)
	binary.NativeEndian.PutUint32(b[16:], flags)
	binary.NativeEndian.PutUint32(b[24:], count)
	return b
}

// decodeFiemapReply reads the extents the kernel filled in.
func decodeFiemapReply(b []byte) ([]FsExtent, error) {
	if len(b) < fiemapHeaderSize {
		return nil, fmt.Errorf("fiemap: short reply")
	}
	n := binary.NativeEndian.Uint32(b[20:])
	room := binary.NativeEndian.Uint32(b[24:])
	if n > room || fiemapHeaderSize+int(n)*fiemapExtentSize > len(b) {
		return nil, fmt.Errorf("fiemap: %d mapped extents in room for %d", n, room)
	}
	out := make([]FsExtent, n)
	for i := range out {
		e := b[fiemapHeaderSize+i*fiemapExtentSize:]
		out[i] = FsExtent{
			Logical:  binary.NativeEndian.Uint64(e[0:]),
			Physical: binary.NativeEndian.Uint64(e[8:]),
			Length:   binary.NativeEndian.Uint64(e[16:]),
			Flags:    binary.NativeEndian.Uint32(e[40:]),
		}
	}
	return out, nil
}

// refusedFlags names the refused flags set in f ("" when none).
func refusedFlags(f uint32) string {
	var n []string
	for _, x := range fiemapFlagNames {
		if f&x.bit != 0 {
			n = append(n, x.name)
		}
	}
	return strings.Join(n, "|")
}

// DiskExtents checks the filesystem extents of a file of size bytes and
// turns them into whole-disk extents (partition start + fe_physical),
// merging physically contiguous neighbours. Every byte of the file must be
// covered, in order, without holes, by extents with none of the refused
// flags, aligned to Block.
func DiskExtents(fs []FsExtent, size int64, partStart int64) ([]Extent, error) {
	if partStart < 0 || partStart%Block != 0 {
		return nil, fmt.Errorf("partition start %d is not %d-byte aligned", partStart, Block)
	}
	out := make([]Extent, 0, len(fs))
	var next uint64
	for i, e := range fs {
		if bad := refusedFlags(e.Flags & fiemapRefused); bad != "" {
			return nil, fmt.Errorf("extent %d (file offset %d) has flags %s: the file cannot be read back from the raw disk", i, e.Logical, bad)
		}
		if e.Logical != next {
			return nil, fmt.Errorf("file has a hole at offset %d (next extent starts at %d)", next, e.Logical)
		}
		if e.Length == 0 || e.Physical%Block != 0 || e.Length%Block != 0 {
			return nil, fmt.Errorf("extent %d (%d+%d) is not %d-byte aligned", i, e.Physical, e.Length, Block)
		}
		if e.Physical > 1<<62 || e.Length > 1<<62 {
			return nil, fmt.Errorf("extent %d out of range", i)
		}
		off := partStart + int64(e.Physical) // #nosec G115 -- bounded above
		ln := int64(e.Length)                // #nosec G115 -- bounded above
		if k := len(out); k > 0 && out[k-1].Offset+out[k-1].Length == off {
			out[k-1].Length += ln
		} else {
			out = append(out, Extent{Offset: off, Length: ln})
		}
		next += e.Length
		if int64(next) >= size { // #nosec G115 -- bounded above
			break
		}
	}
	if int64(next) < size { // #nosec G115 -- bounded above
		return nil, fmt.Errorf("extents cover %d of %d bytes", next, size)
	}
	return out, nil
}
