package onboard

import (
	"encoding/binary"
	"strings"
	"testing"
)

func TestFiemapRequestLayout(t *testing.T) {
	b := encodeFiemapRequest(8192, 3, FiemapFlagSync)
	if len(b) != 32+3*56 {
		t.Fatalf("len %d", len(b))
	}
	ne := binary.NativeEndian
	if ne.Uint64(b[0:]) != 8192 || ne.Uint64(b[8:]) != ^uint64(0)-8192 || ne.Uint32(b[16:]) != 1 ||
		ne.Uint32(b[20:]) != 0 || ne.Uint32(b[24:]) != 3 || ne.Uint32(b[28:]) != 0 {
		t.Fatalf("header % x", b[:32])
	}
	if FSIocFiemap != 0xC0000000|32<<16|'f'<<8|11 { // _IOWR('f', 11, 32 bytes)
		t.Fatalf("ioctl number %#x", FSIocFiemap)
	}
}

func TestFiemapReplyDecode(t *testing.T) {
	b := encodeFiemapRequest(0, 2, 0)
	ne := binary.NativeEndian
	ne.PutUint32(b[20:], 2)
	put := func(i int, l, p, n uint64, f uint32) {
		e := b[32+i*56:]
		ne.PutUint64(e[0:], l)
		ne.PutUint64(e[8:], p)
		ne.PutUint64(e[16:], n)
		ne.PutUint64(e[24:], 0xdead) // reserved, ignored
		ne.PutUint32(e[40:], f)
	}
	put(0, 0, 1<<20, 4096, 0)
	put(1, 4096, 2<<20, 8192, FiemapExtentLast)
	got, err := decodeFiemapReply(b)
	if err != nil {
		t.Fatal(err)
	}
	want := []FsExtent{{0, 1 << 20, 4096, 0}, {4096, 2 << 20, 8192, FiemapExtentLast}}
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("%+v", got)
	}
	ne.PutUint32(b[20:], 3) // more mapped than room
	if _, err := decodeFiemapReply(b); err == nil {
		t.Fatal("overflow accepted")
	}
	if _, err := decodeFiemapReply(b[:8]); err == nil {
		t.Fatal("short accepted")
	}
}

func TestDiskExtents(t *testing.T) {
	const part = 513 << 20
	exts, err := DiskExtents([]FsExtent{
		{0, 4096 * 10, 4096 * 4, 0},
		{4096 * 4, 4096 * 14, 4096 * 2, FiemapExtentMerged}, // contiguous: merged
		{4096 * 6, 4096 * 100, 4096 * 4, FiemapExtentLast | FiemapExtentShared},
	}, 4096*9+1, part)
	if err != nil {
		t.Fatal(err)
	}
	want := []Extent{{part + 4096*10, 4096 * 6}, {part + 4096*100, 4096 * 4}}
	if len(exts) != 2 || exts[0] != want[0] || exts[1] != want[1] {
		t.Fatalf("%+v", exts)
	}
	// Extents past the end of the file are ignored (preallocation).
	exts, err = DiskExtents([]FsExtent{{0, 4096, 4096, 0}, {4096, 1 << 30, 4096, FiemapExtentUnwritten}}, 4096, 0)
	if err != nil || len(exts) != 1 {
		t.Fatalf("%v %+v", err, exts)
	}

	for name, c := range map[string]struct {
		fs   []FsExtent
		size int64
		part int64
		want string
	}{
		"unwritten": {[]FsExtent{{0, 0, 4096, FiemapExtentUnwritten}}, 10, 0, "UNWRITTEN"},
		"delalloc":  {[]FsExtent{{0, 0, 4096, FiemapExtentDelalloc | FiemapExtentUnknown}}, 10, 0, "UNKNOWN|DELALLOC"},
		"encoded":   {[]FsExtent{{0, 0, 4096, FiemapExtentEncoded}}, 10, 0, "ENCODED"},
		"encrypted": {[]FsExtent{{0, 0, 4096, FiemapExtentDataEncrypted}}, 10, 0, "DATA_ENCRYPTED"},
		"inline":    {[]FsExtent{{0, 0, 4096, FiemapExtentDataInline | FiemapExtentNotAligned}}, 10, 0, "NOT_ALIGNED|DATA_INLINE"},
		"tail":      {[]FsExtent{{0, 0, 4096, FiemapExtentDataTail}}, 10, 0, "DATA_TAIL"},
		"hole":      {[]FsExtent{{0, 0, 4096, 0}, {8192, 8192, 4096, 0}}, 12288, 0, "hole at offset 4096"},
		"short":     {[]FsExtent{{0, 0, 4096, 0}}, 8192, 0, "cover 4096 of 8192"},
		"none":      {nil, 1, 0, "cover 0 of 1"},
		"phys":      {[]FsExtent{{0, 512, 4096, 0}}, 10, 0, "aligned"},
		"length":    {[]FsExtent{{0, 0, 1024, 0}}, 10, 0, "aligned"},
		"part":      {[]FsExtent{{0, 0, 4096, 0}}, 10, 512, "partition start"},
	} {
		if _, err := DiskExtents(c.fs, c.size, c.part); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
}
