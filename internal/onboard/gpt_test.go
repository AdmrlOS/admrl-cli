package onboard

import (
	"bytes"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"testing"
)

// memDisk is an in-memory disk.
type memDisk struct{ b []byte }

func (m *memDisk) ReadAt(p []byte, off int64) (int, error) {
	if off >= int64(len(m.b)) {
		return 0, errors.New("eof")
	}
	n := copy(p, m.b[off:])
	if n < len(p) {
		return n, errors.New("short")
	}
	return n, nil
}

func (m *memDisk) WriteAt(p []byte, off int64) (int, error) { return copy(m.b[off:], p), nil }

func TestReadGPT(t *testing.T) {
	d := &memDisk{b: make([]byte, 64<<20)}
	writeTestGPT(t, d)
	g, err := ReadGPT(d, 0)
	if err != nil {
		t.Fatal(err)
	}
	if g.SectorSize != 512 || len(g.Partitions) != 2 || g.DiskGUID != "11111111-2222-4333-8444-555555555555" {
		t.Fatalf("%+v", g)
	}
	esp := g.Partitions[0]
	if esp.Index != 1 || esp.TypeGUID != ESPTypeGUID || esp.PartGUID != testGUID || esp.Name != "EFI System Partition" ||
		esp.FirstLBA != 2048 || esp.LastLBA != 4095 {
		t.Fatalf("%+v", esp)
	}
	if g.Partitions[1].Index != 3 { // entry 2 is empty
		t.Fatalf("%+v", g.Partitions[1])
	}
	if p := g.ByStart(2048 * 512); p == nil || p.Index != 1 || GUIDString(p.GUIDBytes()) != testGUID {
		t.Fatal("ByStart")
	}
	if g.ByStart(1) != nil {
		t.Fatal("ByStart(1)")
	}
	// A corrupted entry array is refused.
	d.b[1024+40] ^= 1
	if _, err := ReadGPT(d, 512); err == nil {
		t.Fatal("bad entry crc accepted")
	}
	d.b[1024+40] ^= 1
	d.b[512+30] ^= 1
	if _, err := ReadGPT(d, 512); err == nil {
		t.Fatal("bad header crc accepted")
	}
	if _, err := ReadGPT(&memDisk{b: make([]byte, 1<<20)}, 0); !errors.Is(err, ErrNoGPT) {
		t.Fatalf("blank disk: %v", err)
	}
}

// writeTestGPT mirrors onboardtest.WriteGPT (that package imports this one).
func writeTestGPT(t *testing.T, d *memDisk) {
	t.Helper()
	ents := make([]byte, 128*128)
	put := func(i int, ty, id, name string, first, last uint64) {
		e := ents[i*128:]
		tg, _ := ParseGUID(ty)
		pg, _ := ParseGUID(id)
		copy(e, tg[:])
		copy(e[16:], pg[:])
		binary.LittleEndian.PutUint64(e[32:], first)
		binary.LittleEndian.PutUint64(e[40:], last)
		copy(e[56:], UTF16LE(name, false))
	}
	put(0, ESPTypeGUID, testGUID, "EFI System Partition", 2048, 4095)
	put(2, "0fc63daf-8483-4772-8e79-3d69d8477de4", "6a0d8c6e-5b7f-4c41-9d0e-000000000003", "root", 4096, 100000)
	h := make([]byte, 92)
	copy(h, "EFI PART")
	binary.LittleEndian.PutUint32(h[12:], 92)
	dg, _ := ParseGUID("11111111-2222-4333-8444-555555555555")
	copy(h[56:], dg[:])
	binary.LittleEndian.PutUint64(h[72:], 2)
	binary.LittleEndian.PutUint32(h[80:], 128)
	binary.LittleEndian.PutUint32(h[84:], 128)
	binary.LittleEndian.PutUint32(h[88:], crc32.ChecksumIEEE(ents))
	binary.LittleEndian.PutUint32(h[16:], crc32.ChecksumIEEE(h))
	_, _ = d.WriteAt(h, 512)
	_, _ = d.WriteAt(ents, 1024)
}

func TestHashExtents(t *testing.T) {
	d := &memDisk{b: make([]byte, 64<<10)}
	copy(d.b[8192:], bytes.Repeat([]byte("a"), 4096))
	copy(d.b[40960:], []byte("bc"))
	f := File{Name: FileInstaller, Size: 4098, Extents: []Extent{{8192, 4096}, {40960, 4096}}}
	sum, _, _ := HashFile(bytes.NewReader(append(bytes.Repeat([]byte("a"), 4096), 'b', 'c')))
	f.SHA256 = sum
	if err := VerifyFile(d, f); err != nil {
		t.Fatal(err)
	}
	d.b[40961] = 'x'
	if err := VerifyFile(d, f); err == nil {
		t.Fatal("corruption not detected")
	}
	f.Extents = f.Extents[:1]
	if err := VerifyFile(d, f); err == nil {
		t.Fatal("short extents accepted")
	}
}
