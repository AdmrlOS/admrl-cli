package onboard

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"unicode/utf16"
)

// GPTPartition is one used entry of a GUID partition table.
type GPTPartition struct {
	Index    int // 1-based entry index (the kernel's partition number)
	FirstLBA uint64
	LastLBA  uint64 // inclusive
	TypeGUID string
	PartGUID string
	Name     string
	Attrs    uint64
	partGUID [16]byte
}

// GUIDBytes is the partition GUID in its on-disk form.
func (p GPTPartition) GUIDBytes() [16]byte { return p.partGUID }

// GPT is a parsed primary GUID partition table.
type GPT struct {
	SectorSize int
	DiskGUID   string
	Partitions []GPTPartition
}

// ESPTypeGUID is the EFI System Partition type.
const ESPTypeGUID = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"

// ErrNoGPT means the disk has no valid primary GPT at the tried sector sizes.
var ErrNoGPT = errors.New("no GUID partition table")

// ReadGPT parses the primary GPT of a disk. sectorSize 0 tries 512 then 4096.
// Header and entry-array CRCs are checked.
func ReadGPT(r io.ReaderAt, sectorSize int) (*GPT, error) {
	sizes := []int{512, 4096}
	if sectorSize != 0 {
		sizes = []int{sectorSize}
	}
	var last error = ErrNoGPT
	for _, ss := range sizes {
		g, err := readGPT(r, ss)
		if err == nil {
			return g, nil
		}
		if !errors.Is(err, ErrNoGPT) {
			last = err
		}
	}
	return nil, last
}

func readGPT(r io.ReaderAt, ss int) (*GPT, error) {
	hdr := make([]byte, ss)
	if _, err := r.ReadAt(hdr, int64(ss)); err != nil {
		return nil, ErrNoGPT
	}
	if !bytes.Equal(hdr[:8], []byte("EFI PART")) {
		return nil, ErrNoGPT
	}
	hsize := binary.LittleEndian.Uint32(hdr[12:])
	if hsize < 92 || int(hsize) > ss {
		return nil, fmt.Errorf("gpt: bad header size %d", hsize)
	}
	want := binary.LittleEndian.Uint32(hdr[16:])
	h := append([]byte(nil), hdr[:hsize]...)
	binary.LittleEndian.PutUint32(h[16:], 0)
	if crc32.ChecksumIEEE(h) != want {
		return nil, errors.New("gpt: header checksum mismatch")
	}
	var dg [16]byte
	copy(dg[:], hdr[56:72])
	entLBA := binary.LittleEndian.Uint64(hdr[72:])
	n := binary.LittleEndian.Uint32(hdr[80:])
	esz := binary.LittleEndian.Uint32(hdr[84:])
	entCRC := binary.LittleEndian.Uint32(hdr[88:])
	if esz < 128 || esz > 4096 || n == 0 || n > 4096 || entLBA > 1<<40 {
		return nil, fmt.Errorf("gpt: bad entry array (%d entries of %d bytes)", n, esz)
	}
	ents := make([]byte, int(n)*int(esz))
	if _, err := r.ReadAt(ents, int64(entLBA)*int64(ss)); err != nil { // #nosec G115 -- bounded above
		return nil, fmt.Errorf("gpt: read entries: %w", err)
	}
	if crc32.ChecksumIEEE(ents) != entCRC {
		return nil, errors.New("gpt: entry array checksum mismatch")
	}
	g := &GPT{SectorSize: ss, DiskGUID: GUIDString(dg)}
	for i := 0; i < int(n); i++ {
		e := ents[i*int(esz) : (i+1)*int(esz)]
		var tg, pg [16]byte
		copy(tg[:], e[0:16])
		copy(pg[:], e[16:32])
		if tg == ([16]byte{}) {
			continue
		}
		var name []uint16
		for j := 56; j+1 < 128; j += 2 {
			c := binary.LittleEndian.Uint16(e[j:])
			if c == 0 {
				break
			}
			name = append(name, c)
		}
		g.Partitions = append(g.Partitions, GPTPartition{
			Index: i + 1, FirstLBA: binary.LittleEndian.Uint64(e[32:]), LastLBA: binary.LittleEndian.Uint64(e[40:]),
			Attrs: binary.LittleEndian.Uint64(e[48:]), TypeGUID: GUIDString(tg), PartGUID: GUIDString(pg),
			Name: string(utf16.Decode(name)), partGUID: pg,
		})
	}
	return g, nil
}

// ByStart returns the partition starting at the byte offset, or nil.
func (g *GPT) ByStart(offset int64) *GPTPartition {
	for i := range g.Partitions {
		if int64(g.Partitions[i].FirstLBA)*int64(g.SectorSize) == offset { // #nosec G115 -- LBAs of a real disk fit int64
			return &g.Partitions[i]
		}
	}
	return nil
}
