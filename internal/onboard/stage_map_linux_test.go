//go:build linux

package onboard

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// writeMapAbove holds every try that lands below the floor (renamed to
// ballast, so the next try cannot get the same blocks), keeps going, and
// deletes what it held once the map is placed or it gives up; the map
// itself is left at its size, the reservation freed.
func TestWriteMapAboveHoldsLowTries(t *testing.T) {
	old := mapFiemap
	t.Cleanup(func() { mapFiemap = old })
	const floor = 64 * MiB
	var heldSeen []int
	dir := t.TempDir()
	mb := []byte("map\n")
	low := 3
	call := 0
	mapFiemap = func(f *os.File) ([]FsExtent, error) {
		held, _ := filepath.Glob(filepath.Join(dir, BallastPrefix+"map-*"))
		heldSeen = append(heldSeen, len(held))
		call++
		phys := uint64(MiB) * uint64(call) // below the floor
		if call > low {
			phys = uint64(floor + int64(call)*MiB) // #nosec G115 -- test
		}
		return []FsExtent{{Logical: 0, Physical: phys, Length: Block, Flags: FiemapExtentLast}}, nil
	}
	ext, err := writeMapAbove(filepath.Join(dir, MapName), mb, 0, floor)
	if err != nil {
		t.Fatal(err)
	}
	if ext.Offset != floor+4*MiB || ext.Length != int64(len(mb)) {
		t.Fatalf("ext %+v", ext)
	}
	// Try k sees the k-1 earlier low tries still held.
	if len(heldSeen) != 4 || heldSeen[0] != 0 || heldSeen[1] != 1 || heldSeen[2] != 2 || heldSeen[3] != 3 {
		t.Fatalf("held before each try: %v", heldSeen)
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 || ents[0].Name() != MapName {
		t.Fatalf("left: %v", ents)
	}
	if fi, _ := os.Stat(filepath.Join(dir, MapName)); fi.Size() != int64(len(mb)) {
		t.Fatalf("map size %d", fi.Size())
	}

	// Always low: ErrMapLow naming the lowest try, nothing left behind.
	call, low, heldSeen = 0, 1<<30, nil
	_, err = writeMapAbove(filepath.Join(dir, MapName), mb, 0, floor)
	if !errors.Is(err, ErrMapLow) || !strings.Contains(err.Error(), "the lowest at byte 1048576") || !strings.Contains(err.Error(), "--stage <disk>") {
		t.Fatalf("%v", err)
	}
	if heldSeen[mapPlaceTries-1] != mapPlaceTries-1 {
		t.Fatalf("held before the last try: %v", heldSeen)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Fatalf("left after refusal: %v", ents)
	}
}

// A non-success return leaves no onboard.map: the write fails (a full
// filesystem) or the filesystem has no FIEMAP (tmpfs).
func TestWriteMapAboveFailureLeavesNoMap(t *testing.T) {
	needLoop(t)
	mb := []byte("admrl-onboard-map v1\n" + strings.Repeat("x", 3000))
	t.Run("no FIEMAP", func(t *testing.T) {
		mnt := t.TempDir()
		sh(t, "mount", "-t", "tmpfs", "-o", "size=64m", "tmpfs", mnt)
		t.Cleanup(func() { _ = unix.Unmount(mnt, 0) })
		if _, err := writeMapAbove(filepath.Join(mnt, MapName), mb, 0, 0); err == nil {
			t.Fatal("tmpfs accepted")
		}
		if ents, _ := os.ReadDir(mnt); len(ents) != 0 {
			t.Fatalf("left %v", ents)
		}
	})
	t.Run("write fails (ENOSPC)", func(t *testing.T) {
		img := filepath.Join(t.TempDir(), "fs.img")
		sh(t, "truncate", "-s", "8M", img)
		sh(t, "mkfs.ext4", "-F", "-q", img)
		mnt := t.TempDir()
		sh(t, "mount", "-o", "loop", img, mnt)
		t.Cleanup(func() { _ = unix.Unmount(mnt, 0) })
		fill, err := os.Create(filepath.Join(mnt, "fill"))
		if err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 64*1024)
		for {
			if _, err := fill.Write(buf); err != nil {
				break
			}
		}
		_ = fill.Sync()
		fill.Close()
		_, err = writeMapAbove(filepath.Join(mnt, MapName), mb, 0, 0)
		if err == nil {
			t.Fatal("full filesystem accepted")
		}
		if _, serr := os.Stat(filepath.Join(mnt, MapName)); serr == nil {
			t.Fatalf("onboard.map left after: %v", err)
		}
	})
}
