//go:build linux

package onboard

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"golang.org/x/sys/unix"
)

// writeMapAbove on a real filesystem whose free space below the floor is
// one hole of the map's reservation exactly where the filesystem allocates
// a new file in the stage directory first (found by a probe file, then
// freed after the filesystem is filled): the first try lands in it and is
// held, so the next try gets blocks above the floor. The map ends up as one
// extent at or above the floor and nothing held is left. With no free
// space above the floor it gives up with ErrMapLow and leaves nothing.
func TestWriteMapAboveLoop(t *testing.T) {
	needLoop(t)
	for _, fstype := range []string{"ext4", "xfs"} {
		t.Run(fstype, func(t *testing.T) {
			name := loopDisk(t, 2*GiB, false)
			part := name + "p2"
			partStart := partStartOf(t, part)
			mnt := mountFS(t, "/dev/"+part, fstype)
			dir := filepath.Join(mnt, "var/lib/admrl-onboard")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			// Where a new file in dir is allocated first.
			probe := filepath.Join(dir, "probe")
			preallocateFile(t, probe, mapReserve)
			hole := rawLowest(t, probe, partStart)
			var st unix.Statfs_t
			_ = unix.Statfs(mnt, &st)
			free := int64(st.Bfree) * st.Bsize // #nosec G115 -- test
			used := filepath.Join(mnt, "usr")
			preallocate(t, used, int((free-64*MiB)/mapReserve), mapReserve)
			fillUp(t, filepath.Join(mnt, "usr2"), 256*1024) // what is left, below the floor
			floor := alignUp(hole+mapReserve, MiB)
			// Free everything above the floor and the probe (the hole).
			ents, _ := os.ReadDir(used)
			above := int64(0)
			for _, e := range ents {
				p := filepath.Join(used, e.Name())
				if rawLowest(t, p, partStart) >= floor {
					_ = os.Remove(p)
					above += mapReserve
				}
			}
			if above < 4*mapReserve {
				t.Skipf("%s: the first allocation is at %d, too near the end to leave room above it", fstype, hole)
			}
			_ = os.Remove(probe)
			sh(t, "sync")
			mb := []byte("admrl-onboard-map v1\n" + string(make([]byte, 3000)))
			ext, err := writeMapAbove(filepath.Join(dir, MapName), mb, partStart, floor)
			if err != nil {
				t.Fatal(err)
			}
			got, _ := fsLowest(t, filepath.Join(dir, MapName), partStart)
			t.Logf("%s: hole at %d, floor %d, %s free above, map at %d (FIEMAP %d)", fstype, hole, floor, HumanBytes(above), ext.Offset, got)
			if ext.Offset < floor || got != ext.Offset || ext.Length != int64(len(mb)) {
				t.Fatalf("map at %d (FIEMAP %d), floor %d", ext.Offset, got, floor)
			}
			if fi, err := os.Stat(filepath.Join(dir, MapName)); err != nil || fi.Size() != int64(len(mb)) {
				t.Fatalf("map size %v %v", fi, err)
			}
			if left, _ := filepath.Glob(filepath.Join(dir, BallastPrefix+"*")); len(left) != 0 {
				t.Fatalf("held allocations left: %v", left)
			}
			disk, err := os.Open("/dev/" + name) // #nosec G304 -- the test's loop disk
			if err != nil {
				t.Fatal(err)
			}
			defer disk.Close()
			dropCache(disk)
			if err := checkMapOnDisk(disk, ext, mb); err != nil {
				t.Fatal(err)
			}
			// No room above the floor at all: refused, nothing left.
			_ = os.Remove(filepath.Join(dir, MapName))
			_, err = writeMapAbove(filepath.Join(dir, MapName), mb, partStart, partStart+4*GiB)
			if !errors.Is(err, ErrMapLow) {
				t.Fatalf("no room above: %v", err)
			}
			if left, _ := filepath.Glob(filepath.Join(dir, "*")); len(left) != 0 {
				t.Fatalf("left after refusal: %v", left)
			}
		})
	}
}

// fillUp preallocates size-byte files in dir until the filesystem is full.
func fillUp(t *testing.T, dir string, size int64) {
	t.Helper()
	_ = os.MkdirAll(dir, 0o700)
	for i := 0; ; i++ {
		f, err := os.Create(filepath.Join(dir, "f"+strconv.Itoa(i))) // #nosec G304 -- test temp dir
		if err != nil {
			return
		}
		err = unix.Fallocate(int(f.Fd()), 0, 0, size) // #nosec G115 -- test
		_ = f.Close()
		if err != nil {
			return
		}
	}
}

// preallocateFile makes path with size bytes allocated (not written).
func preallocateFile(t *testing.T, path string, size int64) {
	t.Helper()
	f, err := os.Create(path) // #nosec G304 -- test temp dir
	if err != nil {
		t.Fatal(err)
	}
	err = unix.Fallocate(int(f.Fd()), 0, 0, size) // #nosec G115 -- test
	_ = f.Close()
	if err != nil {
		t.Fatal(err)
	}
}
