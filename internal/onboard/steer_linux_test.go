//go:build linux

package onboard

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// Reclaim deletes the highest chunk first; Remove deletes the rest and
// stale ballast; a nil Steer is a no-op.
func TestSteerReclaimHighestFirst(t *testing.T) {
	dir := t.TempDir()
	s := &Steer{dir: dir}
	for i, low := range []int64{GiB, 3 * GiB, 7 * GiB} {
		p := filepath.Join(dir, BallastPrefix+strconv.Itoa(i))
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		s.b = append(s.b, Ballast{Path: p, Low: low}) // Size 0: nothing to wait for
	}
	stale := filepath.Join(dir, BallastPrefix+"0099")
	_ = os.WriteFile(stale, nil, 0o600)
	keep := filepath.Join(dir, "capture.tar")
	_ = os.WriteFile(keep, nil, 0o600)
	if !s.Reclaim() || len(s.b) != 2 || !exists(s.b[0].Path) || exists(filepath.Join(dir, BallastPrefix+"2")) {
		t.Fatalf("first reclaim: %+v", s.b)
	}
	if !s.Reclaim() || exists(filepath.Join(dir, BallastPrefix+"1")) || !exists(filepath.Join(dir, BallastPrefix+"0")) {
		t.Fatalf("second reclaim: %+v", s.b)
	}
	s.Remove()
	if left, _ := filepath.Glob(filepath.Join(dir, BallastPrefix+"*")); len(left) != 0 || s.Reclaim() || !exists(keep) {
		t.Fatalf("left %v", left)
	}
	var none *Steer
	none.Remove()
	if none.Reclaim() {
		t.Fatal("nil steer reclaimed")
	}
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

// fsLowest is the lowest disk byte of path's extents.
func fsLowest(t *testing.T, path string, partStart int64) (int64, []Extent) {
	t.Helper()
	f, err := os.Open(path) // #nosec G304 -- test file
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	fe, err := Fiemap(f)
	if err != nil {
		t.Fatal(err)
	}
	st, _ := f.Stat()
	exts, err := DiskExtents(fe, st.Size(), partStart)
	if err != nil {
		t.Fatal(err)
	}
	low := int64(-1)
	for _, e := range exts {
		if low < 0 || e.Offset < low {
			low = e.Offset
		}
	}
	return low, exts
}

// rawLowest is the lowest disk byte of path's extents, unwritten ones
// included.
func rawLowest(t *testing.T, path string, partStart int64) int64 {
	t.Helper()
	f, err := os.Open(path) // #nosec G304 -- test file
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	fe, err := Fiemap(f)
	if err != nil || len(fe) == 0 {
		t.Fatalf("%s: %v %d extents", path, err, len(fe))
	}
	low := fe[0].Physical
	for _, e := range fe {
		low = min(low, e.Physical)
	}
	return partStart + int64(low) // #nosec G115 -- test
}

// preallocate fills dir with n files of size bytes (used space without
// writing it).
func preallocate(t *testing.T, dir string, n int, size int64) {
	t.Helper()
	_ = os.MkdirAll(dir, 0o700)
	for i := 0; i < n; i++ {
		f, err := os.Create(filepath.Join(dir, strconv.Itoa(i))) // #nosec G304 -- test temp dir
		if err != nil {
			t.Fatal(err)
		}
		err = unix.Fallocate(int(f.Fd()), 0, 0, size) // #nosec G115 -- test
		_ = f.Close()
		if err != nil {
			t.Fatalf("prefill %d: %v", i, err)
		}
	}
}

// fakeCapture writes size bytes to path in 4 MiB writes, running guard
// every 64 MiB like the capture's space guard.
func fakeCapture(t *testing.T, path string, size int64, guard func() error) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o600) // #nosec G304 -- test file
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	buf := make([]byte, 4*MiB)
	for i := range buf {
		buf[i] = byte(i * 7)
	}
	for done := int64(0); done < size; done += int64(len(buf)) {
		if done%(64*MiB) == 0 {
			if err := guard(); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := f.Write(buf); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Sync(); err != nil {
		t.Fatal(err)
	}
}

func partStartOf(t *testing.T, part string) int64 {
	t.Helper()
	b, err := os.ReadFile("/sys/class/block/" + part + "/start")
	if err != nil {
		t.Fatal(err)
	}
	n, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return n * 512
}

// A used root with its free space low and high: unsteered, the capture
// lands low; steered, all the free space above the floor is released (only
// ballast below the floor is kept, so the guard has nothing to reclaim),
// every capture and kit extent is at or above the floor, and no ballast is
// left. A need beyond the room above the floor also releases the lower
// chunks.
func TestSteerCaptureLoop(t *testing.T) {
	needLoop(t)
	const capture = 600 * MiB
	for _, fstype := range []string{"ext4", "xfs"} {
		t.Run(fstype, func(t *testing.T) {
			name := loopDisk(t, 6*GiB, false)
			part := name + "p2"
			partStart := partStartOf(t, part)
			mnt := mountFS(t, "/dev/"+part, fstype)
			// A used root with its free space low (the first 1.5 GiB) and
			// high (above 4 GiB): fill it, then delete what lies there.
			used := filepath.Join(mnt, "usr")
			var st unix.Statfs_t
			_ = unix.Statfs(mnt, &st)
			n := int((int64(st.Bfree)*st.Bsize - 64*MiB) / (64 * MiB)) // #nosec G115 -- test
			preallocate(t, used, n, 64*MiB)
			for i := 0; i < n; i++ {
				p := filepath.Join(used, strconv.Itoa(i))
				if low := rawLowest(t, p, partStart); low < partStart+3*GiB/2 || low >= partStart+4*GiB {
					_ = os.Remove(p)
				}
			}
			sh(t, "sync")
			dir := filepath.Join(mnt, "var/lib/admrl-onboard")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			head := 128 * MiB
			floor := SteerFloor(head, capture)

			// Unsteered, for the record.
			fakeCapture(t, filepath.Join(dir, "unsteered"), capture, func() error { return nil })
			low, _ := fsLowest(t, filepath.Join(dir, "unsteered"), partStart)
			t.Logf("%s: unsteered capture lowest extent %d (%s), floor %d (%s)", fstype, low, HumanBytes(low), floor, HumanBytes(floor))
			_ = os.Remove(filepath.Join(dir, "unsteered"))
			sh(t, "sync")

			if err := unix.Statfs(dir, &st); err != nil {
				t.Fatal(err)
			}
			total := int64(st.Blocks) * st.Bsize // #nosec G115 -- test
			guardFloor := total/20 + KitEstimate + 64*MiB
			// Room for half the capture, yet every chunk above the floor goes.
			s, err := SteerCapture(context.Background(), dir, partStart, floor, guardFloor+capture/2, capture+KitEstimate)
			if err != nil {
				t.Fatal(err)
			}
			kept := len(s.b)
			for _, c := range s.b {
				if c.Low >= floor {
					t.Errorf("ballast %s at %d kept at or above the floor %d", c.Path, c.Low, floor)
				}
			}
			reclaimed := 0
			capPath, kitPath := filepath.Join(dir, "capture.tar"), filepath.Join(dir, "kit.tar")
			guard := func() error {
				for {
					_, avail, err := stageSpace(dir)
					if err != nil || avail >= guardFloor {
						return err
					}
					if !s.Reclaim() {
						return errors.New("no ballast left to reclaim")
					}
					reclaimed++
				}
			}
			fakeCapture(t, capPath, capture, guard)
			fakeCapture(t, kitPath, 16*MiB, guard)
			s.Remove()
			if left, _ := filepath.Glob(filepath.Join(dir, BallastPrefix+"*")); len(left) != 0 {
				t.Fatalf("ballast left: %v", left)
			}
			capLow, exts := fsLowest(t, capPath, partStart)
			kitLow, _ := fsLowest(t, kitPath, partStart)
			t.Logf("%s: B %d (%s), partition start %d, ballast %d chunks, %d reclaimed; lowest capture extent %d (%s, %d extents), lowest kit extent %d (%s)",
				fstype, floor, HumanBytes(floor), partStart, kept, reclaimed, capLow, HumanBytes(capLow), len(exts), kitLow, HumanBytes(kitLow))
			if reclaimed != 0 {
				t.Errorf("the guard reclaimed %d chunks with all the room above the floor free", reclaimed)
			}
			if capLow < floor || kitLow < floor {
				t.Fatalf("capture at %d, kit at %d, below the floor %d", capLow, kitLow, floor)
			}
			files := []StageFile{{Name: FileCapture, Path: capPath, UnpackedBytes: capture}, {Name: FileKit, Path: kitPath}}
			if err := CheckStagedCapture(files, partStart, head); err != nil {
				t.Fatal(err)
			}
			if err := CheckStagedCapture(files, partStart, min(capLow, kitLow)-MainNeed(capture)+MiB); err == nil || !strings.Contains(err.Error(), "written too low on the disk") {
				t.Fatalf("a larger head: %v", err)
			}

			// A need beyond everything above the floor releases the chunks
			// below it too, highest first, until it is met.
			s2, err := SteerCapture(context.Background(), dir, partStart, floor, total, MiB)
			if err != nil {
				t.Fatal(err)
			}
			if len(s2.b) != 0 {
				t.Errorf("%d chunks kept though need exceeds all free space", len(s2.b))
			}
			s2.Remove()
		})
	}
}

// Too little free space above the floor refuses before the capture and
// leaves no ballast; a filesystem without FIEMAP runs unsteered.
func TestSteerCaptureRefusedLoop(t *testing.T) {
	needLoop(t)
	name := loopDisk(t, 6*GiB, false)
	part := name + "p2"
	partStart := partStartOf(t, part)
	mnt := mountFS(t, "/dev/"+part, "ext4")
	var st unix.Statfs_t
	_ = unix.Statfs(mnt, &st)
	free := int64(st.Bfree) * st.Bsize // #nosec G115 -- test
	preallocate(t, filepath.Join(mnt, "usr"), int((free-400*MiB)/(8*MiB)), 8*MiB)
	dir := filepath.Join(mnt, "var/lib/admrl-onboard")
	_ = os.MkdirAll(dir, 0o700)
	_ = os.WriteFile(filepath.Join(dir, BallastPrefix+"0042"), nil, 0o600) // a crashed run's
	_, err := SteerCapture(context.Background(), dir, partStart, SteerFloor(128*MiB, 600*MiB), GiB, 664*MiB)
	if err == nil || !strings.Contains(err.Error(), "cannot be written high enough") {
		t.Fatalf("got %v", err)
	}
	t.Log(err)
	if left, _ := filepath.Glob(filepath.Join(dir, BallastPrefix+"*")); len(left) != 0 {
		t.Fatalf("ballast left: %v", left)
	}

	shm := t.TempDir()
	sh(t, "mount", "-t", "tmpfs", "-o", "size=96m", "tmpfs", shm)
	t.Cleanup(func() { _ = unix.Unmount(shm, 0) })
	if _, err := SteerCapture(context.Background(), shm, 0, GiB, MiB, MiB); !errors.Is(err, ErrSteerUnsupported) {
		t.Fatalf("tmpfs: %v", err)
	}
	if left, _ := filepath.Glob(filepath.Join(shm, BallastPrefix+"*")); len(left) != 0 {
		t.Fatalf("tmpfs ballast left: %v", left)
	}
}
