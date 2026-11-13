//go:build linux

package onboard

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// Regression tests for sparse files (addendum E10) and the stage directory
// under --include (E9).

// sparseFile creates a size-byte file with one data byte in the middle.
func sparseFile(t *testing.T, p string, size int64) (allocated int64) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(p) // #nosec G304 -- test temp dir
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(size); err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte("x"), size/2); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	var st unix.Stat_t
	if err := unix.Stat(p, &st); err != nil {
		t.Fatal(err)
	}
	if st.Blocks*512 >= size/2 {
		t.Skipf("the test filesystem does not keep holes (%d of %d bytes allocated)", st.Blocks*512, size)
	}
	return st.Blocks * 512
}

// Login history is persistent too: refuse large sparse logs rather than omit.
func TestCaptureRefusesSparseLastlog(t *testing.T) {
	root := t.TempDir()
	mkTree(t, root, map[string]string{"var/log/syslog": "log\n"})
	sparseFile(t, filepath.Join(root, "var/log/lastlog"), 1<<30)
	sparseFile(t, filepath.Join(root, "var/log/faillog"), 1<<30)
	withProc(t, "22 1 8:2 / "+root+" rw - ext4 /dev/sda2 rw\n", "")
	found, err := ScanSparse(context.Background(), CaptureOptions{Root: root})
	if err != nil || len(found) != 2 {
		t.Fatalf("scan: %v %+v", err, found)
	}
	found, err = ScanSparse(context.Background(), CaptureOptions{Root: root, Exclude: []string{"/var/log/lastlog", "/var/log/faillog"}})
	if err != nil || len(found) != 0 {
		t.Fatalf("explicit excludes: %v %+v", err, found)
	}
}

// Any other large sparse file is refused by the preflight scan and by the
// writer, and stored in full with IncludeSparse.
func TestCaptureRefusesSparseFiles(t *testing.T) {
	root := t.TempDir()
	mkTree(t, root, map[string]string{"etc/os-release": "PRETTY_NAME=\"T\"\n", "srv/small": "s", "tmp/": "/"})
	alloc := sparseFile(t, filepath.Join(root, "srv/disk.img"), 256<<20)
	sparseFile(t, filepath.Join(root, "srv/data/small-sparse"), 8<<20) // under 64 MiB: stored
	sparseFile(t, filepath.Join(root, "tmp/excluded.img"), 256<<20)    // excluded by default
	sparseFile(t, filepath.Join(root, "srv/left-out.img"), 256<<20)
	withProc(t, "22 1 8:2 / "+root+" rw - ext4 /dev/sda2 rw\n", "")
	opts := CaptureOptions{Root: root, Exclude: []string{"/srv/left-out.img"}}

	found, err := ScanSparse(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 1 || found[0].Path != "/srv/disk.img" || found[0].Size != 256<<20 || found[0].Data != alloc {
		t.Fatalf("scan %+v", found)
	}

	var buf bytes.Buffer
	_, err = NewLayerWriter().Write(context.Background(), pipeOnly{w: &buf}, nil, opts)
	var se *SparseError
	if !errors.As(err, &se) || len(se.Files) != 1 || se.Files[0].Path != "/srv/disk.img" {
		t.Fatalf("writer: %v", err)
	}

	opts.IncludeSparse = true
	if found, err := ScanSparse(context.Background(), opts); err != nil || found != nil {
		t.Fatalf("scan with IncludeSparse: %v %v", found, err)
	}
	buf.Reset()
	res, err := NewLayerWriter().Write(context.Background(), pipeOnly{w: &buf}, nil, opts)
	if err != nil {
		t.Fatal(err)
	}
	if res.UnpackedBytes < 256<<20 {
		t.Fatalf("IncludeSparse stored %d bytes", res.UnpackedBytes)
	}
}

func TestScanSparseErrors(t *testing.T) {
	withProc(t, "", "")
	if _, err := ScanSparse(context.Background(), CaptureOptions{Root: filepath.Join(t.TempDir(), "missing")}); err == nil {
		t.Fatal("missing root accepted")
	}
	old := captureProcRead
	captureProcRead = func(string) ([]byte, error) { return nil, os.ErrPermission }
	t.Cleanup(func() { captureProcRead = old })
	if _, err := ScanSparse(context.Background(), CaptureOptions{Root: t.TempDir()}); err == nil {
		t.Fatal("unreadable mount table accepted")
	}
	captureProcRead = old
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	root := t.TempDir()
	mkTree(t, root, map[string]string{"a/b": "x"})
	withProc(t, "22 1 8:2 / "+root+" rw - ext4 /dev/sda2 rw\n", "")
	if _, err := ScanSparse(ctx, CaptureOptions{Root: root}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled scan: %v", err)
	}
}

// With --include /var/lib (to bring back /var/lib/docker) the capture still
// leaves out the stage directory: the capture being written and an
// installer.iso of an earlier run.
func TestCaptureLeavesOutStageDirUnderInclude(t *testing.T) {
	root := t.TempDir()
	mkTree(t, root, map[string]string{"etc/os-release": "PRETTY_NAME=\"T\"\n",
		"var/lib/docker/x": "d", "var/lib/admrl-onboard/installer.iso": "an earlier installer", "var/lib/admrl-onboard/capture.tar": "partial"})
	withProc(t, "22 1 8:2 / "+root+" rw - ext4 /dev/sda2 rw\n", "")
	var buf bytes.Buffer
	if _, err := NewLayerWriter().Write(context.Background(), pipeOnly{w: &buf}, nil, CaptureOptions{Root: root, Include: []string{"/var/lib"}}); err != nil {
		t.Fatal(err)
	}
	hdrs, _, _ := layerEntries(t, parseArchive(t, buf.Bytes()))
	for _, n := range []string{"var/lib/admrl-onboard/capture.tar", "var/lib/admrl-onboard/installer.iso"} {
		if _, ok := hdrs[n]; ok {
			t.Errorf("%s is in the captured image", n)
		}
	}
	if _, ok := hdrs["var/lib/docker/x"]; !ok {
		t.Error("--include /var/lib did not bring back /var/lib/docker")
	}
}

// Addendum F3: sparse means real holes (SEEK_HOLE), not few allocated
// blocks: a compressed file allocates less than the data it holds.
func TestSparseCheckMeasuresHoles(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	const size = 80 << 20
	stat := func(p string) unix.Stat_t {
		var st unix.Stat_t
		if err := unix.Lstat(p, &st); err != nil {
			t.Fatal(err)
		}
		return st
	}
	dense := filepath.Join(dir, "dense")
	if err := os.WriteFile(dense, bytes.Repeat([]byte("x"), size), 0o600); err != nil {
		t.Fatal(err)
	}
	st := stat(dense)
	if _, sparse, err := sparseCheck(ctx, dense, &st); sparse || err != nil {
		t.Fatalf("dense file: %v %v", sparse, err)
	}
	// The same file on a compressing file system: its blocks say sparse, its
	// holes say it is not.
	compressed := st
	compressed.Blocks = 8
	if _, sparse, err := sparseCheck(ctx, dense, &compressed); sparse || err != nil {
		t.Fatalf("compressed file refused: %v %v", sparse, err)
	}

	hole := filepath.Join(dir, "hole")
	f, err := os.Create(hole) // #nosec G304 -- test temp dir
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(bytes.Repeat([]byte("x"), 24<<20)); err != nil { // 30 percent data
		t.Fatal(err)
	}
	if err := f.Truncate(size); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	st = stat(hole)
	if st.Blocks*512 >= size/2 {
		t.Skipf("the test filesystem does not keep holes (%d of %d bytes allocated)", st.Blocks*512, size)
	}
	data, sparse, err := sparseCheck(ctx, hole, &st)
	if !sparse || err != nil || data != 24<<20 {
		t.Fatalf("30 percent data: %d %v %v", data, sparse, err)
	}
	// Preallocated space that reads as holes is not refused: its blocks are
	// at least half the size.
	prealloc := st
	prealloc.Blocks = size / 512
	if _, sparse, err := sparseCheck(ctx, hole, &prealloc); sparse || err != nil {
		t.Fatalf("allocated file refused: %v %v", sparse, err)
	}
	// Only a file over 64 MiB, and one that can still be opened.
	small := st
	small.Size = SparseMinBytes
	if _, sparse, _ := sparseCheck(ctx, hole, &small); sparse {
		t.Fatal("64 MiB file refused")
	}
	if _, sparse, err := sparseCheck(ctx, filepath.Join(dir, "gone"), &st); sparse || err != nil {
		t.Fatalf("vanished file: %v %v", sparse, err)
	}
	// A hole and then a single data byte at the end.
	if err := os.Truncate(hole, 0); err != nil {
		t.Fatal(err)
	}
	f, err = os.OpenFile(hole, os.O_WRONLY, 0) // #nosec G304 -- test temp dir
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte("x"), size-1); err != nil { // one data byte at the end
		t.Fatal(err)
	}
	_ = f.Close()
	st = stat(hole)
	if data, sparse, err := sparseCheck(ctx, hole, &st); !sparse || err != nil || data > 1<<20 {
		t.Fatalf("hole then one byte: %d %v %v", data, sparse, err)
	}
}

func TestFileDataEdges(t *testing.T) {
	// A file that cannot seek (a pipe) reports no holes: all data.
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pr.Close()
	defer pw.Close()
	if n, err := fileData(context.Background(), pr, 100, 50); n != 100 || err != nil {
		t.Fatalf("pipe: %d %v", n, err)
	}
	f, err := os.Create(filepath.Join(t.TempDir(), "f")) // #nosec G304 -- test temp dir
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := f.Truncate(1 << 20); err != nil { // nothing but a hole
		t.Fatal(err)
	}
	if n, err := fileData(context.Background(), f, 1<<20, 1<<19); n != 0 || err != nil {
		t.Fatalf("all hole: %d %v", n, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := fileData(ctx, f, 1<<20, 1<<19); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled: %v", err)
	}
}
