//go:build linux

package onboard

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Privileged staging tests on file-backed loop disks. They need root and
// ADMRL_ONBOARD_LOOP_TEST=1 (the onboard-priv container). Nothing outside
// the test's temporary files and loop devices is touched.

func needLoop(t *testing.T) {
	t.Helper()
	if os.Getenv("ADMRL_ONBOARD_LOOP_TEST") != "1" || os.Geteuid() != 0 {
		t.Skip("set ADMRL_ONBOARD_LOOP_TEST=1 and run as root (onboard-priv container)")
	}
}

func sh(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput() // #nosec G204 -- test helper
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

// loopDisk makes a size-byte image, partitions it (ESP 64 MiB, then the
// rest as Linux) unless raw, and attaches it. It returns the loop name.
func loopDisk(t *testing.T, size int64, raw bool) string {
	t.Helper()
	img := filepath.Join(t.TempDir(), "disk.img")
	f, err := os.Create(img) // #nosec G304 -- test temp dir
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(size); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if !raw {
		sh(t, "sgdisk", "-n", "1:2048:+64M", "-t", "1:ef00", "-n", "2:0:0", "-t", "2:8300", img)
	}
	dev := sh(t, "losetup", "-f", "--show", "-P", img)
	name := filepath.Base(dev)
	t.Cleanup(func() { _ = exec.Command("losetup", "-d", dev).Run() })
	if !raw {
		for _, p := range []string{name + "p1", name + "p2"} {
			mm, err := os.ReadFile("/sys/class/block/" + p + "/dev")
			if err != nil {
				t.Fatalf("no partition %s: %v", p, err)
			}
			var maj, min uint32
			_, _ = fmt.Sscanf(strings.TrimSpace(string(mm)), "%d:%d", &maj, &min)
			want := unix.Mkdev(maj, min)
			// A node left by an earlier holder of this loop number can
			// point at another test's device: replace it.
			var st unix.Stat_t
			if err := unix.Stat("/dev/"+p, &st); err == nil && st.Rdev != want {
				if err := os.Remove("/dev/" + p); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := os.Stat("/dev/" + p); err != nil {
				if err := unix.Mknod("/dev/"+p, unix.S_IFBLK|0o600, int(want)); err != nil { // #nosec G115 -- test
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.Remove("/dev/" + p) })
			}
		}
	}
	return name
}

func mountFS(t *testing.T, dev, fstype string) string {
	t.Helper()
	switch fstype {
	case "ext4":
		sh(t, "mkfs.ext4", "-F", "-q", "-b", "4096", dev)
	case "xfs":
		sh(t, "mkfs.xfs", "-f", "-q", dev)
	case "btrfs":
		sh(t, "mkfs.btrfs", "-f", "-q", dev)
	}
	mnt := t.TempDir()
	sh(t, "mount", dev, mnt)
	t.Cleanup(func() { _ = exec.Command("umount", mnt).Run() })
	return mnt
}

// fragment fills the filesystem with small files and deletes every other
// one, so a large file written next lands in many extents.
func fragment(t *testing.T, dir string) {
	t.Helper()
	fill := filepath.Join(dir, "fill")
	_ = os.MkdirAll(fill, 0o700)
	chunk := make([]byte, 256<<10)
	for i := 0; i < 20000; i++ {
		p := filepath.Join(fill, strconv.Itoa(i))
		if err := os.WriteFile(p, chunk, 0o600); err != nil {
			break // full
		}
	}
	sh(t, "sync")
	for i := 0; i < 20000; i += 2 {
		_ = os.Remove(filepath.Join(fill, strconv.Itoa(i)))
	}
	sh(t, "sync")
}

func isoPayload(n int) ([]byte, string) {
	b := make([]byte, n)
	rand.New(rand.NewSource(1)).Read(b) // #nosec G404 -- test data
	s := sha256.Sum256(b)
	return b, hex.EncodeToString(s[:])
}

func serve(t *testing.T, data []byte) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeContent(w, r, "installer.iso", time.Time{}, bytes.NewReader(data))
	}))
	t.Cleanup(srv.Close)
	return srv.URL + "/installer.iso"
}

func checkStagedOnDisk(t *testing.T, st *Staged, sum string) {
	t.Helper()
	disk, err := os.Open(st.DiskPath)
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Close()
	dropCache(disk)
	// What iso-init does: read the map at the cmdline offset, hash it, parse it.
	mb := make([]byte, st.MapLength)
	if _, err := disk.ReadAt(mb, st.MapOffset); err != nil {
		t.Fatal(err)
	}
	ms := sha256.Sum256(mb)
	if !strings.HasSuffix(st.Cmdline, fmt.Sprintf("admrl.onboard=1,%d,%d,%s", st.MapOffset, st.MapLength, hex.EncodeToString(ms[:]))) {
		t.Fatalf("cmdline %s does not match the map on disk", st.Cmdline)
	}
	m, err := ParseMap(mb)
	if err != nil {
		t.Fatal(err)
	}
	inst := m.File(FileInstaller)
	if inst == nil {
		t.Fatal("no installer in the map")
	}
	got, err := HashExtents(disk, inst.Extents, inst.Size)
	if err != nil || got != sum || inst.SHA256 != sum {
		t.Fatalf("installer read back from %s: %s (%v), want %s", st.DiskPath, got, err, sum)
	}
}

func TestLoopStageInPlace(t *testing.T) {
	needLoop(t)
	for _, fstype := range []string{"ext4", "xfs"} {
		t.Run(fstype, func(t *testing.T) {
			loop := loopDisk(t, 768<<20, false)
			mnt := mountFS(t, "/dev/"+loop+"p2", fstype)
			fragment(t, mnt)
			h := DefaultHost()
			r := Preflight(h, Options{Disk: loop, StageDir: mnt + "/admrl-onboard", AllowLoop: true, Handoff: HandoffKexec})
			if r.Target == nil || r.StagePart == nil || r.StagePart.Name != loop+"p2" || r.StagePart.Start != 2048*512+64<<20 {
				t.Fatalf("preflight: %+v %+v %v", r.Target, r.StagePart, r.Problems)
			}
			if r.StageFS != fstype {
				t.Fatalf("fs %s", r.StageFS)
			}
			data, sum := isoPayload(40<<20 + 123)
			s := &Stager{Host: h, Report: r, Session: "s-loop", Download: BuildDownload{URL: serve(t, data), SHA256: sum, Size: int64(len(data))}}
			st, err := s.Stage(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			inst := st.Map.File(FileInstaller)
			if inst == nil {
				t.Fatal("no installer")
			}
			if len(inst.Extents) < 2 {
				t.Fatalf("installer not fragmented (%d extents): the test does not exercise multi-extent maps", len(inst.Extents))
			}
			t.Logf("%s: installer in %d extents, map at %d", fstype, len(inst.Extents), st.MapOffset)
			if st.Map.DiskBytes != 768<<20 || st.DiskPath != "/dev/"+loop {
				t.Fatalf("%+v", st.Map)
			}
			checkStagedOnDisk(t, st, sum)
			// A second run reuses the complete download and writes a fresh map.
			st2, err := s.Stage(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			checkStagedOnDisk(t, st2, sum)
			// A new session's build of the same size is downloaded afresh,
			// not taken for the complete earlier installer.
			other := append([]byte{}, data...)
			other[len(other)/2] ^= 0xff
			otherSum := sha256.Sum256(other)
			s3 := &Stager{Host: h, Report: r, Session: "s-loop-2", Download: BuildDownload{URL: serve(t, other), SHA256: hex.EncodeToString(otherSum[:]), Size: int64(len(other))}}
			st3, err := s3.Stage(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			checkStagedOnDisk(t, st3, hex.EncodeToString(otherSum[:]))
			inst = st3.Map.File(FileInstaller)
			// Corrupt one extent behind the filesystem's back: the read-back fails.
			disk, err := os.OpenFile("/dev/"+loop, os.O_RDWR, 0)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := disk.WriteAt([]byte("corrupt"), inst.Extents[len(inst.Extents)-1].Offset); err != nil {
				t.Fatal(err)
			}
			_ = disk.Sync()
			dropCache(disk)
			_ = disk.Close()
			if err := VerifyFile(openRO(t, "/dev/"+loop), *inst); err == nil {
				t.Fatal("corruption not detected")
			}
		})
	}
}

func openRO(t *testing.T, p string) *os.File {
	t.Helper()
	f, err := os.Open(p) // #nosec G304 -- test loop device
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	dropCache(f)
	return f
}

func TestLoopBtrfsRefused(t *testing.T) {
	needLoop(t)
	loop := loopDisk(t, 512<<20, false)
	mnt := mountFS(t, "/dev/"+loop+"p2", "btrfs")
	r := Preflight(DefaultHost(), Options{Disk: loop, StageDir: mnt + "/admrl-onboard", AllowLoop: true})
	if r.StagePart != nil || !strings.Contains(strings.Join(r.Problems, "\n"), "is on btrfs") {
		t.Fatalf("btrfs not refused: %v", r.Problems)
	}
}

func TestLoopStageRaw(t *testing.T) {
	needLoop(t)
	target := loopDisk(t, 256<<20, false)
	stage := loopDisk(t, 128<<20, true)
	h := DefaultHost()
	r := Preflight(h, Options{Disk: target, Stage: stage, AllowLoop: true})
	if r.StageDisk == nil || r.StageDisk.Name != stage {
		t.Fatalf("preflight: %v", r.Problems)
	}
	data, sum := isoPayload(9<<20 + 5)
	s := &Stager{Host: h, Report: r, Session: "s-raw", Download: BuildDownload{URL: serve(t, data), SHA256: sum, Size: int64(len(data))}}
	st, err := s.Stage(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.MapOffset != 0 || st.InstallerOffset != MiB || st.Map.StageDiskBytes != 128<<20 || st.Map.TargetBytes != 256<<20 {
		t.Fatalf("%+v", st.Map)
	}
	checkStagedOnDisk(t, st, sum)
	tail := make([]byte, 512)
	if _, err := openRO(t, "/dev/"+stage).ReadAt(tail, 128<<20-512); err != nil || strings.Contains(string(tail), "EFI PART") {
		t.Fatalf("backup GPT header left: %v", err)
	}
}
