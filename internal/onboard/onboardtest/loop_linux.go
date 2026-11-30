//go:build linux

package onboardtest

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// Real loop disks for privileged tests outside package onboard (the same
// recipe as its stage_priv_linux_test.go). They need root and
// ADMRL_ONBOARD_LOOP_TEST=1 (the onboard-priv container); every loop
// device, node and mount made here is removed by t.Cleanup.

// NeedLoop skips t unless loop tests are enabled and it runs as root.
func NeedLoop(t *testing.T) {
	t.Helper()
	if os.Getenv("ADMRL_ONBOARD_LOOP_TEST") != "1" || os.Geteuid() != 0 {
		t.Skip("set ADMRL_ONBOARD_LOOP_TEST=1 and run as root (onboard-priv container)")
	}
}

// Sh runs a command and fails t with its output on error.
func Sh(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput() // #nosec G204 -- test helper
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

// LoopDisk makes a sparse size-byte image in t.TempDir (ESP 64 MiB, then
// the rest as Linux), attaches it with partitions and returns the loop
// name. A stale /dev node of a partition (left by an earlier holder of the
// loop number, possibly pointing at another test's device) is replaced.
func LoopDisk(t *testing.T, size int64) string {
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
	Sh(t, "sgdisk", "-n", "1:2048:+64M", "-t", "1:ef00", "-n", "2:0:0", "-t", "2:8300", img)
	dev := Sh(t, "losetup", "-f", "--show", "-P", img)
	name := filepath.Base(dev)
	t.Cleanup(func() { _ = exec.Command("losetup", "-d", dev).Run() })
	for _, p := range []string{name + "p1", name + "p2"} {
		mm, err := os.ReadFile("/sys/class/block/" + p + "/dev")
		if err != nil {
			t.Fatalf("no partition %s: %v", p, err)
		}
		var maj, min uint32
		_, _ = fmt.Sscanf(strings.TrimSpace(string(mm)), "%d:%d", &maj, &min)
		want := unix.Mkdev(maj, min)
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
	return name
}

// MountFS makes fstype (ext4 or xfs) on dev and mounts it on a temp dir.
func MountFS(t *testing.T, dev, fstype string) string {
	t.Helper()
	switch fstype {
	case "ext4":
		Sh(t, "mkfs.ext4", "-F", "-q", "-b", "4096", dev)
	case "xfs":
		Sh(t, "mkfs.xfs", "-f", "-q", dev)
	default:
		t.Fatalf("fstype %s", fstype)
	}
	mnt := t.TempDir()
	Sh(t, "mount", dev, mnt)
	t.Cleanup(func() { _ = exec.Command("umount", mnt).Run() })
	return mnt
}

// FragmentLow writes up to n files of 256 KiB (low on a fresh
// filesystem) and deletes every other one: a used root whose small free
// holes lie below where Admiral's partitions and main end.
func FragmentLow(t *testing.T, dir string, n int) {
	t.Helper()
	fill := filepath.Join(dir, "fill")
	_ = os.MkdirAll(fill, 0o700)
	chunk := make([]byte, 256<<10)
	for i := 0; i < n; i++ {
		if err := os.WriteFile(filepath.Join(fill, strconv.Itoa(i)), chunk, 0o600); err != nil {
			break
		}
	}
	Sh(t, "sync")
	for i := 0; i < n; i += 2 {
		_ = os.Remove(filepath.Join(fill, strconv.Itoa(i)))
	}
	Sh(t, "sync")
}
