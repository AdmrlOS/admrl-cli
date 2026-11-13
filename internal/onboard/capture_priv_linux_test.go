//go:build linux

package onboard

import (
	"archive/tar"
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// TestLoopCaptureBusyboxRoot captures a small real root built from the
// container's busybox: an ext4 loop filesystem mounted at /home (walked),
// a tmpfs at /srv/cache (not local: left out), a bind mount of /etc at
// /srv/etc-bind (a tree already captured: left out), a file with
// security.capability, then unpacks the layer and runs the captured
// busybox from it with chroot. Needs ADMRL_ONBOARD_LOOP_TEST=1 and root.
func TestLoopCaptureBusyboxRoot(t *testing.T) {
	needLoop(t)
	busybox, err := exec.LookPath("busybox")
	if err != nil {
		t.Skip("no busybox in the container")
	}
	root := t.TempDir()
	for _, d := range []string{"bin", "sbin", "etc", "home", "srv/cache", "srv/etc-bind", "proc", "dev", "tmp", "usr/lib/systemd"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	bb, err := os.ReadFile(busybox) // #nosec G304 -- the container's busybox
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "bin/busybox"), bb, 0o755); err != nil { // #nosec G306 -- an executable fixture
		t.Fatal(err)
	}
	for _, l := range []string{"sh", "ls", "cat", "echo"} {
		if err := os.Symlink("busybox", filepath.Join(root, "bin", l)); err != nil {
			t.Fatal(err)
		}
	}
	mkTree(t, root, map[string]string{
		"usr/lib/systemd/systemd": "not really systemd",
		"sbin/init":               "->/usr/lib/systemd/systemd",
		"etc/fstab":               "/dev/vda1 / ext4 defaults 0 1\n",
		"etc/hostname":            "loop-box\n",
		"etc/os-release":          "PRETTY_NAME=\"Busybox Fixture\"\n",
		"bin/ping":                "fake ping",
	})
	// security.capability v2: cap_net_raw (bit 13) permitted+effective.
	capv2 := []byte{0x00, 0x00, 0x00, 0x02, 0x00, 0x20, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	capv2[0] = 0x01 // VFS_CAP_FLAGS_EFFECTIVE
	if err := unix.Setxattr(filepath.Join(root, "bin/ping"), "security.capability", capv2, 0); err != nil {
		t.Fatalf("set security.capability: %v", err)
	}

	// /home on its own ext4 (a loop partition; loopDisk replaces stale nodes).
	name := loopDisk(t, 256<<20, false)
	dev := "/dev/" + name + "p2"
	sh(t, "mkfs.ext4", "-F", "-q", dev)
	sh(t, "mount", dev, filepath.Join(root, "home"))
	t.Cleanup(func() { _ = exec.Command("umount", filepath.Join(root, "home")).Run() })
	mkTree(t, filepath.Join(root, "home"), map[string]string{"user/notes": "on the home filesystem\n"})
	sh(t, "mount", "-t", "tmpfs", "tmpfs", filepath.Join(root, "srv/cache"))
	t.Cleanup(func() { _ = exec.Command("umount", filepath.Join(root, "srv/cache")).Run() })
	mkTree(t, filepath.Join(root, "srv/cache"), map[string]string{"blob": "cache"})
	sh(t, "mount", "--bind", filepath.Join(root, "etc"), filepath.Join(root, "srv/etc-bind"))
	t.Cleanup(func() { _ = exec.Command("umount", filepath.Join(root, "srv/etc-bind")).Run() })

	kit := testKit(t, "admrl.local/pre-admiral:loop-box-20261105")
	// The raw --stage writer is not seekable: capture through a pipe so the
	// two-pass path runs against real mounts too.
	pr, pw := io.Pipe()
	var archive bytes.Buffer
	done := make(chan error, 1)
	go func() { _, err := io.Copy(&archive, pr); done <- err }()
	res, err := NewLayerWriter().Write(context.Background(), pipeOnly{pw}, kit, CaptureOptions{Root: root, Hostname: "loop-box"})
	_ = pw.CloseWithError(err)
	if cerr := <-done; err != nil || cerr != nil {
		t.Fatalf("capture: %v / %v", err, cerr)
	}
	if !res.Systemd || res.UnpackedBytes <= int64(len(bb)) {
		t.Fatalf("%+v", res)
	}
	pa := parseArchive(t, archive.Bytes())
	hdrs, data, _ := layerEntries(t, pa)
	if data["home/user/notes"] != "on the home filesystem\n" {
		t.Fatal("the ext4 /home mount was not walked")
	}
	if _, ok := hdrs["srv/cache/blob"]; ok {
		t.Fatal("tmpfs captured")
	}
	if _, ok := hdrs["srv/etc-bind/hostname"]; ok {
		t.Fatal("bind mount of /etc captured twice")
	}
	if _, ok := hdrs["home/lost+found/"]; !ok {
		t.Log("no lost+found on the ext4 (fine)")
	}
	if got := hdrs["bin/ping"].PAXRecords["SCHILY.xattr.security.capability"]; got != string(capv2) {
		t.Fatalf("security.capability %x", got)
	}
	ex := strings.Join(kit.Kit().Excluded, " ")
	for _, want := range []string{"/srv/cache", "/srv/etc-bind", "/proc", "/dev", "/tmp"} {
		if !strings.Contains(ex+" ", want+" ") {
			t.Errorf("kit excluded lacks %s: %s", want, ex)
		}
	}

	// Unpack the layer with GNU tar (xattrs on) and run the captured busybox.
	out := t.TempDir()
	lt := filepath.Join(t.TempDir(), "layer.tar")
	if err := os.WriteFile(lt, pa.unpacked, 0o600); err != nil {
		t.Fatal(err)
	}
	sh(t, "tar", "--xattrs", "--xattrs-include=*", "-xpf", lt, "-C", out)
	if got := sh(t, "chroot", out, "/bin/sh", "-c", "cat /etc/hostname; cat /home/user/notes; ls /.pre-admiral/etc"); got != "loop-box\non the home filesystem\nfstab" {
		t.Fatalf("chroot: %q", got)
	}
	if v, err := getXattr(filepath.Join(out, "bin/ping"), "security.capability"); err != nil || !bytes.Equal(v, capv2) {
		t.Fatalf("unpacked capability %x %v", v, err)
	}
	if _, err := os.Lstat(filepath.Join(out, "etc/fstab")); !os.IsNotExist(err) {
		t.Fatal("fstab not moved aside")
	}
	tr := tar.NewReader(bytes.NewReader(pa.unpacked))
	n := 0
	for {
		if _, err := tr.Next(); err != nil {
			break
		}
		n++
	}
	t.Logf("captured %d entries, %d bytes unpacked, archive %d bytes", n, res.UnpackedBytes, res.Bytes)
}
