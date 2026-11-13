//go:build linux

package onboard

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// layerEntries reads the layer tar of a parsed archive.
func layerEntries(t *testing.T, pa *parsedArchive) (map[string]tar.Header, map[string]string, []string) {
	t.Helper()
	hdrs, data := map[string]tar.Header{}, map[string]string{}
	var order []string
	tr := tar.NewReader(bytes.NewReader(pa.unpacked))
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("layer: %v", err)
		}
		if _, dup := hdrs[h.Name]; dup {
			t.Fatalf("layer has %s twice", h.Name)
		}
		b, _ := io.ReadAll(tr)
		hdrs[h.Name], data[h.Name] = *h, string(b)
		order = append(order, h.Name)
	}
	return hdrs, data, order
}

// withProc points the capture at a fake mount table and swap list.
func withProc(t *testing.T, mountinfo, swaps string) {
	t.Helper()
	old := captureProcRead
	captureProcRead = func(name string) ([]byte, error) {
		switch name {
		case "self/mountinfo":
			return []byte(mountinfo), nil
		case "swaps":
			return []byte(swaps), nil
		}
		return nil, os.ErrNotExist
	}
	t.Cleanup(func() { captureProcRead = old })
}

func testKit(t *testing.T, ref string) *KitBuilder {
	t.Helper()
	k := Kit{Version: KitVersion, CaptureID: "edge-07-20261105-abc123", Hostname: "edge-07", OSRelease: "Fallback OS", Arch: "amd64", Kernel: "6.8.0-1",
		CapturedAt: time.Date(2026, 11, 5, 9, 30, 0, 0, time.UTC), ImageRef: ref,
		Disk: KitDisk{Bytes: 64 * GiB, Table: "gpt", DiskGUID: "11111111-2222-3333-4444-555555555555", SectorSize: 512}}
	return NewKitBuilder(k, "")
}

// captureFixture is a small systemd-style root.
func captureFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	mkTree(t, root, map[string]string{
		"usr/lib/systemd/systemd":           "ELF systemd",
		"usr/sbin/init":                     "->../lib/systemd/systemd",
		"sbin":                              "->usr/sbin",
		"lib":                               "->usr/lib",
		"usr/lib/os-release":                "PRETTY_NAME=\"Test Linux 1\"\n",
		"etc/os-release":                    "->../usr/lib/os-release",
		"etc/environment":                   "PATH=\"/usr/bin:/bin\"\n",
		"etc/fstab":                         "UUID=1 / ext4 defaults 0 1\n",
		"etc/resolv.conf":                   "->../run/systemd/resolve/stub-resolv.conf",
		"etc/hostname":                      "edge-07\n",
		"etc/machine-id":                    "0123456789abcdef0123456789abcdef\n",
		"etc/ssh/ssh_host_ed25519_key":      "synthetic key material\n",
		"etc/systemd/system/docker.service": "[Service]\nExecStart=/usr/bin/dockerd\n",
		"etc/systemd/system/fwupd.service":  "->/dev/null",
		"usr/lib/systemd/system/systemd-networkd.service": "[Unit]\n",
		"usr/lib/systemd/system/getty@.service":           "[Unit]\n",
		"usr/lib/systemd/system/fwupd.service":            "[Unit]\n",
		"usr/lib/systemd/system/ssh.service":              "[Unit]\n",
		"usr/lib/x86_64-linux-gnu/libnvidia-ml.so.1":      "nvidia lib",
		"usr/lib/x86_64-linux-gnu/libc.so.6":              "libc",
		"usr/bin/nvidia-smi":                              "nvidia tool",
		"home/user/notes.txt":                             "notes\n",
		"home/user/link-to-notes":                         "->notes.txt",
		"proc/1/status":                                   "fake",
		"tmp/scratch":                                     "x",
		"var/lib/docker/image/a":                          "big",
		"var/lib/docker/volumes/db/data":                  "volume data",
		"var/lib/admrl-onboard/capture.tar":               "staged",
		"srv/cache/blob":                                  "cache",
		"srv/nfs/remote":                                  "remote",
		"swap.img":                                        "swap",
		"boot/vmlinuz":                                    "kernel",
		"boot/efi/EFI/BOOT/BOOTX64.EFI":                   "loader",
		".pre-admiral/CHANGES":                            "an earlier capture",
		"srv/data/hard1":                                  "same inode",
	})
	if err := os.Link(filepath.Join(root, "srv/data/hard1"), filepath.Join(root, "srv/data/hard2")); err != nil {
		t.Fatal(err)
	}
	if err := unix.Chmod(filepath.Join(root, "tmp"), 0o1777); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(filepath.Join(root, "srv/data/fifo"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(root, "etc/ssh/ssh_host_ed25519_key"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A sparse file: 4 MiB with 5 bytes of data in the middle.
	sp, err := os.Create(filepath.Join(root, "srv/data/sparse"))
	if err != nil {
		t.Fatal(err)
	}
	_ = sp.Truncate(4 << 20)
	_, _ = sp.WriteAt([]byte("hello"), 2<<20)
	_ = sp.Close()
	return root
}

func fixtureMountinfo(root string) string {
	return "22 1 8:2 / " + root + " rw - ext4 /dev/sda2 rw\n" +
		"23 22 0:40 / " + root + "/srv/nfs rw - nfs4 10.0.0.5:/x rw\n"
}

func TestCaptureWriteFixture(t *testing.T) {
	root := captureFixture(t)
	withProc(t, fixtureMountinfo(root), "Filename Type Size Used Priority\n"+root+"/swap.img file 4 0 -2\n")
	const ref = "admrl.local/pre-admiral:edge-07-20261105"
	kit := testKit(t, ref)
	_ = unix.Setxattr(filepath.Join(root, "home/user/notes.txt"), "user.admrl.test", []byte("v1"), 0) // best effort: tmpfs/ext4 support it

	f, err := os.Create(filepath.Join(t.TempDir(), "capture.tar"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	lw := NewLayerWriter()
	res, err := lw.Write(context.Background(), f, kit, CaptureOptions{Root: root, Exclude: []string{"/srv/cache", "/srv/nfs"}, Hostname: "edge-07"})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(f.Name())
	if out := os.Getenv("ADMRL_CAPTURE_ARCHIVE_OUT"); out != "" {
		// For the agent-side ingest check (a scratch program outside this tree).
		if err := os.WriteFile(out, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	pa := parseArchive(t, b)
	pa.check(t, ref, archiveResult{DiffID: res.DiffID, ConfigDigest: res.Digest, UnpackedBytes: res.UnpackedBytes,
		LayerDigest: pa.manifest[0].LayerSources[res.DiffID].Digest, LayerSize: pa.manifest[0].LayerSources[res.DiffID].Size})
	if res.ImageRef != ref || !res.Systemd || res.Bytes != int64(len(b)) {
		t.Fatalf("%+v", res)
	}
	c := pa.config
	if c.Config.Labels[LabelOSRelease] != "Test Linux 1" || c.Config.Labels[LabelHostname] != "edge-07" || c.Config.Labels[LabelKernel] != "6.8.0-1" ||
		c.Config.Labels[LabelCapturedAt] != "2026-11-05T09:30:00Z" || strings.Join(c.Config.Env, ",") != "PATH=/usr/bin:/bin,container=admrl" ||
		c.Config.StopSignal != systemdStopSignal || c.Architecture != "amd64" {
		t.Fatalf("config %+v", c)
	}

	hdrs, data, order := layerEntries(t, pa)
	has := func(n string) bool { _, ok := hdrs[n]; return ok }
	for _, n := range []string{"etc/hostname", "etc/machine-id", "etc/ssh/ssh_host_ed25519_key", "home/user/notes.txt", "boot/vmlinuz",
		"var/lib/docker/image/a", "var/lib/docker/volumes/db/data", "srv/data/hard1", "srv/data/fifo", "usr/lib/x86_64-linux-gnu/libc.so.6", "etc/systemd/system/fwupd.service",
		"proc/", "tmp/", "boot/efi/", "srv/cache/", "srv/nfs/", "var/lib/docker/", "var/lib/docker/image/", "var/lib/admrl-onboard/"} {
		if !has(n) {
			t.Errorf("layer lacks %s", n)
		}
	}
	for _, n := range []string{"proc/1/status", "tmp/scratch", "var/lib/admrl-onboard/capture.tar", "srv/cache/blob",
		"srv/nfs/remote", "swap.img", "boot/efi/EFI/BOOT/BOOTX64.EFI", "etc/fstab", "usr/bin/nvidia-smi", "usr/lib/x86_64-linux-gnu/libnvidia-ml.so.1"} {
		if has(n) {
			t.Errorf("layer has %s", n)
		}
	}
	if hdrs["tmp/"].Mode&0o1777 != 0o1777 || hdrs["etc/ssh/ssh_host_ed25519_key"].Mode != 0o600 {
		t.Errorf("modes: tmp %o key %o", hdrs["tmp/"].Mode, hdrs["etc/ssh/ssh_host_ed25519_key"].Mode)
	}
	// Adjustments in the image.
	if data[".pre-admiral/etc/fstab"] != "UUID=1 / ext4 defaults 0 1\n" || data["etc/resolv.conf"] != resolvPlaceholder ||
		hdrs[".pre-admiral/etc/resolv.conf"].Linkname != "../run/systemd/resolve/stub-resolv.conf" ||
		!strings.Contains(data["etc/systemd/system/docker.service"], "dockerd") ||
		hdrs["etc/systemd/system/systemd-networkd.service"].Linkname != "/dev/null" || hdrs["etc/systemd/system/getty@.service"].Linkname != "/dev/null" ||
		data[".pre-admiral/usr/bin/nvidia-smi"] != "nvidia tool" || data[".pre-admiral/usr/lib/x86_64-linux-gnu/libnvidia-ml.so.1"] != "nvidia lib" {
		t.Errorf("adjusted entries: %v", order)
	}
	if has("etc/systemd/system/ssh.service") || hdrs[".pre-admiral/"].Mode != 0o700 || data[".pre-admiral/CHANGES"] == "an earlier capture" ||
		!strings.Contains(data[".pre-admiral/CHANGES"], "moved /etc/fstab (original: /.pre-admiral/etc/fstab)") {
		t.Errorf("ssh masked, or CHANGES wrong: %q", data[".pre-admiral/CHANGES"])
	}
	// Symlinks, hard links, sparse data, xattrs.
	if hdrs["home/user/link-to-notes"].Typeflag != tar.TypeSymlink || hdrs["home/user/link-to-notes"].Linkname != "notes.txt" || hdrs["sbin"].Linkname != "usr/sbin" {
		t.Error("symlinks")
	}
	if h, ok := hdrs["srv/data/hard2"]; !ok || h.Typeflag != tar.TypeLink || h.Linkname != "srv/data/hard1" {
		t.Errorf("hard link: %+v", h)
	}
	if s := data["srv/data/sparse"]; len(s) != 4<<20 || s[2<<20:2<<20+5] != "hello" || strings.Trim(s, "\x00") != "hello" {
		t.Errorf("sparse file: %d bytes", len(s))
	}
	if v, err := getXattr(filepath.Join(root, "home/user/notes.txt"), "user.admrl.test"); err == nil && string(v) == "v1" {
		if hdrs["home/user/notes.txt"].PAXRecords["SCHILY.xattr.user.admrl.test"] != "v1" {
			t.Errorf("xattr not carried: %v", hdrs["home/user/notes.txt"].PAXRecords)
		}
	} else {
		t.Log("user xattrs unsupported on the test filesystem; checked in the loop test")
	}
	if hdrs["etc/hostname"].ModTime.IsZero() {
		t.Error("mtime")
	}

	// The kit: adjustments with originals, and every excluded path.
	k := kit.Kit()
	adj := map[string]KitAdjustment{}
	for _, a := range k.Adjustments {
		adj[a.Path] = a
	}
	if adj["/etc/fstab"].Kind != AdjustMoved || adj["/etc/fstab"].Original != "originals/etc/fstab" ||
		adj["/etc/resolv.conf"].Kind != AdjustReplaced || adj["/etc/resolv.conf"].Original == "" ||
		adj["/etc/systemd/system/systemd-networkd.service"].Kind != AdjustMasked || adj["/etc/systemd/system/systemd-networkd.service"].Original != "" ||
		adj["/usr/bin/nvidia-smi"].Kind != AdjustRemoved || adj["/usr/bin/nvidia-smi"].Original != "" {
		t.Errorf("kit adjustments %+v", k.Adjustments)
	}
	if _, ok := adj["/etc/systemd/system/fwupd.service"]; ok {
		t.Error("an already masked unit was adjusted")
	}
	ex := append([]string(nil), k.Excluded...)
	sort.Strings(ex)
	for _, want := range []string{"/.pre-admiral", "/boot/efi", "/proc", "/srv/cache", "/srv/nfs", "/swap.img", "/tmp", "/var/lib/admrl-onboard"} {
		if i := sort.SearchStrings(ex, want); i >= len(ex) || ex[i] != want {
			t.Errorf("kit excluded lacks %s: %v", want, ex)
		}
	}
	var kb bytes.Buffer
	if _, err := kit.WriteTo(&kb); err != nil {
		t.Fatalf("kit with the capture's adjustments: %v", err)
	}
	kt := tar.NewReader(&kb)
	origs := map[string]*tar.Header{}
	for {
		h, err := kt.Next()
		if err != nil {
			break
		}
		origs[h.Name] = h
	}
	if origs["originals/etc/resolv.conf"] == nil || origs["originals/etc/resolv.conf"].Linkname != "../run/systemd/resolve/stub-resolv.conf" || origs["originals/etc/fstab"] == nil {
		t.Errorf("kit originals %v", origs)
	}
}

func TestCaptureStreamAndTTY(t *testing.T) {
	root := captureFixture(t)
	withProc(t, fixtureMountinfo(root), "")
	old := captureSlack
	captureSlack = func(int64) int64 { return 4096 }
	t.Cleanup(func() { captureSlack = old })
	kit := testKit(t, "")
	var buf bytes.Buffer
	res, err := NewLayerWriter().Write(context.Background(), pipeOnly{&buf}, kit, CaptureOptions{Root: root, Hostname: "Edge_07", TTY: true, Exclude: []string{"/srv/nfs"}})
	if err != nil {
		t.Fatal(err)
	}
	if res.ImageRef != "admrl.local/pre-admiral:edge-07-20261105" {
		t.Fatalf("ref %s", res.ImageRef)
	}
	if out := os.Getenv("ADMRL_CAPTURE_STREAM_OUT"); out != "" {
		if err := os.WriteFile(out, buf.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	pa := parseArchive(t, buf.Bytes())
	hdrs, _, _ := layerEntries(t, pa)
	if _, ok := hdrs["etc/systemd/system/getty@.service"]; ok {
		t.Fatal("--tty masked getty")
	}
	// The sizing pass recorded nothing twice.
	seen := map[string]int{}
	for _, a := range kit.Kit().Adjustments {
		seen[a.Path]++
		if seen[a.Path] > 1 {
			t.Fatalf("%s recorded twice", a.Path)
		}
	}
}

func TestCaptureNoSystemdAndErrors(t *testing.T) {
	root := t.TempDir()
	mkTree(t, root, map[string]string{"bin/busybox": "ELF", "sbin/init": "->/bin/busybox", "etc/passwd": "root:x:0:0::/root:/bin/sh\n"})
	withProc(t, "", "")
	var buf bytes.Buffer
	res, err := NewLayerWriter().Write(context.Background(), &buf, nil, CaptureOptions{Root: root, Hostname: "box"})
	if err != nil {
		t.Fatal(err)
	}
	pa := parseArchive(t, buf.Bytes())
	if res.Systemd || pa.config.Config.Entrypoint[0] != "/bin/sh" || pa.config.Config.StopSignal != "" {
		t.Fatalf("%+v %+v", res, pa.config.Config)
	}
	hdrs, data, _ := layerEntries(t, pa)
	if _, ok := hdrs["etc/systemd/system/"]; ok || data["etc/resolv.conf"] != resolvPlaceholder {
		t.Fatal("non-systemd root: unexpected unit dir, or no resolv.conf placeholder")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := NewLayerWriter().Write(ctx, io.Discard, nil, CaptureOptions{Root: root}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled: %v", err)
	}
	if _, err := NewLayerWriter().Write(context.Background(), io.Discard, nil, CaptureOptions{Root: filepath.Join(root, "missing")}); err == nil {
		t.Fatal("missing root accepted")
	}
	if _, err := NewLayerWriter().Write(context.Background(), io.Discard, testKit(t, "docker.io/library/x:1"), CaptureOptions{Root: root}); err == nil {
		t.Fatal("non-local ref accepted")
	}
	captureProcRead = func(string) ([]byte, error) { return nil, os.ErrPermission }
	if _, err := NewLayerWriter().Write(context.Background(), io.Discard, nil, CaptureOptions{Root: root}); err == nil {
		t.Fatal("unreadable mount table accepted")
	}
}

// Duplicate bind mounts refuse instead of silently losing the mounted path.
func TestCaptureBindMountRefused(t *testing.T) {
	root := t.TempDir()
	mkTree(t, root, map[string]string{"etc/a": "a", "srv/etc-bind/a": "a"})
	withProc(t, "22 1 8:2 / "+root+" rw - ext4 /dev/sda2 rw\n26 22 8:2 /etc "+root+"/srv/etc-bind rw - ext4 /dev/sda2 rw\n", "")
	var buf bytes.Buffer
	if _, err := NewLayerWriter().Write(context.Background(), &buf, nil, CaptureOptions{Root: root}); err == nil || !strings.Contains(err.Error(), "--exclude /srv/etc-bind") {
		t.Fatalf("bind mount: %v", err)
	}
	if _, err := NewLayerWriter().Write(context.Background(), &buf, nil, CaptureOptions{Root: root, Exclude: []string{"/srv/etc-bind"}}); err != nil {
		t.Fatal(err)
	}
}

// Device nodes are kept under /dev only (and only when --include brings
// /dev back); sockets never. Needs root for mknod.
func TestCaptureDeviceNodesAndSockets(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mknod needs root")
	}
	root := t.TempDir()
	mkTree(t, root, map[string]string{"dev/": "/", "srv/": "/"})
	for _, p := range []string{"dev/null", "srv/null"} {
		if err := unix.Mknod(filepath.Join(root, p), unix.S_IFCHR|0o666, int(unix.Mkdev(1, 3))); err != nil {
			t.Fatal(err)
		}
	}
	if err := unix.Mknod(filepath.Join(root, "dev/loop9"), unix.S_IFBLK|0o660, int(unix.Mkdev(7, 9))); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrUnix{Name: filepath.Join(root, "srv/sock")}); err != nil {
		t.Fatal(err)
	}
	withProc(t, "", "")
	var buf bytes.Buffer
	if _, err := NewLayerWriter().Write(context.Background(), &buf, nil, CaptureOptions{Root: root, Include: []string{"/dev"}}); err != nil {
		t.Fatal(err)
	}
	hdrs, _, _ := layerEntries(t, parseArchive(t, buf.Bytes()))
	if h, ok := hdrs["dev/null"]; !ok || h.Typeflag != tar.TypeChar || h.Devmajor != 1 || h.Devminor != 3 {
		t.Fatalf("dev/null %+v", h)
	}
	if h, ok := hdrs["dev/loop9"]; !ok || h.Typeflag != tar.TypeBlock || h.Devminor != 9 {
		t.Fatalf("dev/loop9 %+v", h)
	}
	for _, n := range []string{"srv/null", "srv/sock"} {
		if _, ok := hdrs[n]; ok {
			t.Fatalf("%s captured", n)
		}
	}
}

func TestCopyFileChanges(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "f")
	if err := os.WriteFile(p, []byte("0123456789"), 0o644); err != nil {
		t.Fatal(err)
	}
	var st unix.Stat_t
	_ = unix.Lstat(p, &st)
	var b bytes.Buffer
	c := &captureWalk{tw: tar.NewWriter(&b), buf: make([]byte, 4)}
	for _, tc := range []struct {
		size int64
		want string
	}{{4, "0123"}, {10, "0123456789"}, {14, "0123456789\x00\x00\x00\x00"}} {
		b.Reset()
		c.tw = tar.NewWriter(&b)
		_ = c.tw.WriteHeader(&tar.Header{Name: "f", Size: tc.size, Mode: 0o644, Typeflag: tar.TypeReg})
		if err := c.copyFile(context.Background(), p, &st, tc.size); err != nil {
			t.Fatal(err)
		}
		_ = c.tw.Close()
		tr := tar.NewReader(&b)
		_, _ = tr.Next()
		got, _ := io.ReadAll(tr)
		if string(got) != tc.want {
			t.Fatalf("size %d: %q", tc.size, got)
		}
	}
	// Vanished: zeros.
	b.Reset()
	c.tw = tar.NewWriter(&b)
	_ = c.tw.WriteHeader(&tar.Header{Name: "g", Size: 3, Mode: 0o644, Typeflag: tar.TypeReg})
	if err := c.copyFile(context.Background(), filepath.Join(dir, "gone"), &st, 3); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := c.copyFile(ctx, p, &st, 10); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled copy: %v", err)
	}
}
