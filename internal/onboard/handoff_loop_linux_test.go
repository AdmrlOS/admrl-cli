//go:build linux

package onboard

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The handoff reads the boot slot size from the installer ISO (its zstd
// squashfs read in Go) and then mounts the same ISO again: no mount may be
// left in between, however a loop device's asynchronous teardown races the
// next mount.
// Needs root, ADMRL_ONBOARD_LOOP_TEST=1, xorriso and mksquashfs.
func TestBootBytesExtractLeaveNoMountsLoop(t *testing.T) {
	needLoop(t)
	for _, tool := range []string{"xorriso", "mksquashfs"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not installed", tool)
		}
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// Host.Mounts reads /proc/self/mountinfo under the root.
	if err := os.Symlink("/proc", filepath.Join(root, "proc")); err != nil {
		t.Fatal(err)
	}
	tree := filepath.Join(root, "tree")
	sq := filepath.Join(root, "sq", "etc", "admrl")
	for _, d := range []string{sq, filepath.Join(tree, "assets")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(sq, "partition-layout.json"), []byte(`{"boot_bytes":1073741824}`), 0o644); err != nil {
		t.Fatal(err)
	}
	sh(t, "mksquashfs", filepath.Join(root, "sq"), filepath.Join(tree, "assets", "rootfs.squashfs"), "-noappend", "-quiet", "-comp", "zstd")
	for n, v := range map[string]string{"bzImage": "kernel", "rootfs.cpio": "initrd"} {
		if err := os.WriteFile(filepath.Join(tree, n), []byte(v), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	isoPath := filepath.Join(root, "var", "lib", "admrl-onboard", "installer.iso")
	if err := os.MkdirAll(filepath.Dir(isoPath), 0o755); err != nil {
		t.Fatal(err)
	}
	sh(t, "xorriso", "-as", "mkisofs", "-quiet", "-o", isoPath, tree)

	h := &Host{Root: root}
	x := NewHandoff(h, &Report{}, nil)
	st := &Staged{InstallerPath: "/var/lib/admrl-onboard/installer.iso", Cmdline: "rw"}
	t.Cleanup(func() {
		for _, d := range []string{"rootfs", "iso"} {
			_ = x.unmount(context.Background(), filepath.Join(h.P(WorkDir), d))
		}
	})
	for i := 0; i < 10; i++ {
		got, err := x.BootBytes(context.Background(), st)
		if err != nil || got != GiB {
			t.Fatalf("BootBytes %d: %d %v", i, got, err)
		}
		b, err := x.Extract(context.Background(), st)
		if err != nil {
			t.Fatalf("Extract %d: %v", i, err)
		}
		if k, _ := os.ReadFile(b.Kernel); string(k) != "kernel" {
			t.Fatalf("kernel %q", k)
		}
	}
	for _, m := range h.Mounts() {
		if strings.HasPrefix(m.Point, h.P(WorkDir)) {
			t.Errorf("mount left behind: %+v", m)
		}
	}
}
