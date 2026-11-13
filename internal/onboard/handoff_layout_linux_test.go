//go:build linux

package onboard

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The boot slot size comes from the installer ISO's root filesystem
// (addendum E8): mount the ISO, then its rootfs squashfs, read
// /etc/admrl/partition-layout.json.

// layoutHandoff fakes the two mounts: the ISO mount gets the given assets,
// the squashfs mount the given partition-layout.json ("" = none).
func layoutHandoff(t *testing.T, assets map[string]string, layout string, failSquash bool) (*Handoff, *[]string) {
	t.Helper()
	x, _ := newFakeHandoff(t, t.TempDir(), &Report{})
	var calls []string
	x.Run = func(_ context.Context, name string, args ...string) error {
		calls = append(calls, name+" "+strings.Join(args, " "))
		if name != "mount" {
			return nil
		}
		dir := args[len(args)-1]
		switch args[1] {
		case "iso9660":
			for n, v := range assets {
				p := filepath.Join(dir, n)
				if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
					return err
				}
				if err := os.WriteFile(p, []byte(v), 0o600); err != nil {
					return err
				}
			}
		case "squashfs":
			if failSquash {
				return errors.New("unknown filesystem type 'squashfs'")
			}
			if layout != "" {
				p := filepath.Join(dir, "etc/admrl/partition-layout.json")
				if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
					return err
				}
				return os.WriteFile(p, []byte(layout), 0o600)
			}
		}
		return nil
	}
	return x, &calls
}

func TestBootBytesFromISO(t *testing.T) {
	st := &Staged{InstallerPath: "/dev/sdb", InstallerOffset: MiB, InstallerSize: 5000}
	verity := map[string]string{"assets/rootfs.verity.squashfs": "hsqs", "assets/verity-manifest.txt": "modules|ab|100\nrootfs|cd|409600\n"}

	x, calls := layoutHandoff(t, verity, `{"boot_bytes":1073741824}`, false)
	got, err := x.BootBytes(context.Background(), st)
	if err != nil || got != GiB {
		t.Fatalf("verity rootfs: %d %v", got, err)
	}
	c := *calls
	if len(c) != 4 || !strings.HasPrefix(c[0], "mount -t iso9660 -o ro,loop,offset=1048576,sizelimit=5000 ") ||
		!strings.HasPrefix(c[1], "mount -t squashfs -o ro,loop,sizelimit=409600 ") || !strings.HasSuffix(c[1], "/rootfs") ||
		!strings.HasSuffix(c[2], "/rootfs") || !strings.HasPrefix(c[2], "umount ") || !strings.HasSuffix(c[3], "/iso") {
		t.Fatalf("calls %q", c)
	}

	x, calls = layoutHandoff(t, map[string]string{"assets/rootfs.squashfs": "hsqs"}, `{"boot_bytes":629145600}`, false)
	if got, err := x.BootBytes(context.Background(), &Staged{InstallerPath: "/var/lib/admrl-onboard/installer.iso"}); err != nil || got != 600*MiB ||
		!strings.HasPrefix((*calls)[1], "mount -t squashfs -o ro,loop ") {
		t.Fatalf("plain rootfs: %d %v %q", got, err, *calls)
	}

	// No manifest in the image: 0, the caller assumes the larger legacy size.
	x, _ = layoutHandoff(t, verity, "", false)
	if got, err := x.BootBytes(context.Background(), st); err != nil || got != 0 {
		t.Fatalf("no manifest: %d %v", got, err)
	}
	for name, c := range map[string]struct {
		assets map[string]string
		layout string
		fail   bool
		want   string
	}{
		"invalid":   {verity, `{"boot_bytes":12}`, false, "boot_bytes 12"},
		"no rootfs": {map[string]string{"bzImage": "k"}, "", false, "no root filesystem image"},
		"squashfs":  {verity, "", true, "mount the installer root filesystem"},
	} {
		x, _ := layoutHandoff(t, c.assets, c.layout, c.fail)
		if _, err := x.BootBytes(context.Background(), st); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	x, _ = layoutHandoff(t, verity, "", false)
	x.Run = func(context.Context, string, ...string) error { return errors.New("no loop devices") }
	if _, err := x.BootBytes(context.Background(), st); err == nil || !strings.Contains(err.Error(), "mount the installer ISO") {
		t.Fatal(err)
	}
	if verityDataSize(filepath.Join(t.TempDir(), "none"), "rootfs") != 0 {
		t.Fatal("missing manifest")
	}
}

// A failed helper program's message has no trailing ": " when it printed
// nothing (a cancelled mount).
func TestRunErrorOutputTail(t *testing.T) {
	base := errors.New("context canceled")
	if err := runError("mount", []string{"-t", "iso9660"}, base, []byte(" \n")); err.Error() != "mount -t iso9660: context canceled" || !errors.Is(err, base) {
		t.Fatalf("%q", err)
	}
	if err := runError("mount", []string{"x"}, base, []byte("no loop device\n")); err.Error() != "mount x: context canceled: no loop device" {
		t.Fatalf("%q", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	x := NewHandoff(&Host{}, &Report{}, nil)
	if err := x.Run(ctx, "sleep", "5"); err == nil || strings.HasSuffix(err.Error(), ": ") {
		t.Fatalf("cancelled run: %v", err)
	}
}
