//go:build linux

package onboard

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/qdynamicsco/admrl-cli/internal/onboard/sqfstest"
)

// The boot slot size comes from the installer ISO's root filesystem
// (addendum E8): mount the ISO, read /etc/admrl/partition-layout.json from
// its rootfs squashfs (in Go, never a squashfs mount).

// sqfsMarker in a fake ISO's assets stands for a real squashfs image of
// the root filesystem (zstd, like Admiral's installer); in a verity
// manifest "%d" is replaced by that image's size.
const sqfsMarker = "hsqs"

// verityJunk stands in for the dm-verity hash tree after the squashfs data.
var verityJunk = bytes.Repeat([]byte("hash-tree-"), 4096)

// writeISOAssets writes assets under dir; every sqfsMarker value becomes
// img (followed by verityJunk for a .verity. image).
func writeISOAssets(dir string, assets map[string]string, img []byte) error {
	for n, v := range assets {
		p := filepath.Join(dir, n)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return err
		}
		b := []byte(v)
		switch {
		case v == sqfsMarker:
			b = img
			if strings.Contains(n, ".verity.") {
				b = append(append([]byte{}, img...), verityJunk...)
			}
		case strings.Contains(v, "%d"):
			b = []byte(fmt.Sprintf(v, len(img)))
		}
		if err := os.WriteFile(p, b, 0o600); err != nil {
			return err
		}
	}
	return nil
}

// layoutHandoff fakes the ISO mount: it gets the given assets, whose
// squashfs holds the given partition-layout.json ("" = none). failSquash
// makes every squashfs mount fail the way a kernel without the image's
// compressor does (stock JetPack and zstd).
func layoutHandoff(t *testing.T, assets map[string]string, layout string, failSquash bool) (*Handoff, *[]string) {
	t.Helper()
	x, _ := newFakeHandoff(t, t.TempDir(), &Report{})
	files := map[string]string{}
	if layout != "" {
		files["etc/admrl/partition-layout.json"] = layout
	}
	img := sqfstest.Image(t, sqfstest.Zstd(), files, nil)
	var calls []string
	x.Run = func(_ context.Context, name string, args ...string) error {
		calls = append(calls, name+" "+strings.Join(args, " "))
		if name != "mount" {
			return nil
		}
		dir := args[len(args)-1]
		switch args[1] {
		case "iso9660":
			return writeISOAssets(dir, assets, img)
		case "squashfs":
			if failSquash {
				return errors.New("mount: wrong fs type, bad option, bad superblock on /dev/loop1")
			}
			// HEAD's squashfs mount: unpack the image's layout.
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
	verity := map[string]string{"assets/rootfs.verity.squashfs": sqfsMarker, "assets/verity-manifest.txt": "modules|ab|100\nrootfs|cd|%d\n"}

	x, calls := layoutHandoff(t, verity, `{"boot_bytes":1073741824}`, false)
	got, err := x.BootBytes(context.Background(), st)
	if err != nil || got != GiB {
		t.Fatalf("verity rootfs: %d %v", got, err)
	}
	// Only the ISO is mounted (and unmounted); the squashfs is read in Go.
	c := *calls
	if len(c) != 2 || !strings.HasPrefix(c[0], "mount -t iso9660 -o ro,loop,offset=1048576,sizelimit=5000 ") ||
		!strings.HasPrefix(c[1], "umount ") || !strings.HasSuffix(c[1], "/iso") {
		t.Fatalf("calls %q", c)
	}

	x, calls = layoutHandoff(t, map[string]string{"assets/rootfs.squashfs": sqfsMarker}, `{"boot_bytes":629145600}`, false)
	if got, err := x.BootBytes(context.Background(), &Staged{InstallerPath: "/var/lib/admrl-onboard/installer.iso"}); err != nil || got != 600*MiB ||
		len(*calls) != 2 || !strings.HasPrefix((*calls)[0], "mount -t iso9660 -o ro,loop ") {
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
		want   string
	}{
		"invalid":   {verity, `{"boot_bytes":12}`, "boot_bytes 12"},
		"no rootfs": {map[string]string{"bzImage": "k"}, "", "no root filesystem image"},
		"not squashfs": {map[string]string{"assets/rootfs.squashfs": "hsqs but not an image"},
			"", "read the installer root filesystem assets/rootfs.squashfs: not a squashfs image (too short)"},
		"bad magic": {map[string]string{"assets/rootfs.squashfs": strings.Repeat("x", 200)},
			"", "read the installer root filesystem assets/rootfs.squashfs: not a squashfs image"},
	} {
		x, _ := layoutHandoff(t, c.assets, c.layout, false)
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
