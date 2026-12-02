//go:build linux

package onboard

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Unmounting the installer ISO and its root filesystem: a busy mount is
// retried, a mount that stays is an error, and a mount an earlier run left
// behind is cleared before the next mount.

func fastUnmount(t *testing.T) {
	t.Helper()
	tries, delay := unmountTries, unmountDelay
	unmountTries, unmountDelay = 5, time.Millisecond
	t.Cleanup(func() { unmountTries, unmountDelay = tries, delay })
}

// mountTable writes a fake /proc/self/mountinfo under the Host root with
// one line per point and returns a function that removes a point again.
func mountTable(t *testing.T, x *Handoff, points ...string) (set func(...string)) {
	t.Helper()
	set = func(ps ...string) {
		var b strings.Builder
		for i, p := range ps {
			fmt.Fprintf(&b, "%d 1 7:%d / %s ro - iso9660 /dev/loop%d ro\n", 100+i, i, p, i)
		}
		f := x.Host.P("/proc/self/mountinfo")
		if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, []byte(b.String()), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	set(points...)
	return set
}

func TestUnmountRetriesBusyMount(t *testing.T) {
	fastUnmount(t)
	x, _ := newFakeHandoff(t, t.TempDir(), &Report{})
	mnt := filepath.Join(x.Host.P(WorkDir), "iso")
	mountTable(t, x, mnt)
	var umounts int
	x.Run = func(_ context.Context, name string, args ...string) error {
		umounts++
		if umounts < 3 {
			return errors.New("umount: target is busy")
		}
		return nil
	}
	if err := x.unmount(context.Background(), mnt); err != nil || umounts != 3 {
		t.Fatalf("umounts %d: %v", umounts, err)
	}
}

func TestUnmountStillMountedIsAnError(t *testing.T) {
	fastUnmount(t)
	x, _ := newFakeHandoff(t, t.TempDir(), &Report{})
	mnt := filepath.Join(x.Host.P(WorkDir), "iso")
	mountTable(t, x, mnt)
	var umounts int
	x.Run = func(context.Context, string, ...string) error {
		umounts++
		return errors.New("target is busy")
	}
	err := x.unmount(context.Background(), mnt)
	if err == nil || !strings.Contains(err.Error(), "target is busy") || umounts != unmountTries {
		t.Fatalf("umounts %d: %v", umounts, err)
	}
	// A failing umount of something that is not mounted is not an error.
	mountTable(t, x)
	umounts = 0
	if err := x.unmount(context.Background(), mnt); err != nil || umounts != 1 {
		t.Fatalf("not mounted: %d %v", umounts, err)
	}
}

// A busy ISO mount makes BootBytes and Extract report it instead of
// dropping it; BootBytes still returns the layout it read.
func TestUnmountFailureSurfaces(t *testing.T) {
	fastUnmount(t)
	st := &Staged{InstallerPath: "/var/lib/admrl-onboard/installer.iso"}
	x, _ := layoutHandoff(t, map[string]string{"assets/rootfs.squashfs": sqfsMarker}, `{"boot_bytes":1073741824}`, false)
	mountTable(t, x, filepath.Join(x.Host.P(WorkDir), "iso"))
	inner := x.Run
	x.Run = func(ctx context.Context, name string, args ...string) error {
		if name == "umount" && strings.HasSuffix(args[0], "/iso") {
			return errors.New("target is busy")
		}
		return inner(ctx, name, args...)
	}
	// The pre-existing ISO mount cannot be cleared: no mount is attempted.
	if _, err := x.BootBytes(context.Background(), st); err == nil || !strings.Contains(err.Error(), "mount the installer ISO") {
		t.Fatalf("stale mount kept: %v", err)
	}
	mountTable(t, x)
	got, err := x.BootBytes(context.Background(), st)
	if got != GiB || err != nil {
		t.Fatalf("no mountinfo entry, umount error ignored: %d %v", got, err)
	}
	// Now the ISO mount stays after the read.
	x.Run = func(ctx context.Context, name string, args ...string) error {
		if name == "umount" && strings.HasSuffix(args[0], "/iso") {
			mountTable(t, x, args[0])
			return errors.New("target is busy")
		}
		return inner(ctx, name, args...)
	}
	got, err = x.BootBytes(context.Background(), st)
	if got != GiB || err == nil || !strings.Contains(err.Error(), "target is busy") {
		t.Fatalf("leaked mount: %d %v", got, err)
	}
	if _, err := x.Extract(context.Background(), st); err == nil || !strings.Contains(err.Error(), "target is busy") {
		t.Fatalf("extract leaked mount: %v", err)
	}
}

func TestMountClearsStaleMounts(t *testing.T) {
	fastUnmount(t)
	st := &Staged{InstallerPath: "/var/lib/admrl-onboard/installer.iso"}
	x, calls := layoutHandoff(t, map[string]string{"assets/rootfs.squashfs": sqfsMarker}, `{"boot_bytes":1073741824}`, false)
	iso, rootfs := filepath.Join(x.Host.P(WorkDir), "iso"), filepath.Join(x.Host.P(WorkDir), "rootfs")
	set := mountTable(t, x, iso, rootfs)
	inner := x.Run
	x.Run = func(ctx context.Context, name string, args ...string) error {
		if name == "umount" {
			// The table loses the point that was unmounted.
			if args[0] == rootfs {
				set(iso)
			} else {
				set()
			}
		}
		return inner(ctx, name, args...)
	}
	if got, err := x.BootBytes(context.Background(), st); err != nil || got != GiB {
		t.Fatalf("%d %v", got, err)
	}
	// The stale rootfs mount (an older CLI's) goes first, then the stale
	// ISO, then the ISO mount and its unmount; no squashfs is mounted.
	want := []string{"umount " + rootfs, "umount " + iso}
	if len(*calls) != 4 || (*calls)[0] != want[0] || (*calls)[1] != want[1] ||
		!strings.HasPrefix((*calls)[2], "mount -t iso9660 ") || (*calls)[3] != "umount "+iso {
		t.Fatalf("calls %q", *calls)
	}

	// Extract clears a stale ISO mount the same way.
	x, calls = layoutHandoff(t, nil, "", false)
	iso = filepath.Join(x.Host.P(WorkDir), "iso")
	set = mountTable(t, x, iso)
	inner = x.Run
	x.Run = func(ctx context.Context, name string, args ...string) error {
		if name == "umount" {
			set()
		}
		if name == "mount" {
			for _, n := range []string{"bzImage", "rootfs.cpio"} {
				if err := os.WriteFile(filepath.Join(args[len(args)-1], n), []byte(n), 0o600); err != nil {
					return err
				}
			}
		}
		return inner(ctx, name, args...)
	}
	if _, err := x.Extract(context.Background(), st); err != nil {
		t.Fatal(err)
	}
	if len(*calls) < 2 || (*calls)[0] != "umount "+iso || !strings.HasPrefix((*calls)[1], "mount -t iso9660 ") {
		t.Fatalf("extract calls %q", *calls)
	}
}
