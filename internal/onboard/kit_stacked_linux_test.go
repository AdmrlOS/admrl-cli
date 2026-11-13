//go:build linux

package onboard_test

import (
	"context"
	"strings"
	"testing"

	"github.com/qdynamicsco/admrl-cli/internal/onboard"
	"github.com/qdynamicsco/admrl-cli/internal/onboard/onboardtest"
)

// Contract addendum E9: a captured filesystem on the target disk that the
// restore cannot recreate (anything but ext4, xfs, vfat and swap directly
// on a partition) refuses the capture unless it is --exclude'd.

// kitMachineBtrfsBoot is kitMachine with /boot on btrfs as the kernel shows
// it: the mount carries the subvolume's anonymous device (0:NN), never the
// partition's maj:min.
func kitMachineBtrfsBoot(t *testing.T) *onboardtest.Machine {
	m := onboardtest.New(t)
	m.AddDisk(onboardtest.Disk{Name: "nvme0n1", Major: 259, Minor: 0, Bytes: 64 * onboard.GiB, Model: "ACME NVMe", Serial: "SN0001TEST",
		GUID: "5c0f3b4e-1a2b-4c3d-8e9f-0a1b2c3d4e5f",
		Parts: []onboardtest.Part{
			{Num: 1, Start: onboard.MiB, Size: 512 * onboard.MiB, Minor: 1, Type: onboardtest.TypeESP, GUID: "0b6f7a3e-2c1d-4e5f-8a9b-1c2d3e4f5a6b",
				FSType: "vfat", Mount: "/boot/efi", FSMagic: 0x4d44},
			{Num: 2, Start: 513 * onboard.MiB, Size: 2 * onboard.GiB, Minor: 2, GUID: "1c7a8b4f-3d2e-4f6a-9bac-2d3e4f5a6b7c"},
			{Num: 3, Start: 513*onboard.MiB + 2*onboard.GiB, Size: 40 * onboard.GiB, Minor: 3, GUID: "2d8b9c5a-4e3f-4a7b-acbd-3e4f5a6b7c8d", Label: "root",
				FSType: "ext4", Mount: "/", FSMagic: 0xef53},
		}})
	m.Write("/boot/efi/EFI/ubuntu/shimx64.efi", "shim")
	m.Write("/boot/vmlinuz", "kernel")
	return m
}

func btrfsBootOutputs(t *testing.T) map[string]string {
	return map[string]string{
		"blkid -o export /dev/nvme0n1p1": "UUID=A1B2-C3D4\nTYPE=vfat\n",
		"blkid -o export /dev/nvme0n1p2": "UUID=6e5d4c3b-2a19-4807-a6b5-c4d3e2f1a0b9\nTYPE=btrfs\n",
		"blkid -o export /dev/nvme0n1p3": readFixture(t, "blkid-root.txt"),
		"dumpe2fs -h /dev/nvme0n1p3":     readFixture(t, "dumpe2fs-root.txt"),
	}
}

func collect(t *testing.T, m *onboardtest.Machine, out map[string]string, opts onboard.CaptureOptions) ([]string, error) {
	t.Helper()
	h := m.Host()
	rep := onboard.Preflight(h, onboard.Options{})
	if rep.Target == nil {
		t.Fatalf("preflight: %v", rep.Problems)
	}
	_, warn, err := (&onboard.KitCollector{Host: h, Report: rep, Run: kitTool(t, out)}).Collect(context.Background(), opts)
	return warn, err
}

func TestKitRefusesCapturedBtrfs(t *testing.T) {
	m := kitMachineBtrfsBoot(t)
	m.AddMount(0, 45, "/boot", "btrfs", "/dev/nvme0n1p2", false)
	_, err := collect(t, m, btrfsBootOutputs(t), onboard.CaptureOptions{})
	if err == nil || !strings.Contains(err.Error(), "/boot (btrfs) is captured from /dev/nvme0n1p2") || !strings.Contains(err.Error(), "--exclude /boot") {
		t.Fatalf("btrfs /boot: %v", err)
	}
	// Left out, it is only a warning.
	warn, err := collect(t, m, btrfsBootOutputs(t), onboard.CaptureOptions{Exclude: []string{"/boot"}})
	if err != nil || !strings.Contains(strings.Join(warn, "\n"), "/dev/nvme0n1p2 is btrfs, which the restore cannot recreate") {
		t.Fatalf("excluded: %v %q", err, warn)
	}
}

// A second device of a multi-device btrfs is found through
// /sys/fs/btrfs/<uuid>/devices although the mount names the first one.
func TestKitRefusesCapturedBtrfsSecondDevice(t *testing.T) {
	m := kitMachineBtrfsBoot(t)
	m.AddMount(0, 46, "/srv", "btrfs", "/dev/sdz1", false)
	m.Write("/sys/fs/btrfs/6e5d4c3b-2a19-4807-a6b5-c4d3e2f1a0b9/devices/sdz1", "")
	m.Write("/sys/fs/btrfs/6e5d4c3b-2a19-4807-a6b5-c4d3e2f1a0b9/devices/nvme0n1p2", "")
	_, err := collect(t, m, btrfsBootOutputs(t), onboard.CaptureOptions{})
	if err == nil || !strings.Contains(err.Error(), "--exclude /srv") {
		t.Fatalf("btrfs /srv across two devices: %v", err)
	}
}

func TestKitRefusesCapturedLUKS(t *testing.T) {
	m := kitMachine(t)
	m.Write("/home/user/notes.txt", "notes")
	m.AddStacked("dm-0", "home", 253, 0, "nvme0n1p5")
	m.AddMount(253, 0, "/home", "ext4", "/dev/mapper/home", false)
	out := kitOutputs(t)
	out["blkid -o export /dev/nvme0n1p5"] = "UUID=0f1e2d3c-4b5a-6978-8a9b-0c1d2e3f4a5b\nTYPE=crypto_LUKS\n"
	_, err := collect(t, m, out, onboard.CaptureOptions{})
	if err == nil || !strings.Contains(err.Error(), "/home (crypto_LUKS) is captured from /dev/nvme0n1p5") {
		t.Fatalf("/home on LUKS: %v", err)
	}
	if _, err := collect(t, m, out, onboard.CaptureOptions{Exclude: []string{"/home"}}); err != nil {
		t.Fatalf("--exclude /home: %v", err)
	}
}

// LVM on LUKS: the mount sits two device-mapper levels above the partition.
func TestKitRefusesCapturedLVMOnLUKS(t *testing.T) {
	m := kitMachine(t)
	m.AddStacked("dm-0", "cryptdata", 253, 0, "nvme0n1p5")
	m.AddStacked("dm-1", "vg-srv", 253, 1, "dm-0")
	m.AddMount(253, 1, "/srv", "xfs", "/dev/mapper/vg-srv", false)
	out := kitOutputs(t)
	out["blkid -o export /dev/nvme0n1p5"] = "UUID=0f1e2d3c-4b5a-6978-8a9b-0c1d2e3f4a5b\nTYPE=crypto_LUKS\n"
	_, err := collect(t, m, out, onboard.CaptureOptions{})
	if err == nil || !strings.Contains(err.Error(), "--exclude /srv") {
		t.Fatalf("/srv on LVM on LUKS: %v", err)
	}
}

func TestKitRefusesCapturedZFS(t *testing.T) {
	m := kitMachine(t)
	m.AddMount(0, 50, "/tank", "zfs", "tank/data", false)
	out := kitOutputs(t)
	out["blkid -o export /dev/nvme0n1p5"] = "UUID=1234567890\nTYPE=zfs_member\n"
	_, err := collect(t, m, out, onboard.CaptureOptions{})
	if err == nil || !strings.Contains(err.Error(), "/tank (zfs_member)") {
		t.Fatalf("zfs: %v", err)
	}
}

// / on LVM stays the existing warning: the device runs the capture, the
// restore refuses such a kit.
func TestKitRootOnLVMWarns(t *testing.T) {
	m := onboardtest.New(t)
	m.AddDisk(onboardtest.Disk{Name: "nvme0n1", Major: 259, Minor: 0, Bytes: 64 * onboard.GiB, GUID: "5c0f3b4e-1a2b-4c3d-8e9f-0a1b2c3d4e5f",
		Parts: []onboardtest.Part{
			{Num: 1, Start: onboard.MiB, Size: 512 * onboard.MiB, Minor: 1, Type: onboardtest.TypeESP, FSType: "vfat", Mount: "/boot/efi", FSMagic: 0x4d44},
			{Num: 2, Start: 513 * onboard.MiB, Size: 40 * onboard.GiB, Minor: 2},
		}})
	m.Write("/boot/efi/EFI/ubuntu/shimx64.efi", "shim")
	m.AddStacked("dm-0", "vg-root", 253, 0, "nvme0n1p2")
	m.AddMount(253, 0, "/", "ext4", "/dev/mapper/vg-root", false)
	m.SetPathDev("/", 253, 0, 0xef53)
	out := map[string]string{
		"blkid -o export /dev/nvme0n1p1": "UUID=A1B2-C3D4\nTYPE=vfat\n",
		"blkid -o export /dev/nvme0n1p2": "UUID=x\nTYPE=LVM2_member\n",
	}
	h := m.Host()
	rep := onboard.Preflight(h, onboard.Options{Stage: "/dev/sdz", Disk: "/dev/nvme0n1"})
	if rep.Target == nil {
		t.Skipf("preflight without a stage disk: %v", rep.Problems)
	}
	_, warn, err := (&onboard.KitCollector{Host: h, Report: rep, Run: kitTool(t, out)}).Collect(context.Background(), onboard.CaptureOptions{})
	if err != nil || !strings.Contains(strings.Join(warn, "\n"), "/ is not directly on a partition") {
		t.Fatalf("%v %q", err, warn)
	}
}

// An unmounted ext4, xfs or vfat partition on the target comes back empty:
// it is warned like ntfs.
func TestKitWarnsUnmountedFilesystem(t *testing.T) {
	for _, typ := range []string{"vfat", "ext4", "xfs"} {
		m := kitMachine(t)
		out := kitOutputs(t)
		out["blkid -o export /dev/nvme0n1p5"] = "UUID=AB12-CD34\nTYPE=" + typ + "\nLABEL=RECOVERY\n"
		out["dumpe2fs -h /dev/nvme0n1p5"] = readFixture(t, "dumpe2fs-root.txt")
		out["xfs_info /dev/nvme0n1p5"] = readFixture(t, "xfs_info.txt")
		warn, err := collect(t, m, out, onboard.CaptureOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if w := strings.Join(warn, "\n"); !strings.Contains(w, "/dev/nvme0n1p5 ("+typ+") is not mounted") {
			t.Fatalf("%s: unmounted RECOVERY partition comes back empty without a warning (%q)", typ, warn)
		}
	}
}

// Addendum F3: a zfs dataset belongs to the target only through its pool.
// blkid's LABEL of a zfs_member is the pool name; a stale member partition
// of another pool on the target must not refuse an unrelated pool's mount
// on another disk (review 3, m1).
func TestKitZFSMatchesPool(t *testing.T) {
	for _, c := range []struct {
		name, label, source string
		refuse              bool
	}{
		{"stale member of another pool", "oldpool", "tank", false},
		{"stale member, dataset of another pool", "oldpool", "tank/data", false},
		{"pool name is a prefix only", "tank", "tank2/data", false},
		{"the pool itself", "tank", "tank", true},
		{"a dataset of the pool", "tank", "tank/data/deep", true},
		{"member without a label: every zfs mount counts", "", "tank/data", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := kitMachine(t)
			m.AddMount(0, 70, "/tank", "zfs", c.source, false)
			out := kitOutputs(t)
			p5 := "UUID=1234567890\nTYPE=zfs_member\n"
			if c.label != "" {
				p5 += "LABEL=" + c.label + "\n"
			}
			out["blkid -o export /dev/nvme0n1p5"] = p5
			_, err := collect(t, m, out, onboard.CaptureOptions{})
			switch {
			case c.refuse && (err == nil || !strings.Contains(err.Error(), "/tank (zfs_member)") || !strings.Contains(err.Error(), "--exclude /tank")):
				t.Fatalf("not refused: %v", err)
			case !c.refuse && err != nil:
				t.Fatalf("false positive: %v", err)
			}
		})
	}
}
