//go:build linux

package onboard

import (
	"archive/tar"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Privileged: a restore kit collected from a real file-backed GPT disk
// (vfat ESP mounted read-only, ext4 /boot, ext4 root, swap, xfs data), with
// every identity pinned at mkfs time, compared field for field with the
// expected kit.json. ADMRL_ONBOARD_LOOP_TEST=1 and root (onboard-priv).

const (
	loopDiskGUID = "5c0f3b4e-1a2b-4c3d-8e9f-0a1b2c3d4e5f"
	loopRootUUID = "9a8b7c6d-5e4f-4a3b-9c2d-1e0f9a8b7c6d"
	loopBootUUID = "8f1e2d3c-4b5a-4968-8776-5a4b3c2d1e0f"
	loopSwapUUID = "7b6a5948-3726-4150-8f9e-0d1c2b3a4958"
	loopXFSUUID  = "6c5b4a39-2817-4f06-9e8d-7c6b5a493827"
)

var loopPartGUIDs = []string{
	"0b6f7a3e-2c1d-4e5f-8a9b-1c2d3e4f5a6b", "1c7a8b4f-3d2e-4f6a-9bac-2d3e4f5a6b7c", "2d8b9c5a-4e3f-4a7b-acbd-3e4f5a6b7c8d",
	"3e9cad6b-5f4a-4b8c-bdce-4f5a6b7c8d9e", "4fadbe7c-6a5b-4c9d-8edf-5a6b7c8d9eaf",
}

// loopKitDisk partitions a 768 MiB image (ESP 64M, boot 128M, root 256M,
// swap 32M, data rest) and attaches it with partition nodes.
func loopKitDisk(t *testing.T) (string, int64) {
	t.Helper()
	const size = 1 << 30 // xfs needs more than 300 MB
	img := filepath.Join(t.TempDir(), "kit.img")
	f, err := os.Create(img) // #nosec G304 -- test temp dir
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(size); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	args := []string{"-U", loopDiskGUID,
		"-n", "1:2048:+64M", "-t", "1:ef00", "-c", "1:EFI System Partition", "-u", "1:" + loopPartGUIDs[0],
		"-n", "2:0:+128M", "-t", "2:8300", "-u", "2:" + loopPartGUIDs[1],
		"-n", "3:0:+256M", "-t", "3:8300", "-c", "3:root", "-u", "3:" + loopPartGUIDs[2],
		"-n", "4:0:+32M", "-t", "4:8200", "-u", "4:" + loopPartGUIDs[3],
		"-n", "5:0:0", "-t", "5:8300", "-u", "5:" + loopPartGUIDs[4], img}
	sh(t, "sgdisk", args...)
	dev := sh(t, "losetup", "-f", "--show", "-P", img)
	name := filepath.Base(dev)
	t.Cleanup(func() { _ = exec.Command("losetup", "-d", dev).Run() })
	for i := 1; i <= 5; i++ {
		p := fmt.Sprintf("%sp%d", name, i)
		mm, err := os.ReadFile("/sys/class/block/" + p + "/dev")
		if err != nil {
			t.Fatalf("no partition %s: %v", p, err)
		}
		var maj, min uint32
		_, _ = fmt.Sscanf(strings.TrimSpace(string(mm)), "%d:%d", &maj, &min)
		want := unix.Mkdev(maj, min)
		// A node left by an earlier holder of this loop number can point at
		// another device: replace any node whose numbers differ.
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
		}
		t.Cleanup(func() { _ = os.Remove("/dev/" + p) })
		if err := unix.Stat("/dev/"+p, &st); err != nil || st.Rdev != want {
			t.Fatalf("/dev/%s does not point at %d:%d", p, maj, min)
		}
	}
	return name, size
}

func mountAt(t *testing.T, dev, dir string, opts ...string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	sh(t, "mount", append(opts, dev, dir)...)
	t.Cleanup(func() { _ = exec.Command("umount", dir).Run() })
}

func TestLoopKitCollect(t *testing.T) {
	needLoop(t)
	loop, size := loopKitDisk(t)
	p := func(n int) string { return fmt.Sprintf("/dev/%sp%d", loop, n) }
	sh(t, "mkfs.vfat", "-F", "32", "-i", "A1B2C3D4", "-n", "ESP", p(1))
	sh(t, "mkfs.ext4", "-F", "-q", "-U", loopBootUUID, "-b", "4096", "-I", "256", "-O", "none,has_journal,ext_attr,dir_index,filetype,extent,64bit,flex_bg,sparse_super,large_file,huge_file,dir_nlink,extra_isize,metadata_csum", p(2))
	sh(t, "mkfs.ext4", "-F", "-q", "-U", loopRootUUID, "-L", "cloudimg-rootfs", "-b", "4096", "-I", "256", "-O", "none,has_journal,ext_attr,dir_index,filetype,extent,64bit,flex_bg,sparse_super,large_file,huge_file,dir_nlink,extra_isize,metadata_csum", p(3))
	sh(t, "mkswap", "-U", loopSwapUUID, "-L", "swap", p(4))
	sh(t, "mkfs.xfs", "-f", "-q", "-m", "uuid="+loopXFSUUID+",crc=1,reflink=1", "-L", "data", p(5))

	// Mount under /srv (not a default capture exclude like /tmp).
	base, err := os.MkdirTemp("/srv", "cli-kit-loop-")
	if err != nil {
		if err := os.MkdirAll("/srv", 0o755); err != nil {
			t.Fatal(err)
		}
		if base, err = os.MkdirTemp("/srv", "cli-kit-loop-"); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	root, boot, esp, data := base+"/root", base+"/boot", base+"/esp", base+"/data"
	mountAt(t, p(3), root)
	mountAt(t, p(2), boot)
	mountAt(t, p(5), data)
	// Fill the ESP, then mount it read-only for the tar.
	mountAt(t, p(1), esp)
	if err := os.MkdirAll(esp+"/EFI/ubuntu", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(esp+"/EFI/ubuntu/shimx64.efi", []byte("shim-bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	sh(t, "umount", esp)
	mountAt(t, p(1), esp, "-o", "ro")

	h := DefaultHost()
	rep := Preflight(h, Options{Disk: loop, StageDir: root + "/admrl-onboard", AllowLoop: true, Handoff: HandoffKexec})
	if rep.Target == nil || rep.Target.GPT == nil {
		t.Fatalf("preflight: %v", rep.Problems)
	}
	// The loop's ESP is not at /boot/efi, so point the report at it.
	rep.ESP = &ESP{Mount: esp, Disk: rep.Target, PartNum: 1}
	rep.Host = HostInfo{Hostname: "loop-host", OSRelease: "Test OS 1", Arch: "amd64", Kernel: "6.8.0-test"}
	at := time.Date(2026, 11, 5, 10, 30, 0, 0, time.UTC)
	kc := &KitCollector{Host: h, Report: rep, Now: func() time.Time { return at }, Suffix: func() string { return "1a2b3c" }}
	b, warn, err := kc.Collect(context.Background(), CaptureOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("warnings: %v", warn)
	b.SetImage("admrl.local/pre-admiral:loop-host-20261105", true)
	got, err := b.Final()
	if err != nil {
		t.Fatal(err)
	}

	features := []string{"has_journal", "ext_attr", "dir_index", "filetype", "extent", "64bit", "flex_bg", "sparse_super", "large_file", "huge_file", "dir_nlink", "extra_isize", "metadata_csum"}
	var xfsOpts []string
	for _, f := range got.Filesystems {
		if f.Type == KitFSXFS {
			xfsOpts = f.XFSOptions
		}
	}
	if j := strings.Join(xfsOpts, ","); !strings.Contains(j, "crc=1") || !strings.Contains(j, "reflink=1") || !strings.Contains(j, "finobt=") {
		t.Fatalf("xfs options %v", xfsOpts)
	}
	mib := int64(MiB)
	want := Kit{Version: KitVersion, CaptureID: "loop-host-20261105-1a2b3c", Hostname: "loop-host", OSRelease: "Test OS 1", Arch: "amd64",
		Kernel: "6.8.0-test", CapturedAt: at, ImageRef: "admrl.local/pre-admiral:loop-host-20261105",
		Disk: KitDisk{Bytes: size, Table: "gpt", DiskGUID: loopDiskGUID, SectorSize: 512, Partitions: []KitPartition{
			{Index: 1, Start: mib, Size: 64 * mib, TypeGUID: ESPTypeGUID, PartGUID: loopPartGUIDs[0], Name: "EFI System Partition"},
			{Index: 2, Start: 65 * mib, Size: 128 * mib, TypeGUID: "0fc63daf-8483-4772-8e79-3d69d8477de4", PartGUID: loopPartGUIDs[1]},
			{Index: 3, Start: 193 * mib, Size: 256 * mib, TypeGUID: "0fc63daf-8483-4772-8e79-3d69d8477de4", PartGUID: loopPartGUIDs[2], Name: "root"},
			{Index: 4, Start: 449 * mib, Size: 32 * mib, TypeGUID: "0657fd6d-a4ab-43c4-84e5-0933c84b4f4f", PartGUID: loopPartGUIDs[3]},
			{Index: 5, Start: 481 * mib, TypeGUID: "0fc63daf-8483-4772-8e79-3d69d8477de4", PartGUID: loopPartGUIDs[4]}, // size from the table below
		}},
		Filesystems: []KitFilesystem{
			{Partition: 1, Type: "vfat", UUID: "A1B2-C3D4", Label: "ESP", Mount: esp, Captured: true},
			{Partition: 2, Type: "ext4", UUID: loopBootUUID, Mount: boot, Captured: true, Ext4Features: features, InodeSize: 256, BlockSize: 4096},
			{Partition: 3, Type: "ext4", UUID: loopRootUUID, Label: "cloudimg-rootfs", Mount: root, Captured: true, Ext4Features: features, InodeSize: 256, BlockSize: 4096},
			{Partition: 4, Type: "swap", UUID: loopSwapUUID, Label: "swap"},
			{Partition: 5, Type: "xfs", UUID: loopXFSUUID, Label: "data", Mount: data, Captured: true, XFSOptions: xfsOpts, InodeSize: 512, BlockSize: 4096},
		},
		ESP: 1, Systemd: true,
	}
	// sgdisk's last partition ends at the last 2048-sector boundary before
	// the backup table; take its size from the table rather than guess.
	want.Disk.Partitions[4].Size = got.Disk.Partitions[4].Size
	if got.Disk.Partitions[4].Start+got.Disk.Partitions[4].Size > size-33*512 {
		t.Fatalf("last partition overlaps the backup GPT: %+v", got.Disk.Partitions[4])
	}
	// No efivarfs in the container: no firmware entries.
	want.BootEntries, want.BootOrder, want.BootCurrent = got.BootEntries, got.BootOrder, got.BootCurrent
	gj, err := EncodeKit(got)
	if err != nil {
		t.Fatal(err)
	}
	wj, err := EncodeKit(&want)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gj, wj) {
		t.Fatalf("kit.json\n got:\n%s\nwant:\n%s", gj, wj)
	}

	// The kit file: kit.json first, then the ESP tree from the read-only mount.
	var buf bytes.Buffer
	if _, err := b.WriteTo(&buf); err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(&buf)
	h0, err := tr.Next()
	if err != nil || h0.Name != KitJSONName {
		t.Fatalf("first entry %v %v", h0, err)
	}
	if body, _ := io.ReadAll(tr); !bytes.Equal(body, gj) {
		t.Fatal("kit.json in the tar differs")
	}
	h1, err := tr.Next()
	if err != nil || h1.Name != KitESPName {
		t.Fatalf("second entry %v %v", h1, err)
	}
	espTar, _ := io.ReadAll(tr)
	er := tar.NewReader(bytes.NewReader(espTar))
	found := false
	for {
		eh, err := er.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if eh.Name == "EFI/ubuntu/shimx64.efi" {
			body, _ := io.ReadAll(er)
			found = string(body) == "shim-bytes"
		}
	}
	if !found {
		t.Fatal("esp.tar lacks EFI/ubuntu/shimx64.efi")
	}
}
