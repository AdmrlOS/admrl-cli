//go:build linux

package onboard_test

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/qdynamicsco/admrl-cli/internal/onboard"
	"github.com/qdynamicsco/admrl-cli/internal/onboard/onboardtest"
)

// kitMachine is an Ubuntu-like machine: ESP, ext4 /boot, ext4 /, swap,
// and an ntfs data partition that is not mounted.
func kitMachine(t *testing.T) *onboardtest.Machine {
	m := onboardtest.New(t)
	m.AddDisk(onboardtest.Disk{Name: "nvme0n1", Major: 259, Minor: 0, Bytes: 64 * onboard.GiB, Model: "ACME NVMe", Serial: "SN0001TEST",
		GUID: "5c0f3b4e-1a2b-4c3d-8e9f-0a1b2c3d4e5f",
		Parts: []onboardtest.Part{
			{Num: 1, Start: onboard.MiB, Size: 512 * onboard.MiB, Minor: 1, Type: onboardtest.TypeESP, GUID: "0b6f7a3e-2c1d-4e5f-8a9b-1c2d3e4f5a6b",
				FSType: "vfat", Mount: "/boot/efi", FSMagic: 0x4d44},
			{Num: 2, Start: 513 * onboard.MiB, Size: 2 * onboard.GiB, Minor: 2, GUID: "1c7a8b4f-3d2e-4f6a-9bac-2d3e4f5a6b7c", FSType: "ext4", Mount: "/boot", FSMagic: 0xef53},
			{Num: 3, Start: 513*onboard.MiB + 2*onboard.GiB, Size: 40 * onboard.GiB, Minor: 3, GUID: "2d8b9c5a-4e3f-4a7b-acbd-3e4f5a6b7c8d", Label: "root",
				FSType: "ext4", Mount: "/", FSMagic: 0xef53},
			{Num: 4, Start: 513*onboard.MiB + 42*onboard.GiB, Size: 4 * onboard.GiB, Minor: 4, GUID: "3e9cad6b-5f4a-4b8c-bdce-4f5a6b7c8d9e", Type: "0657fd6d-a4ab-43c4-84e5-0933c84b4f4f"},
			{Num: 5, Start: 513*onboard.MiB + 46*onboard.GiB, Size: 8 * onboard.GiB, Minor: 5, GUID: "4fadbe7c-6a5b-4c9d-8edf-5a6b7c8d9eaf", Type: "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7"},
		}})
	m.Write("/boot/efi/EFI/ubuntu/shimx64.efi", "shim")
	vars := "/sys/firmware/efi/efivars/"
	opt := func(desc string) string {
		o, err := onboard.EncodeLoadOption(onboard.LoadOptionActive, desc, onboard.EndNode(), nil)
		if err != nil {
			t.Fatal(err)
		}
		return string(onboard.EFIVarPayload(onboard.EFIVarAttrs, o))
	}
	m.Write(vars+onboard.BootVarName(1), opt("ubuntu"))
	m.Write(vars+onboard.BootVarName(0x10), opt("UEFI PXEv4"))
	m.Write(vars+onboard.BootVarName(3), opt(onboard.BootDescription)) // left by an earlier attempt
	order := make([]byte, 4, 10)
	binary.LittleEndian.PutUint32(order, onboard.EFIVarAttrs)
	for _, n := range []uint16{3, 1, 0x10} {
		order = binary.LittleEndian.AppendUint16(order, n)
	}
	m.Write(vars+"BootOrder-"+onboard.EFIGlobalGUID, string(order))
	m.Write(vars+"BootCurrent-"+onboard.EFIGlobalGUID, "\x06\x00\x00\x00\x01\x00")
	return m
}

func kitTool(t *testing.T, outputs map[string]string) func(context.Context, string, ...string) ([]byte, error) {
	return func(_ context.Context, name string, args ...string) ([]byte, error) {
		key := name + " " + strings.Join(args, " ")
		if out, ok := outputs[key]; ok {
			return []byte(out), nil
		}
		if name == "blkid" {
			return nil, onboard.ErrNoFilesystem
		}
		return nil, fmt.Errorf("unexpected %s", key)
	}
}

func readFixture(t *testing.T, name string) string {
	b, err := os.ReadFile(filepath.Join("testdata", name)) // #nosec G304 -- test fixture
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func kitOutputs(t *testing.T) map[string]string {
	dumpe := readFixture(t, "dumpe2fs-root.txt")
	return map[string]string{
		"blkid -o export /dev/nvme0n1p1": "DEVNAME=/dev/nvme0n1p1\nUUID=A1B2-C3D4\nBLOCK_SIZE=512\nTYPE=vfat\n",
		"blkid -o export /dev/nvme0n1p2": "DEVNAME=/dev/nvme0n1p2\nUUID=8f1e2d3c-4b5a-4968-8776-5a4b3c2d1e0f\nTYPE=ext4\n",
		"blkid -o export /dev/nvme0n1p3": readFixture(t, "blkid-root.txt"),
		"blkid -o export /dev/nvme0n1p4": "DEVNAME=/dev/nvme0n1p4\nUUID=7b6a5948-3726-4150-8f9e-0d1c2b3a4958\nTYPE=swap\n",
		"blkid -o export /dev/nvme0n1p5": "DEVNAME=/dev/nvme0n1p5\nUUID=0123456789ABCDEF\nTYPE=ntfs\n",
		"dumpe2fs -h /dev/nvme0n1p2":     dumpe,
		"dumpe2fs -h /dev/nvme0n1p3":     dumpe,
	}
}

func TestKitCollect(t *testing.T) {
	m := kitMachine(t)
	h := m.Host()
	rep := onboard.Preflight(h, onboard.Options{})
	if rep.ESP == nil || rep.Target == nil {
		t.Fatalf("preflight: %v", rep.Problems)
	}
	at := time.Date(2026, 11, 5, 10, 30, 0, 0, time.UTC)
	kc := &onboard.KitCollector{Host: h, Report: rep, Run: kitTool(t, kitOutputs(t)), Now: func() time.Time { return at }, Suffix: func() string { return "1a2b3c" }}
	b, warn, err := kc.Collect(context.Background(), onboard.CaptureOptions{Exclude: []string{"/srv/scratch"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(warn) != 1 || !strings.Contains(warn[0], "/dev/nvme0n1p5 is ntfs") {
		t.Fatalf("warnings %v", warn)
	}
	b.SetImage("admrl.local/pre-admiral:line-pc-07-20261105", true)
	k, err := b.Final()
	if err != nil {
		t.Fatal(err)
	}
	if k.CaptureID != "line-pc-07-20261105-1a2b3c" || k.Hostname != "line-pc-07" || k.Arch != "amd64" || k.Kernel != "6.8.0-45-generic" ||
		k.OSRelease != "Ubuntu 24.04.1 LTS" || !k.CapturedAt.Equal(at) || k.ESP != 1 || !k.Systemd {
		t.Fatalf("%+v", k)
	}
	d := k.Disk
	if d.DiskGUID != "5c0f3b4e-1a2b-4c3d-8e9f-0a1b2c3d4e5f" || d.SectorSize != 512 || d.Bytes != 64*onboard.GiB || len(d.Partitions) != 5 ||
		d.Partitions[2].Name != "root" || d.Partitions[2].Start != 513*onboard.MiB+2*onboard.GiB || d.Partitions[0].TypeGUID != onboard.ESPTypeGUID ||
		d.Model != "ACME NVMe" || d.Serial != "SN0001TEST" {
		t.Fatalf("%+v", d)
	}
	type fsRow struct {
		Part             int
		Type, UUID, Mnt  string
		Captured         bool
		Inode, Block, NF int
	}
	var got []fsRow
	for _, f := range k.Filesystems {
		got = append(got, fsRow{f.Partition, f.Type, f.UUID, f.Mount, f.Captured, f.InodeSize, f.BlockSize, len(f.Ext4Features)})
	}
	want := []fsRow{
		{1, "vfat", "A1B2-C3D4", "/boot/efi", true, 0, 0, 0},
		{2, "ext4", "8f1e2d3c-4b5a-4968-8776-5a4b3c2d1e0f", "/boot", true, 256, 4096, 14},
		{3, "ext4", "9a8b7c6d-5e4f-4a3b-9c2d-1e0f9a8b7c6d", "/", true, 256, 4096, 14},
		{4, "swap", "7b6a5948-3726-4150-8f9e-0d1c2b3a4958", "", false, 0, 0, 0},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("filesystems\n got %+v\nwant %+v", got, want)
	}
	if k.Filesystems[2].Label != "cloudimg rootfs" {
		t.Fatalf("label %q", k.Filesystems[2].Label)
	}
	// Firmware: the stale onboard entry is left out of entries and order.
	if len(k.BootEntries) != 2 || k.BootEntries[0].Num != 1 || k.BootEntries[1].Num != 0x10 ||
		onboard.LoadOptionDescription(k.BootEntries[0].Data) != "ubuntu" || !reflect.DeepEqual(k.BootOrder, []uint16{1, 0x10}) || k.BootCurrent != 1 {
		t.Fatalf("firmware %+v %v %d", k.BootEntries, k.BootOrder, k.BootCurrent)
	}
	if !reflect.DeepEqual(k.Excluded, []string{"/srv/scratch"}) {
		t.Fatal(k.Excluded)
	}
	// The kit tar carries the ESP tree.
	var buf bytes.Buffer
	if _, err := b.WriteTo(&buf); err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(&buf)
	var esp []byte
	for {
		hd, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if hd.Name == onboard.KitESPName {
			esp, _ = io.ReadAll(tr)
		}
	}
	if !bytes.Contains(esp, []byte("EFI/ubuntu/shimx64.efi")) {
		t.Fatal("esp.tar lacks the ESP files")
	}
}

func TestKitCollectRefusals(t *testing.T) {
	t.Run("captured ntfs", func(t *testing.T) {
		m := kitMachine(t)
		h := m.Host()
		rep := onboard.Preflight(h, onboard.Options{})
		out := kitOutputs(t)
		out["blkid -o export /dev/nvme0n1p2"] = "TYPE=btrfs\nUUID=x\n"
		_, _, err := (&onboard.KitCollector{Host: h, Report: rep, Run: kitTool(t, out)}).Collect(context.Background(), onboard.CaptureOptions{})
		if err == nil || !strings.Contains(err.Error(), "/boot (btrfs) is captured from /dev/nvme0n1p2, but the restore can only recreate ext4, xfs, vfat and swap directly on a partition; leave it out with --exclude /boot") {
			t.Fatalf("%v", err)
		}
		// Excluded, it is only a warning.
		_, warn, err := (&onboard.KitCollector{Host: h, Report: rep, Run: kitTool(t, out)}).Collect(context.Background(), onboard.CaptureOptions{Exclude: []string{"/boot"}})
		if err != nil || !strings.Contains(strings.Join(warn, "\n"), "/dev/nvme0n1p2 is btrfs") {
			t.Fatalf("%v %v", err, warn)
		}
	})
	t.Run("dumpe2fs fails", func(t *testing.T) {
		m := kitMachine(t)
		h := m.Host()
		rep := onboard.Preflight(h, onboard.Options{})
		out := kitOutputs(t)
		delete(out, "dumpe2fs -h /dev/nvme0n1p3")
		if _, _, err := (&onboard.KitCollector{Host: h, Report: rep, Run: kitTool(t, out)}).Collect(context.Background(), onboard.CaptureOptions{}); err == nil {
			t.Fatal("accepted")
		}
	})
	t.Run("ESP not mounted", func(t *testing.T) {
		m := kitMachine(t)
		h := m.Host()
		rep := onboard.Preflight(h, onboard.Options{Handoff: onboard.HandoffKexec})
		rep.ESP = nil
		_, _, err := (&onboard.KitCollector{Host: h, Report: rep, Run: kitTool(t, kitOutputs(t))}).Collect(context.Background(), onboard.CaptureOptions{})
		if err == nil || !strings.Contains(err.Error(), "is not mounted: mount it at /boot/efi") {
			t.Fatalf("%v", err)
		}
	})
	t.Run("no efivarfs", func(t *testing.T) {
		m := kitMachine(t)
		h := m.Host()
		rep := onboard.Preflight(h, onboard.Options{})
		rep.EFIVars = ""
		b, warn, err := (&onboard.KitCollector{Host: h, Report: rep, Run: kitTool(t, kitOutputs(t))}).Collect(context.Background(), onboard.CaptureOptions{})
		if err != nil || b == nil || !strings.Contains(strings.Join(warn, "\n"), "efivarfs is not mounted") {
			t.Fatalf("%v %v", err, warn)
		}
	})
}

func TestRunToolNoFilesystem(t *testing.T) {
	if _, err := onboard.RunTool(context.Background(), "sh", "-c", "exit 3"); err == nil {
		t.Fatal("exit 3 accepted")
	}
	if out, err := onboard.RunTool(context.Background(), "sh", "-c", "echo $LC_ALL"); err != nil || strings.TrimSpace(string(out)) != "C" {
		t.Fatalf("%q %v", out, err)
	}
}
