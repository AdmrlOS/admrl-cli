package onboard

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func readTestdata(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name)) // #nosec G304 -- test fixture
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The golden fixture of admrl-core api/onboard round-trips byte for byte.
func TestKitGoldenRoundTrip(t *testing.T) {
	golden := readTestdata(t, "kit.json")
	var k Kit
	dec := json.NewDecoder(bytes.NewReader(golden))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&k); err != nil {
		t.Fatal(err)
	}
	got, err := EncodeKit(&k)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, golden) {
		t.Fatalf("round trip differs:\n%s", got)
	}
	if err := k.Validate(); err != nil {
		t.Fatal(err)
	}
	if len(k.BootEntries) != 1 || !bytes.Equal(k.BootEntries[0].Data, []byte{1, 0, 0, 0, 0x5e, 0}) || k.Filesystems[2].Label != "cloudimg-rootfs" {
		t.Fatalf("%+v", k.BootEntries)
	}
}

func goldenKit(t *testing.T) Kit {
	t.Helper()
	var k Kit
	if err := json.Unmarshal(readTestdata(t, "kit.json"), &k); err != nil {
		t.Fatal(err)
	}
	return k
}

func TestKitValidate(t *testing.T) {
	for name, mut := range map[string]func(*Kit){
		"version":     func(k *Kit) { k.Version = 2 },
		"capture id":  func(k *Kit) { k.CaptureID = "Edge_07" },
		"image":       func(k *Kit) { k.ImageRef = "docker.io/library/ubuntu:24.04" },
		"arch":        func(k *Kit) { k.Arch = "riscv64" },
		"table":       func(k *Kit) { k.Disk.Table = "mbr" },
		"sector":      func(k *Kit) { k.Disk.SectorSize = 1024 },
		"overlap":     func(k *Kit) { k.Disk.Partitions[1].Start = k.Disk.Partitions[0].Start },
		"fs type":     func(k *Kit) { k.Filesystems[0].Type = "ntfs" },
		"fs part":     func(k *Kit) { k.Filesystems[0].Partition = 9 },
		"esp":         func(k *Kit) { k.ESP = 7 },
		"adjust kind": func(k *Kit) { k.Adjustments[0].Kind = "edited" },
		"original":    func(k *Kit) { k.Adjustments[0].Original = "../etc/fstab" },
	} {
		k := goldenKit(t)
		mut(&k)
		if err := k.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestIsLocalImage(t *testing.T) {
	for ref, want := range map[string]bool{"admrl.local/pre-admiral:x-20261105": true, "ADMRL.LOCAL:5000/x": true,
		"admrl.local": false, "docker.io/admrl.local/x": false, "pre-admiral:x": false} {
		if IsLocalImage(ref) != want {
			t.Errorf("%q", ref)
		}
	}
}

func TestTagHostnameAndImageRef(t *testing.T) {
	at := time.Date(2026, 11, 5, 23, 30, 0, 0, time.FixedZone("AEDT", 11*3600))
	for in, want := range map[string]string{"Edge-07": "edge-07", "line_pc.plant": "line-pc-plant", "": "host", "--x--": "x",
		strings.Repeat("a", 60): strings.Repeat("a", 40)} {
		if got := TagHostname(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
	if got := ImageRef("Edge-07", at); got != "admrl.local/pre-admiral:edge-07-20261105" {
		t.Fatal(got)
	}
	if got := CaptureID("Edge-07", at, "1a2b3c"); got != "edge-07-20261105-1a2b3c" {
		t.Fatal(got)
	}
}

func TestParseBlkidExport(t *testing.T) {
	m := ParseBlkidExport(readTestdata(t, "blkid-root.txt"))
	if m["TYPE"] != "ext4" || m["UUID"] != "9a8b7c6d-5e4f-4a3b-9c2d-1e0f9a8b7c6d" || m["LABEL"] != "cloudimg rootfs" {
		t.Fatalf("%v", m)
	}
}

func TestParseDumpe2fs(t *testing.T) {
	f, err := ParseDumpe2fs(readTestdata(t, "dumpe2fs-root.txt"))
	if err != nil {
		t.Fatal(err)
	}
	want := goldenKit(t).Filesystems[2].Ext4Features
	if !reflect.DeepEqual(f.Features, want) || f.InodeSize != 256 || f.BlockSize != 4096 || f.Label != "cloudimg-rootfs" ||
		f.UUID != "9a8b7c6d-5e4f-4a3b-9c2d-1e0f9a8b7c6d" {
		t.Fatalf("%+v", f)
	}
	if _, err := ParseDumpe2fs([]byte("dumpe2fs: Bad magic number in super-block\n")); err == nil {
		t.Fatal("garbage accepted")
	}
}

func TestParseXFSInfo(t *testing.T) {
	f, err := ParseXFSInfo(readTestdata(t, "xfs_info.txt"))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"crc=1", "finobt=1", "rmapbt=0", "reflink=1", "bigtime=1", "inobtcount=1", "sparse=1", "nrext64=0", "ftype=1", "attr=2", "projid32bit=1"}
	if !reflect.DeepEqual(f.Options, want) || f.InodeSize != 512 || f.BlockSize != 4096 {
		t.Fatalf("%+v", f)
	}
	if _, err := ParseXFSInfo([]byte("xfs_info: no such file\n")); err == nil {
		t.Fatal("garbage accepted")
	}
}

func TestParseBootOrder(t *testing.T) {
	got, err := ParseBootOrder([]byte{7, 0, 0, 0, 1, 0, 0, 0, 0x0a, 0x10})
	if err != nil || !reflect.DeepEqual(got, []uint16{1, 0, 0x100a}) {
		t.Fatalf("%v %v", got, err)
	}
	if _, err := ParseBootOrder([]byte{7, 0, 0, 0, 1}); err == nil {
		t.Fatal("odd length accepted")
	}
}

func TestMountCaptured(t *testing.T) {
	for _, c := range []struct {
		mount        string
		inc, exc     []string
		wantCaptured bool
	}{
		{"/", nil, nil, true},
		{"/boot", nil, nil, true},
		{"/home", nil, []string{"/home"}, false},
		{"/srv/scratch", nil, []string{"/srv"}, false},
		{"/srv2", nil, []string{"/srv"}, true},
		{"/mnt/data", nil, nil, true},
		{"/mnt/data", []string{"/mnt/data"}, nil, true},
		{"/boot/efi", nil, nil, false},
		{"", nil, nil, false},
	} {
		if got := mountCaptured(c.mount, c.inc, c.exc); got != c.wantCaptured {
			t.Errorf("%s inc %v exc %v: %v", c.mount, c.inc, c.exc, got)
		}
	}
}

// builderKit is the golden kit without its adjustments and exclusions (the
// builder adds those).
func builderKit(t *testing.T) Kit {
	k := goldenKit(t)
	k.Adjustments, k.Excluded = nil, nil
	return k
}

func TestKitBuilderWriteTo(t *testing.T) {
	esp := t.TempDir()
	mt := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for p, data := range map[string]string{"EFI/ubuntu/shimx64.efi": "shim", "EFI/ubuntu/grub.cfg": "search", "EFI/BOOT/BOOTX64.EFI": "boot"} {
		full := filepath.Join(esp, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
		_ = os.Chtimes(full, mt, mt)
	}
	b := NewKitBuilder(builderKit(t), esp)
	b.AddAdjustment("/etc/fstab", AdjustMoved, []byte("UUID=x / ext4 defaults 0 1\n"))
	b.AddAdjustment("/etc/systemd/system/systemd-udevd.service", AdjustMasked, nil)
	b.AddOriginal("/etc/resolv.conf", AdjustReplaced, &Original{Link: "../run/systemd/resolve/stub-resolv.conf"})
	b.AddExcluded("/srv/scratch")
	b.AddExcluded("/srv/scratch")
	b.SetImage("admrl.local/pre-admiral:edge-07-20261105", true)

	var buf bytes.Buffer
	n, err := b.WriteTo(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if n != int64(buf.Len()) {
		t.Fatalf("WriteTo returned %d for %d bytes", n, buf.Len())
	}
	tr := tar.NewReader(&buf)
	var names []string
	var kitJSON, espTar []byte
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, h.Name)
		body, _ := io.ReadAll(tr)
		switch h.Name {
		case KitJSONName:
			kitJSON = body
		case KitESPName:
			espTar = body
		case "originals/etc/resolv.conf":
			if h.Typeflag != tar.TypeSymlink || h.Linkname != "../run/systemd/resolve/stub-resolv.conf" {
				t.Fatalf("resolv.conf original %+v", h)
			}
		case "originals/etc/fstab":
			if string(body) != "UUID=x / ext4 defaults 0 1\n" || h.Mode != 0o644 {
				t.Fatalf("fstab original %q %o", body, h.Mode)
			}
		}
	}
	want := []string{"kit.json", "esp.tar", "originals/", "originals/etc/", "originals/etc/fstab", "originals/etc/resolv.conf"}
	if !reflect.DeepEqual(names, want) {
		t.Fatalf("entries %v", names)
	}
	// The kit written equals the golden fixture (same facts, same order).
	if golden := readTestdata(t, "kit.json"); !bytes.Equal(kitJSON, golden) {
		t.Fatalf("kit.json differs from the golden fixture:\n%s", kitJSON)
	}
	er := tar.NewReader(bytes.NewReader(espTar))
	var espNames []string
	for {
		h, err := er.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		espNames = append(espNames, h.Name)
		if h.Name == "EFI/ubuntu/shimx64.efi" && (!h.ModTime.Equal(mt) || h.Size != 4) {
			t.Fatalf("%+v", h)
		}
	}
	if strings.Join(espNames, ",") != "EFI/,EFI/BOOT/,EFI/BOOT/BOOTX64.EFI,EFI/ubuntu/,EFI/ubuntu/grub.cfg,EFI/ubuntu/shimx64.efi" {
		t.Fatalf("esp entries %v", espNames)
	}
}

func TestKitBuilderErrors(t *testing.T) {
	for name, f := range map[string]func(b *KitBuilder){
		"relative": func(b *KitBuilder) { b.AddAdjustment("etc/fstab", AdjustMoved, nil) },
		"unclean":  func(b *KitBuilder) { b.AddAdjustment("/etc/../fstab", AdjustMoved, nil) },
		"kind":     func(b *KitBuilder) { b.AddAdjustment("/etc/fstab", "edited", nil) },
		"twice": func(b *KitBuilder) {
			b.AddAdjustment("/a", AdjustMoved, []byte{})
			b.AddAdjustment("/a", AdjustMoved, []byte{})
		},
		"too large": func(b *KitBuilder) { b.AddAdjustment("/a", AdjustRemoved, make([]byte, MaxKitOriginals+1)) },
		"no image":  func(b *KitBuilder) { b.SetImage("ubuntu:24.04", false) },
	} {
		b := NewKitBuilder(builderKit(t), "")
		f(b)
		if _, err := b.WriteTo(io.Discard); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// No ESP tree: an empty esp.tar, and the ESP is not "captured".
	b := NewKitBuilder(builderKit(t), "")
	k, err := b.Final()
	if err != nil || k.Filesystems[0].Captured || !k.Filesystems[2].Captured {
		t.Fatalf("%v %+v", err, k.Filesystems)
	}
	var buf bytes.Buffer
	if _, err := b.WriteTo(&buf); err != nil {
		t.Fatal(err)
	}
}

func TestCaptureSizing(t *testing.T) {
	if MainNeed(10*GiB) != 10*GiB+(10*GiB*3+19)/20+2*GiB || MainNeed(0) != 2*GiB {
		t.Fatal(MainNeed(10 * GiB))
	}
	if AdmiralHeadBytes != MiB+200*MiB+1200*MiB+GiB {
		t.Fatal(AdmiralHeadBytes)
	}
	capSize := 10 * GiB
	need := AdmiralHeadBytes + MainNeed(capSize)
	m := func(off int64) *Map {
		return &Map{CaptureUnpackedBytes: capSize, Files: []File{{Name: FileInstaller, Size: 1}, {Name: FileCapture, Size: capSize / 2, Extents: []Extent{{Offset: off + 2*GiB, Length: capSize}}},
			{Name: FileKit, Size: 4096, Extents: []Extent{{Offset: off, Length: 4096}}}}}
	}
	if err := CheckInPlaceCapture(m(alignUp(need, MiB)), AdmiralHeadBytes); err != nil {
		t.Fatal(err)
	}
	err := CheckInPlaceCapture(m(alignUp(need, MiB)-MiB), AdmiralHeadBytes)
	if err == nil || !strings.Contains(err.Error(), "--stage") {
		t.Fatalf("low kit extent accepted: %v", err)
	}
	// --stage: main runs to the end of the target disk.
	staged := m(0)
	staged.StageDiskBytes, staged.TargetBytes = 64*GiB, alignUp(need, MiB)+gptTailBytes
	if err := CheckInPlaceCapture(staged, AdmiralHeadBytes); err != nil || CheckInPlaceCapture(&Map{}, AdmiralHeadBytes) != nil || CheckInPlaceCapture(nil, 0) != nil {
		t.Fatalf("raw stage that fits or no capture refused: %v", err)
	}
	staged.TargetBytes -= MiB
	if err := CheckInPlaceCapture(staged, AdmiralHeadBytes); err == nil || !strings.Contains(err.Error(), "does not fit on the target disk") {
		t.Fatalf("raw stage too small for main accepted: %v", err)
	}
	if CaptureEstimate(100*GiB) != 60*GiB {
		t.Fatal(CaptureEstimate(100 * GiB))
	}
	r := &Report{StagePart: &BlockDev{}, StageDir: DefaultStageDir, StageFree: 100 * GiB, StageSize: 200 * GiB}
	if p := CheckCaptureSpace(r, GiB, 0, 50*GiB); len(p) != 0 {
		t.Fatal(p)
	}
	if p := CheckCaptureSpace(r, GiB, 0, 95*GiB); len(p) != 1 || !strings.Contains(p[0], "0.6 x the used space") {
		t.Fatal(p)
	}
	raw := &Report{StageDisk: &Disk{Path: "/dev/sdb", Bytes: 8 * GiB}}
	if p := CheckCaptureSpace(raw, GiB, 0, 8*GiB); len(p) != 1 {
		t.Fatal(p)
	}
}

// The free-space guard of the in-place capture stops 64 MiB above its
// floor; the preflight counts that margin, so a capture it accepts at its
// own estimate cannot be stopped by the guard first (addendum F3).
func TestCheckCaptureSpaceKeepsGuardMargin(t *testing.T) {
	r := &Report{StagePart: &BlockDev{}, StageDir: DefaultStageDir, StageFree: 100 * GiB, StageSize: 200 * GiB}
	// Free after the capture would be exactly the 5 percent floor plus
	// the margin less 32 MiB.
	est := 100*GiB - 10*GiB - GiB - 2*Block - KitEstimate - 32*MiB
	p := CheckCaptureSpace(r, GiB, 0, est)
	if len(p) != 1 || !strings.Contains(p[0], "--exclude") {
		t.Fatalf("32 MiB inside the guard margin accepted or no --exclude hint: %v", p)
	}
	if p := CheckCaptureSpace(r, GiB, 0, est-32*MiB); len(p) != 0 {
		t.Fatalf("the full margin refused: %v", p)
	}
	if CaptureGuardMargin != 64*MiB {
		t.Fatal(CaptureGuardMargin)
	}
	raw := &Report{StageDisk: &Disk{Path: "/dev/sdb", Bytes: 8 * GiB}}
	if p := CheckCaptureSpace(raw, GiB, 0, 8*GiB); len(p) != 1 || !strings.Contains(p[0], "--exclude") {
		t.Fatal(p)
	}
}
