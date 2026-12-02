//go:build linux

package onboard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/qdynamicsco/admrl-cli/internal/onboard/sqfstest"
)

// Jetson (arm64) handoff, media read, capture rule and kit facts
// (design 4.1, contract 14b).

// arm64Handoff is newFakeHandoff on arm64: the ISO mount gets the arm64
// media's files (Image, rootfs.cpio, the standalone GRUB and a zstd rootfs
// squashfs holding the given root filesystem files). A squashfs mount
// fails, as on stock JetPack (no zstd).
func arm64Handoff(t *testing.T, r *Report, rootfs map[string]string) (*Handoff, *fakeSys, string) {
	t.Helper()
	root := t.TempDir()
	x, fs := newFakeHandoff(t, root, r)
	x.Host.GOARCH = "arm64"
	img := sqfstest.Image(t, sqfstest.Zstd(), rootfs, nil)
	x.Run = func(_ context.Context, name string, args ...string) error {
		fs.calls = append(fs.calls, name+" "+strings.Join(args, " "))
		if name != "mount" {
			return nil
		}
		if args[1] != "iso9660" {
			return errors.New("mount: wrong fs type, bad option, bad superblock on /dev/loop1")
		}
		return writeISOAssets(args[len(args)-1], map[string]string{"Image": "ARMd\x64kernel", "rootfs.cpio": "070701initrd",
			"EFI/BOOT/BOOTAA64.EFI": "MZgrub", "assets/rootfs.squashfs": sqfsMarker}, img)
	}
	return x, fs, root
}

// arm64 extracts Image (not bzImage) and the loader; x86 still bzImage.
func TestExtractKernelNamePerArch(t *testing.T) {
	x, _, root := arm64Handoff(t, &Report{}, nil)
	b, err := x.Extract(context.Background(), &Staged{InstallerPath: "/var/lib/admrl-onboard/installer.iso", Cmdline: "c"})
	if err != nil {
		t.Fatal(err)
	}
	if b.Kernel != filepath.Join(root, WorkDir, "Image") || b.Loader != filepath.Join(root, WorkDir, "grubaa64.efi") {
		t.Fatalf("%+v", b)
	}
	if k, _ := os.ReadFile(b.Kernel); string(k) != "ARMd\x64kernel" {
		t.Fatalf("kernel %q", k)
	}
	if _, err := os.Stat(filepath.Join(root, WorkDir, "bzImage")); err == nil {
		t.Fatal("bzImage taken on arm64")
	}
	// x86: the kernel is bzImage, there is no loader.
	xr, _ := newFakeHandoff(t, t.TempDir(), &Report{})
	xb, err := xr.Extract(context.Background(), &Staged{InstallerPath: "/var/lib/admrl-onboard/installer.iso"})
	if err != nil || filepath.Base(xb.Kernel) != "bzImage" || xb.Loader != "" {
		t.Fatalf("x86 %+v %v", xb, err)
	}
}

func tegraESPReport(t *testing.T, root string) *Report {
	t.Helper()
	g, _ := ParseGUID(testGUID)
	r := &Report{Tegra: true, EFIVars: "/sys/firmware/efi/efivars", ESP: &ESP{Mount: "/boot/efi", PartNum: 1, StartLBA: 2048, SizeLBA: 131072, GUID: g}}
	if err := os.MkdirAll(filepath.Join(root, r.EFIVars), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, r.EFIVars, "Boot0000-"+EFIGlobalGUID), []byte{7, 0, 0, 0}, 0o644); err != nil {
		t.Fatal(err)
	}
	return r
}

// The arm64 BootNext stages \EFI\admrl-onboard\ (grubaa64.efi, Image,
// rootfs.cpio, onboard.cfg, grubenv) and the entry points at grubaa64.efi.
func TestInstallBootNextArm64(t *testing.T) {
	x, _, root := arm64Handoff(t, &Report{}, nil)
	x.Report = tegraESPReport(t, root)
	const cmdline = "rw quiet loglevel=3 console=ttyTCU0,115200 console=tty1 rdinit=/init admiral=autoinstaller admrl.onboard=1,0,4096,ab"
	b, err := x.Extract(context.Background(), &Staged{InstallerPath: "/var/lib/admrl-onboard/installer.iso", Cmdline: cmdline})
	if err != nil {
		t.Fatal(err)
	}
	e, err := x.InstallBootNext(b)
	if err != nil {
		t.Fatal(err)
	}
	if e.Num != 1 || e.KernelPath != `\EFI\admrl-onboard\grubaa64.efi` {
		t.Fatalf("%+v", e)
	}
	dir := filepath.Join(root, "boot/efi/EFI/admrl-onboard")
	ents, _ := os.ReadDir(dir)
	var names []string
	for _, d := range ents {
		names = append(names, d.Name())
	}
	if strings.Join(names, ",") != "Image,grubaa64.efi,grubenv,onboard.cfg,rootfs.cpio" {
		t.Fatalf("loader dir %v", names)
	}
	cfg, _ := os.ReadFile(filepath.Join(dir, "onboard.cfg"))
	if len(cfg) != 1024 || !bytes.HasPrefix(cfg, []byte("# GRUB Environment Block\n")) || !bytes.Contains(cfg, []byte("\nadmrl_onboard_cmdline="+cmdline+"\n")) {
		t.Fatalf("onboard.cfg %q", cfg)
	}
	env, _ := os.ReadFile(filepath.Join(dir, "grubenv"))
	if len(env) != 1024 || !bytes.Contains(env, []byte("\nadmrl_onboard_tries=0\n")) {
		t.Fatalf("grubenv %q", env[:64])
	}
	if l, _ := os.ReadFile(filepath.Join(dir, "grubaa64.efi")); string(l) != "MZgrub" {
		t.Fatalf("loader %q", l)
	}
	vars := filepath.Join(root, x.Report.EFIVars)
	got, _ := os.ReadFile(filepath.Join(vars, BootVarName(1)))
	g := x.Report.ESP.GUID
	dp := HardDriveNode(1, 2048, 131072, g)
	dp = append(dp, FilePathNode(`\EFI\admrl-onboard\grubaa64.efi`)...)
	dp = append(dp, EndNode()...)
	opt, _ := EncodeLoadOption(LoadOptionActive, BootDescription, dp, nil)
	if !bytes.Equal(got, EFIVarPayload(EFIVarAttrs, opt)) {
		t.Fatalf("Boot0001 % x", got)
	}
	if next, _ := os.ReadFile(filepath.Join(vars, "BootNext-"+EFIGlobalGUID)); !bytes.Equal(next, []byte{7, 0, 0, 0, 1, 0}) {
		t.Fatalf("BootNext % x", next)
	}
}

// A full old ESP refuses the arm64 BootNext before anything is written.
func TestInstallBootNextArm64ESPFull(t *testing.T) {
	x, _, root := arm64Handoff(t, &Report{}, nil)
	x.Report = tegraESPReport(t, root)
	b, err := x.Extract(context.Background(), &Staged{InstallerPath: "/var/lib/admrl-onboard/installer.iso", Cmdline: "c"})
	if err != nil {
		t.Fatal(err)
	}
	x.Host.Statfs = func(string) (int64, int64, int64, error) { return 0x4d44, 100, 64 * MiB, nil }
	if _, err := x.InstallBootNext(b); err == nil || !strings.Contains(err.Error(), "has 100 bytes free") || !strings.Contains(err.Error(), "cannot be started by BootNext") {
		t.Fatalf("full ESP: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "boot/efi/EFI/admrl-onboard")); err == nil {
		t.Fatal("loader dir written on a full ESP")
	}
	ents, _ := os.ReadDir(filepath.Join(root, x.Report.EFIVars))
	if len(ents) != 1 {
		t.Fatalf("efivars written: %v", ents)
	}
	// Media without the loader: BootNext refused, nothing written.
	x.Host.Statfs = func(string) (int64, int64, int64, error) { return 0x4d44, 400 * MiB, 512 * MiB, nil }
	b.Loader = ""
	if _, err := x.InstallBootNext(b); err == nil || !strings.Contains(err.Error(), "EFI/BOOT/BOOTAA64.EFI") {
		t.Fatalf("no loader: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "boot/efi/EFI/admrl-onboard")); err == nil {
		t.Fatal("loader dir written without a loader")
	}
}

// Kexec on arm64 loads Image with the Tegra cmdline.
func TestKexecArm64(t *testing.T) {
	x, fs, _ := arm64Handoff(t, &Report{Tegra: true}, nil)
	st := &Staged{InstallerPath: "/var/lib/admrl-onboard/installer.iso", Cmdline: KernelCmdlineFor(true, 4096, 3, []byte("m"))}
	b, err := x.Extract(context.Background(), st)
	if err != nil {
		t.Fatal(err)
	}
	fs.calls = nil
	_ = x.Kexec(b)
	if strings.Join(fs.calls, ",") != "kexec_file_load,sync,restart" || fs.restart[0] != unix.LINUX_REBOOT_CMD_KEXEC || fs.cmdline != st.Cmdline ||
		!strings.Contains(fs.cmdline, "console=ttyTCU0,115200 console=tty1") {
		t.Fatalf("calls %v cmdline %q", fs.calls, fs.cmdline)
	}
}

// Media reads L4T_VERSION and the driver manifest on arm64; x86 reads
// only the layout (BootBytes unchanged).
func TestMediaTegra(t *testing.T) {
	rootfs := map[string]string{
		"etc/admiral-release":                         "NAME=Admiral\nL4T_VERSION=\"39.2.1\"\n",
		"usr/lib/admrl/nvidia/tegra234/manifest.json": `{"libraries":{"libnvrm_gpu.so":"ab","libcuda.so.1.1":"cd"}}`,
		"etc/admrl/partition-layout.json":             `{"boot_bytes":1073741824}`,
	}
	x, _, _ := arm64Handoff(t, &Report{Tegra: true}, rootfs)
	m, err := x.Media(context.Background(), &Staged{InstallerPath: "/var/lib/admrl-onboard/installer.iso"})
	if err != nil || m.L4TRelease != "39.2.1" || strings.Join(m.DriverLibraries, ",") != "libcuda.so.1.1,libnvrm_gpu.so" || m.BootBytes != GiB {
		t.Fatalf("%+v %v", m, err)
	}
	// No release file and no manifest: empty, no error (the caller refuses).
	x, _, _ = arm64Handoff(t, &Report{Tegra: true}, map[string]string{})
	if m, err := x.Media(context.Background(), &Staged{InstallerPath: "/var/lib/admrl-onboard/installer.iso"}); err != nil || m.L4TRelease != "" || m.DriverLibraries != nil {
		t.Fatalf("%+v %v", m, err)
	}
	// A bad manifest is an error.
	x, _, _ = arm64Handoff(t, &Report{Tegra: true}, map[string]string{"usr/lib/admrl/nvidia/tegra234/manifest.json": `{"libraries":{"../x":"a"}}`})
	if _, err := x.Media(context.Background(), &Staged{InstallerPath: "/var/lib/admrl-onboard/installer.iso"}); err == nil || !strings.Contains(err.Error(), "invalid library name") {
		t.Fatalf("%v", err)
	}
	// x86: the release file is not read even when present.
	xr, _ := layoutHandoff(t, map[string]string{"assets/rootfs.squashfs": sqfsMarker}, `{"boot_bytes":629145600}`, false)
	if m, err := xr.Media(context.Background(), &Staged{InstallerPath: "/var/lib/admrl-onboard/installer.iso"}); err != nil || m.BootBytes != 600*MiB || m.L4TRelease != "" || m.DriverLibraries != nil {
		t.Fatalf("x86 %+v %v", m, err)
	}
}

// The staged files must lie above head + MainNeed on Tegra in place; the
// refusal names the real low file and what to do about it.
func TestCheckTegraStaged(t *testing.T) {
	head := HeadBytes(LargeBootBytes)
	floor := TegraStagedFloor(head, 0)
	if floor != alignUp(head+MainNeed(0), MiB) {
		t.Fatalf("floor %d", floor)
	}
	ok := &Staged{MapOffset: floor + 8*MiB, Map: &Map{Files: []File{{Name: FileInstaller, Extents: []Extent{{Offset: floor, Length: MiB}}}}}}
	if err := CheckTegraStaged(ok, head); err != nil {
		t.Fatal(err)
	}
	low := &Staged{MapOffset: floor + 8*MiB, Map: &Map{Files: []File{{Name: FileInstaller, Extents: []Extent{{Offset: floor + MiB, Length: MiB}, {Offset: head, Length: MiB}}}}}}
	err := CheckTegraStaged(low, head)
	if err == nil || !strings.Contains(err.Error(), "/var/lib/admrl-onboard/installer.iso was written too low") ||
		!strings.Contains(err.Error(), "Delete /var/lib/admrl-onboard/installer.iso and installer.iso.sha256 (a rerun would reuse it in place)") ||
		!strings.Contains(err.Error(), "run a new onboard command from the dashboard (this token is used up)") {
		t.Fatalf("%v", err)
	}
	lowMap := &Staged{MapOffset: 2 * MiB, Map: &Map{Files: []File{{Name: FileInstaller, Extents: []Extent{{Offset: floor, Length: MiB}}}}}}
	if err := CheckTegraStaged(lowMap, head); err == nil || !strings.Contains(err.Error(), "/var/lib/admrl-onboard/onboard.map was written too low") ||
		!strings.Contains(err.Error(), "the map is rewritten on every run") || strings.Contains(err.Error(), "Delete") {
		t.Fatalf("%v", err)
	}
	lowKit := &Staged{MapOffset: floor + 8*MiB, Map: &Map{Files: []File{{Name: FileInstaller, Extents: []Extent{{Offset: floor, Length: MiB}}},
		{Name: FileKit, Extents: []Extent{{Offset: 3 * MiB, Length: MiB}}}}}}
	if err := CheckTegraStaged(lowKit, head); err == nil || !strings.Contains(err.Error(), "/var/lib/admrl-onboard/kit.tar was written too low") ||
		!strings.Contains(err.Error(), "--exclude") {
		t.Fatalf("%v", err)
	}
	// The capture's unpacked size raises the floor.
	capd := &Staged{MapOffset: floor + 8*MiB, Map: &Map{CaptureUnpackedBytes: 10 * GiB, Files: []File{{Name: FileInstaller, Extents: []Extent{{Offset: floor, Length: MiB}}}}}}
	if err := CheckTegraStaged(capd, head); err == nil {
		t.Fatal("capture floor ignored")
	}
	// --stage: not checked.
	stage := &Staged{MapOffset: 0, Map: &Map{StageDiskBytes: 64 * GiB, Files: []File{{Name: FileInstaller, Extents: []Extent{{Offset: MiB, Length: MiB}}}}}}
	if err := CheckTegraStaged(stage, head); err != nil {
		t.Fatal(err)
	}
}

// A failure part-way through the arm64 BootNext staging removes the
// partial \EFI\admrl-onboard\ it wrote (and the Boot#### entry when only
// BootNext failed); nothing is left on the old ESP.
func TestInstallBootNextArm64PartialCleanup(t *testing.T) {
	for _, step := range []string{"copy", "bootnext"} {
		t.Run(step, func(t *testing.T) {
			x, _, root := arm64Handoff(t, &Report{}, nil)
			x.Report = tegraESPReport(t, root)
			b, err := x.Extract(context.Background(), &Staged{InstallerPath: "/var/lib/admrl-onboard/installer.iso", Cmdline: "c"})
			if err != nil {
				t.Fatal(err)
			}
			vars := filepath.Join(root, x.Report.EFIVars)
			switch step {
			case "copy":
				b.Initrd = filepath.Join(root, "gone.cpio") // the third item cannot be copied
				// Stat of a missing source fails the space check before any
				// write; make it exist for the check, then vanish.
				if err := os.WriteFile(b.Initrd, []byte("x"), 0o600); err != nil {
					t.Fatal(err)
				}
				x.Host.Statfs = func(string) (int64, int64, int64, error) {
					_ = os.Remove(b.Initrd)
					return 0x4d44, 400 * MiB, 512 * MiB, nil
				}
			case "bootnext":
				// The Boot#### entry is written, then setting BootNext fails.
				if err := os.MkdirAll(filepath.Join(vars, "BootNext-"+EFIGlobalGUID), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := x.InstallBootNext(b); err == nil {
				t.Fatal("no error")
			}
			if _, err := os.Stat(filepath.Join(root, "boot/efi/EFI/admrl-onboard")); err == nil {
				t.Fatal("partial loader directory left on the ESP")
			}
			if step == "bootnext" {
				if _, err := os.Stat(filepath.Join(vars, BootVarName(1))); err == nil {
					t.Fatal("Boot0001 left without its loader")
				}
			}
		})
	}
}

// The Jetson capture replaces the manifest's driver libraries with links
// to the injected ones (AdjustReplaced, original under /.pre-admiral); a
// driver library not in the manifest and the x86 rule's tools are left.
func TestCaptureTegraDriverLibs(t *testing.T) {
	root := t.TempDir()
	mkTree(t, root, map[string]string{
		"usr/lib/systemd/systemd": "ELF systemd",
		"usr/sbin/init":           "->../lib/systemd/systemd",
		"usr/lib/os-release":      "PRETTY_NAME=\"Jetson Linux\"\n",
		"etc/os-release":          "->../usr/lib/os-release",
		"etc/hostname":            "orin-07\n",
		"usr/lib/aarch64-linux-gnu/nvidia/libnvrm_gpu.so":       "tegra lib",
		"usr/lib/aarch64-linux-gnu/libcuda.so.1.1":              "cuda lib",
		"usr/lib/aarch64-linux-gnu/libcuda.so":                  "->libcuda.so.1.1",
		"usr/lib/aarch64-linux-gnu/nvidia/libnvidia-other.so.1": "not in manifest",
		"usr/bin/nvidia-smi":                                    "nvidia tool",
		"opt/app/libnvrm_gpu.so":                                "vendored copy",
	})
	withProc(t, "22 1 179:2 / "+root+" rw - ext4 /dev/mmcblk0p1 rw\n", "Filename Type Size Used Priority\n")
	kit := testKit(t, "admrl.local/pre-admiral:orin-07-20261105")
	f, err := os.Create(filepath.Join(t.TempDir(), "capture.tar"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := NewLayerWriter().Write(context.Background(), f, kit, CaptureOptions{Root: root, Hostname: "orin-07",
		TegraLibs: []string{"libnvrm_gpu.so", "libcuda.so.1.1", "libcuda.so"}}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(f.Name())
	hdrs, data, _ := layerEntries(t, parseArchive(t, b))
	for p, target := range map[string]string{
		"usr/lib/aarch64-linux-gnu/nvidia/libnvrm_gpu.so": "/run/admrl/nvidia/lib/libnvrm_gpu.so",
		"usr/lib/aarch64-linux-gnu/libcuda.so.1.1":        "/run/admrl/nvidia/lib/libcuda.so.1.1",
		"usr/lib/aarch64-linux-gnu/libcuda.so":            "/run/admrl/nvidia/lib/libcuda.so",
	} {
		if h := hdrs[p]; h.Typeflag != '2' || h.Linkname != target {
			t.Errorf("%s: %+v", p, h)
		}
	}
	if data[".pre-admiral/usr/lib/aarch64-linux-gnu/nvidia/libnvrm_gpu.so"] != "tegra lib" ||
		data[".pre-admiral/usr/lib/aarch64-linux-gnu/libcuda.so.1.1"] != "cuda lib" ||
		hdrs[".pre-admiral/usr/lib/aarch64-linux-gnu/libcuda.so"].Linkname != "libcuda.so.1.1" {
		t.Error("originals not under /.pre-admiral")
	}
	// Left as they are: not in the manifest, the tool, a vendored copy.
	if data["usr/lib/aarch64-linux-gnu/nvidia/libnvidia-other.so.1"] != "not in manifest" || data["usr/bin/nvidia-smi"] != "nvidia tool" ||
		data["opt/app/libnvrm_gpu.so"] != "vendored copy" {
		t.Error("non-manifest files changed")
	}
	adj := map[string]KitAdjustment{}
	for _, a := range kit.Kit().Adjustments {
		adj[a.Path] = a
	}
	for _, p := range []string{"/usr/lib/aarch64-linux-gnu/nvidia/libnvrm_gpu.so", "/usr/lib/aarch64-linux-gnu/libcuda.so.1.1", "/usr/lib/aarch64-linux-gnu/libcuda.so"} {
		if a, ok := adj[p]; !ok || a.Kind != AdjustReplaced || a.Original != "" {
			t.Errorf("%s: %+v", p, a)
		}
	}
	if _, ok := adj["/usr/bin/nvidia-smi"]; ok {
		t.Error("x86 rule ran on the Jetson")
	}
	if !strings.Contains(data[".pre-admiral/CHANGES"], "/usr/lib/aarch64-linux-gnu/nvidia/libnvrm_gpu.so") {
		t.Errorf("CHANGES %q", data[".pre-admiral/CHANGES"])
	}
}

// Kit firmware facts: omitted when nil (the x86 golden round-trips, see
// TestKitGoldenRoundTrip), the admrl-core shape when set, and validated.
func TestKitFirmware(t *testing.T) {
	k := goldenKit(t)
	b, err := EncodeKit(&k)
	if err != nil || bytes.Contains(b, []byte("firmware")) {
		t.Fatalf("x86 kit has firmware: %v", err)
	}
	k.Arch = "arm64"
	k.Firmware = KitFirmwareFor(0x270201)
	b, err = EncodeKit(&k)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(b, []byte("\"firmware\": {\n    \"platform\": \"tegra234\",\n    \"l4tRelease\": \"39.2.1\",\n    \"esrtVersion\": 2556417\n  }")) {
		t.Fatalf("%s", b)
	}
	var back Kit
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&back); err != nil || *back.Firmware != *k.Firmware {
		t.Fatalf("%v %+v", err, back.Firmware)
	}
	if again, _ := EncodeKit(&back); !bytes.Equal(again, b) {
		t.Fatal("tegra kit does not round-trip")
	}
	if err := back.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]func(k *Kit){
		"amd64":    func(k *Kit) { k.Arch = "amd64" },
		"platform": func(k *Kit) { k.Firmware.Platform = "tegra264" },
		"mismatch": func(k *Kit) { k.Firmware.L4TRelease = "36.4.3" },
		"zero":     func(k *Kit) { k.Firmware.ESRTVersion = 0; k.Firmware.L4TRelease = "0.0.0" },
	} {
		c := back
		fw := *back.Firmware
		c.Firmware = &fw
		f(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
