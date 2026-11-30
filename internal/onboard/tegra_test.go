package onboard_test

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/qdynamicsco/admrl-cli/internal/onboard"
	"github.com/qdynamicsco/admrl-cli/internal/onboard/onboardtest"
)

// Jetson Orin (Tegra234) preflight, design 4.1 / contract 14b, on fake
// sysfs and device-tree roots.

func tegra(t *testing.T) *onboardtest.Machine {
	t.Helper()
	m := standard(t)
	m.MakeTegra()
	return m
}

func TestPreflightTegra(t *testing.T) {
	m := tegra(t)
	r := onboard.Preflight(m.Host(), onboard.Options{BoardID: "acme-orin-nano-8g"})
	if len(r.Problems) != 0 {
		t.Fatalf("problems %v", r.Problems)
	}
	if !r.Tegra || r.ESRTVersion != onboardtest.TegraESRTVersion || r.Host.Board != onboard.BoardTegra234 ||
		r.Host.Arch != "arm64" || r.Host.BoardID != "acme-orin-nano-8g" || r.Handoff != onboard.HandoffKexec {
		t.Fatalf("report tegra=%v esrt=%#x host %+v handoff %s", r.Tegra, r.ESRTVersion, r.Host, r.Handoff)
	}
	// The start request carries board, arch and board_id (contract 14b).
	b, _ := json.Marshal(r.Host)
	var got map[string]any
	_ = json.Unmarshal(b, &got)
	if got["board"] != "nvidia-tegra234" || got["arch"] != "arm64" || got["board_id"] != "acme-orin-nano-8g" {
		t.Fatalf("start body %s", b)
	}
	// The NVIDIA module (always loaded on a Jetson) does not demote kexec (D3).
	m.Write("/sys/module/nvidia/refcnt", "1\n")
	if r := onboard.Preflight(m.Host(), onboard.Options{BoardID: "acme-orin-nano-8g"}); r.Handoff != onboard.HandoffKexec || r.PreferBootNext {
		t.Fatalf("handoff %s prefer=%v", r.Handoff, r.PreferBootNext)
	}
}

func TestPreflightTegraRefusals(t *testing.T) {
	cases := []struct {
		name string
		edit func(m *onboardtest.Machine)
		opt  onboard.Options
		want string
	}{
		{"no --board", nil, onboard.Options{}, "--board is required on a Jetson"},
		{"bad --board", nil, onboard.Options{BoardID: "../x"}, `--board "../x" is not an Admiral board id`},
		{"other arm64", func(m *onboardtest.Machine) {
			m.Write("/proc/device-tree/compatible", "raspberrypi,5-model-b\x00brcm,bcm2712\x00")
		}, onboard.Options{BoardID: "b"}, "this arm64 machine is not a supported Jetson Orin"},
		{"no device tree", func(m *onboardtest.Machine) { m.Remove("/proc/device-tree") }, onboard.Options{BoardID: "b"},
			"needs a Tegra234 board (nvidia,tegra234 in /proc/device-tree/compatible)"},
		{"tegra264", func(m *onboardtest.Machine) {
			m.Write("/proc/device-tree/compatible", "nvidia,p3971-0080\x00nvidia,tegra264\x00")
		}, onboard.Options{BoardID: "b"}, "Jetson Thor (Tegra264) cannot be onboarded yet"},
		{"no ESRT", func(m *onboardtest.Machine) { m.Remove("/sys/firmware/efi/esrt") }, onboard.Options{BoardID: "b"},
			"cannot prove the boot firmware's L4T version: no ESRT entry for the Jetson boot firmware"},
		{"ESRT of another class", func(m *onboardtest.Machine) {
			m.Write("/sys/firmware/efi/esrt/entries/entry0/fw_class", "00000000-0000-0000-0000-000000000001\n")
		}, onboard.Options{BoardID: "b"}, "no ESRT entry for the Jetson boot firmware"},
		{"ESRT unreadable version", func(m *onboardtest.Machine) {
			m.Write("/sys/firmware/efi/esrt/entries/entry0/fw_version", "zz\n")
		}, onboard.Options{BoardID: "b"}, `unreadable fw_version "zz"`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := tegra(t)
			if c.edit != nil {
				c.edit(m)
			}
			r := onboard.Preflight(m.Host(), c.opt)
			wantProblem(t, r, c.want)
			if r.Err() == nil {
				t.Fatal("no error")
			}
		})
	}
}

// x86 is unchanged: no Tegra state, the device tree is not read, and
// --board is refused.
func TestPreflightX86Unchanged(t *testing.T) {
	m := standard(t)
	// A stray device tree on an x86 machine changes nothing.
	m.Write("/proc/device-tree/compatible", "nvidia,tegra234\x00")
	r := onboard.Preflight(m.Host(), onboard.Options{})
	if len(r.Problems) != 0 || r.Tegra || r.ESRTVersion != 0 || r.Host.Board != "x86" || r.Host.BoardID != "" {
		t.Fatalf("problems %v tegra=%v host %+v", r.Problems, r.Tegra, r.Host)
	}
	b, _ := json.Marshal(r.Host)
	if bytes.Contains(b, []byte("board_id")) {
		t.Fatalf("x86 start body has board_id: %s", b)
	}
	// The NVIDIA driver still prefers BootNext on x86.
	m.Write("/sys/module/nvidia/refcnt", "1\n")
	if r := onboard.Preflight(m.Host(), onboard.Options{}); !r.PreferBootNext || r.Handoff != onboard.HandoffBootNext {
		t.Fatalf("x86 nvidia: prefer=%v handoff %s", r.PreferBootNext, r.Handoff)
	}
	wantProblem(t, onboard.Preflight(m.Host(), onboard.Options{BoardID: "b"}), "--board applies to Jetson boards only")
}

func TestTegraChip(t *testing.T) {
	for in, want := range map[string]string{
		"nvidia,p3768-0000+p3767-0005\x00nvidia,p3767-0005\x00nvidia,tegra234\x00": "tegra234",
		"nvidia,tegra264\x00":                         "tegra264",
		"nvidia,tegra2345\x00nvidia,tegra234-foo\x00": "", // exact tokens only
		"":                      "",
		"brcm,bcm2712\x00":      "",
		"nvidia,tegra194\x00":   "",
		" nvidia,tegra234 \x00": "tegra234",
	} {
		if got, err := onboard.TegraChip([]byte(in)); err != nil || got != want {
			t.Errorf("%q: %q %v, want %q", in, got, err, want)
		}
	}
	if _, err := onboard.TegraChip([]byte("nvidia,tegra234\x00nvidia,tegra264\x00")); err == nil {
		t.Error("both chips accepted")
	}
}

func TestL4TVersions(t *testing.T) {
	if s := onboard.L4TString(0x270201); s != "39.2.1" {
		t.Fatal(s)
	}
	for rel, ok := range map[string]bool{"39.2.1": true, "39.2": true, "39.2.9": true, "39.3.0": false, "38.2.1": false, "x": false, "39": false,
		"39.2.1-rc": false, "39.2rc": false, "39.2.": false, " 39.2.1": false, "39.2.1.4": false} {
		if onboard.L4TCompatible(0x270201, rel) != ok {
			t.Errorf("%s: want %v", rel, ok)
		}
	}
	err := onboard.CheckL4T(0x270201, "38.4.0")
	// What was written is the caller's to say (before or after the download).
	if err == nil || !strings.Contains(err.Error(), "L4T 39.2.1") || !strings.Contains(err.Error(), "L4T 38.4.0") ||
		strings.Contains(strings.ToLower(err.Error()), "nothing was changed") {
		t.Fatalf("%v", err)
	}
	if err := onboard.CheckL4T(0x270201, "39.2.0"); err != nil {
		t.Fatal(err)
	}
}

func TestParseAdmiralRelease(t *testing.T) {
	for in, want := range map[string]string{
		"NAME=Admiral\nL4T_VERSION=\"39.2.1\"\n":   "39.2.1",
		"L4T_VERSION='39.2'\n":                     "39.2",
		"  L4T_VERSION=39.2.1  \n":                 "39.2.1",
		"export L4T_VERSION=\"39.2.1\"\n":          "39.2.1",
		"export L4T_VERSION=39.2\n":                "39.2",
		"L4T_VERSION=39.2.1\nL4T_VERSION=39.2.1\n": "39.2.1",
	} {
		if got, err := onboard.ParseAdmiralRelease([]byte(in)); err != nil || got != want {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	for _, in := range []string{"NAME=Admiral\n", "L4T_VERSION=\"\"\n", "L4T_VERSION=thirty\n",
		"L4T_VERSION=39.2.1-rc\n", "L4T_VERSION=\"39.2rc\"\n", "L4T_VERSION=39\n", "L4T_VERSION=\"39.2.1\n",
		"L4T_VERSION='39.2.1\"\n", "L4T_VERSION=39.2.1.0\n", "L4T_VERSION=39.2.1\nL4T_VERSION=38.4.0\n"} {
		if got, err := onboard.ParseAdmiralRelease([]byte(in)); err == nil {
			t.Errorf("%q accepted as %q", in, got)
		}
	}
}

// --board follows the backend's board_id rule exactly (OnboardHost: at
// most 64 of letters, digits, '.', '_', '-'), and is required non-empty.
func TestValidBoardID(t *testing.T) {
	for id, ok := range map[string]bool{
		"acme-orin-nano-8g": true, "c-0123abcd": true, "A.b_c-9": true, ".x": true, "-x": true, "_": true,
		strings.Repeat("a", 64): true, strings.Repeat("a", 65): false, "": false,
		"a b": false, "../x": false, "a/b": false, "ä": false, "a:b": false, "a\n": false,
	} {
		if onboard.ValidBoardID(id) != ok {
			t.Errorf("%q: want %v", id, ok)
		}
	}
	m := tegra(t)
	wantProblem(t, onboard.Preflight(m.Host(), onboard.Options{BoardID: strings.Repeat("a", 65)}),
		"is not an Admiral board id (1 to 64 letters, digits, '.', '_' or '-')")
	if r := onboard.Preflight(m.Host(), onboard.Options{BoardID: strings.Repeat("a", 64)}); len(r.Problems) != 0 {
		t.Fatalf("64 characters refused: %v", r.Problems)
	}
}

// Several ESRT entries of the Jetson class must agree (fail closed);
// equal duplicates are accepted; other classes are ignored.
func TestReadTegraESRTEntries(t *testing.T) {
	entry := func(m *onboardtest.Machine, name, class string, v int) {
		e := "/sys/firmware/efi/esrt/entries/" + name + "/"
		m.Write(e+"fw_class", class+"\n")
		m.Write(e+"fw_version", strconv.Itoa(v)+"\n")
	}
	m := tegra(t)
	entry(m, "entry1", onboard.TegraESRTClass, onboardtest.TegraESRTVersion)
	entry(m, "entry2", "00000000-0000-0000-0000-000000000001", 0x260401)
	if v, err := onboard.ReadTegraESRT(m.Host()); err != nil || v != onboardtest.TegraESRTVersion {
		t.Fatalf("equal duplicate: %#x %v", v, err)
	}
	entry(m, "entry3", strings.ToUpper(onboard.TegraESRTClass), 0x260401)
	_, err := onboard.ReadTegraESRT(m.Host())
	if err == nil || !strings.Contains(err.Error(), "entry0 (L4T 39.2.1) and entry3 (L4T 38.4.1) disagree") {
		t.Fatalf("disagreeing entries: %v", err)
	}
	wantProblem(t, onboard.Preflight(m.Host(), onboard.Options{BoardID: "b"}), "cannot prove the boot firmware's L4T version: the firmware's ESRT entries")
}

// Lockdown on arm64 does not rule out kexec: kexec_file_load is tried and
// BootNext is its fallback (a warning says so). x86 is unchanged: lockdown
// means BootNext, and --handoff kexec is refused.
func TestPreflightLockdownPerArch(t *testing.T) {
	const lock = "none [integrity] confidentiality"
	m := tegra(t)
	m.Write("/sys/kernel/security/lockdown", lock)
	r := onboard.Preflight(m.Host(), onboard.Options{BoardID: "b"})
	if len(r.Problems) != 0 || !r.KexecOK || r.KexecWhy != "" || r.Handoff != onboard.HandoffKexec || !r.BootNextOK {
		t.Fatalf("arm64: problems %v kexec=%v why %q handoff %s", r.Problems, r.KexecOK, r.KexecWhy, r.Handoff)
	}
	if !strings.Contains(strings.Join(r.Warnings, "\n"), "kernel lockdown is active ("+lock+"): kexec is tried first") {
		t.Fatalf("warnings %v", r.Warnings)
	}
	if r := onboard.Preflight(m.Host(), onboard.Options{BoardID: "b", Handoff: onboard.HandoffKexec}); len(r.Problems) != 0 || r.Handoff != onboard.HandoffKexec {
		t.Fatalf("arm64 forced kexec: %v", r.Problems)
	}
	// No BootNext (read-only efivarfs): the warning names no fallback.
	nb := tegra(t)
	nb.Write("/sys/kernel/security/lockdown", lock)
	nb.ClearMounts()
	nb.AddMount(0, 30, "/sys/firmware/efi/efivars", "efivarfs", "efivarfs", true)
	rn := onboard.Preflight(nb.Host(), onboard.Options{BoardID: "b"})
	w := strings.Join(rn.Warnings, "\n")
	if rn.BootNextOK || !strings.Contains(w, "no BootNext fallback (efivarfs is mounted read-only") ||
		!strings.Contains(w, "nothing changed and the capture is dropped") || strings.Contains(w, "BootNext restart is used") {
		t.Fatalf("no-bootnext warning: bootnext=%v %v (problems %v)", rn.BootNextOK, rn.Warnings, rn.Problems)
	}
	x := standard(t)
	x.Write("/sys/kernel/security/lockdown", lock)
	r = onboard.Preflight(x.Host(), onboard.Options{})
	if r.KexecOK || r.KexecWhy != "kernel lockdown is active ("+lock+")" || r.Handoff != onboard.HandoffBootNext || strings.Contains(strings.Join(r.Warnings, "\n"), "lockdown") {
		t.Fatalf("x86: kexec=%v why %q handoff %s warnings %v", r.KexecOK, r.KexecWhy, r.Handoff, r.Warnings)
	}
	wantProblem(t, onboard.Preflight(x.Host(), onboard.Options{Handoff: onboard.HandoffKexec}), "--handoff kexec: kernel lockdown is active")
}

func TestParseDriverManifest(t *testing.T) {
	got, err := onboard.ParseDriverManifest([]byte(`{"libraries":{"libnvrm_gpu.so":"ab","libcuda.so.1.1":"cd","libnvidia-ml.so.1":"ef"}}`))
	if err != nil || strings.Join(got, ",") != "libcuda.so.1.1,libnvidia-ml.so.1,libnvrm_gpu.so" {
		t.Fatalf("%v %v", got, err)
	}
	for _, in := range []string{`{}`, `{"libraries":{}}`, `{"libraries":{"../libnvx.so":"a"}}`, `{"libraries":{"libc.so.6":"a"}}`,
		`{"libraries":{"libnvx":"a"}}`, `not json`} {
		if _, err := onboard.ParseDriverManifest([]byte(in)); err == nil {
			t.Errorf("%s accepted", in)
		}
	}
}

func TestIsTegraDriverLib(t *testing.T) {
	libs := onboard.TegraCaptureLibs([]string{"libnvrm_gpu.so", "libcuda.so.1.1"})
	for p, want := range map[string]bool{
		"/usr/lib/aarch64-linux-gnu/nvidia/libnvrm_gpu.so": true,
		"/usr/lib/aarch64-linux-gnu/libcuda.so.1.1":        true,
		"/lib/libnvrm_gpu.so":                              true,
		"/usr/lib/modules/5.15/libnvrm_gpu.so":             false,
		"/usr/lib/firmware/libnvrm_gpu.so":                 false,
		"/opt/app/libnvrm_gpu.so":                          false,
		"/usr/lib/aarch64-linux-gnu/libnvidia-ml.so.1":     false, // not in the manifest
	} {
		if onboard.IsTegraDriverLib(p, libs) != want {
			t.Errorf("%s: want %v", p, want)
		}
	}
	if onboard.TegraCaptureLibs(nil) != nil {
		t.Fatal("empty manifest is a set")
	}
}

func TestCheckMedia(t *testing.T) {
	x86 := &onboard.Report{}
	if err := onboard.CheckMedia(x86, nil); err != nil {
		t.Fatal("x86 media checked:", err)
	}
	r := &onboard.Report{Tegra: true, ESRTVersion: 0x270201}
	if err := onboard.CheckMedia(r, &onboard.InstallerMedia{L4TRelease: "39.2.1"}); err != nil {
		t.Fatal(err)
	}
	if err := onboard.CheckMedia(r, &onboard.InstallerMedia{}); err == nil || !strings.Contains(err.Error(), "no /etc/admiral-release with L4T_VERSION") {
		t.Fatalf("%v", err)
	}
	if err := onboard.CheckMedia(r, &onboard.InstallerMedia{L4TRelease: "36.4.3"}); err == nil ||
		!strings.Contains(err.Error(), "L4T 39.2.1") || !strings.Contains(err.Error(), "L4T 36.4.3") {
		t.Fatalf("%v", err)
	}
}

// Per-arch cmdline: x86 byte-identical to BaseCmdline + map, Tegra with
// the Tegra consoles.
func TestKernelCmdlineFor(t *testing.T) {
	mb := []byte("map")
	x86 := onboard.KernelCmdlineFor(false, 4096, 3, mb)
	if x86 != onboard.KernelCmdline(4096, 3, mb) ||
		!strings.HasPrefix(x86, "rw quiet loglevel=3 console=tty0 console=ttyS0,115200 rdinit=/init admiral=autoinstaller admrl.onboard=") {
		t.Fatalf("x86 %q", x86)
	}
	tg := onboard.KernelCmdlineFor(true, 4096, 3, mb)
	if tg != "rw quiet loglevel=3 console=ttyTCU0,115200 console=tty1 rdinit=/init admiral=autoinstaller "+onboard.MapArg(4096, 3, mb) ||
		strings.Contains(tg, "ttyS0") {
		t.Fatalf("tegra %q", tg)
	}
}

func TestEstimatedBootBytes(t *testing.T) {
	if onboard.EstimatedBootBytes(onboard.BoardTegra234) != onboard.GiB || onboard.EstimatedBootBytes(onboard.BoardX86Nvidia) != onboard.GiB ||
		onboard.EstimatedBootBytes("x86") != onboard.DefaultBootBytes {
		t.Fatal("slot estimates")
	}
}

func TestGRUBEnv(t *testing.T) {
	b := onboard.GRUBEnv("admrl_onboard_tries=0")
	if len(b) != 1024 || !bytes.HasPrefix(b, []byte("# GRUB Environment Block\nadmrl_onboard_tries=0\n#")) {
		t.Fatalf("%q", b[:64])
	}
}
