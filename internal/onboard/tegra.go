package onboard

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Jetson Orin (Tegra234) onboarding (device-onboard-arm64-design.md, 14b).
// The board family is detected; the board id is the operator's (--board):
// vendor device trees reuse NVIDIA's devkit names, so a board cannot
// identify itself.

// BoardTegra234 is the build route's board of the shared Tegra234 image.
const BoardTegra234 = "nvidia-tegra234"

// PlatformTegra234 is KitFirmware.Platform of a Jetson Orin capture.
const PlatformTegra234 = "tegra234"

// TegraESRTClass is the fw_class of the Jetson boot firmware ESRT entry;
// its fw_version encodes the L4T release as 0xMMmmpp.
const TegraESRTClass = "bf0d4599-20d4-414e-b2c5-3595b1cda402"

// TegraCmdline is the onboard boot cmdline on Tegra: the x86 BaseCmdline
// with the Tegra consoles of the shared grub.cfg (console=ttyTCU0,115200
// console=tty1) instead of tty0 and ttyS0.
const TegraCmdline = "rw quiet loglevel=3 console=ttyTCU0,115200 console=tty1 rdinit=/init admiral=autoinstaller"

// Installer media paths on Tegra (14b, design 3.1).
const (
	// AdmiralReleasePath carries L4T_VERSION in the media's root filesystem.
	AdmiralReleasePath = "/etc/admiral-release"
	// TegraDriverManifest is the Admiral NVIDIA driver payload manifest in
	// the media's root filesystem (admiral-init runpaths.NvidiaPlatform).
	TegraDriverManifest = "/usr/lib/admrl/nvidia/tegra234/manifest.json"
	// TegraDriverLinkDir is where Admiral binds the payload's libraries into
	// a workload (admiral-init runpaths.NvidiaGuest + "/lib"); the capture
	// points the replaced libraries there.
	TegraDriverLinkDir = "/run/admrl/nvidia/lib"
)

// TegraChip identifies the Tegra chip from /proc/device-tree/compatible by
// exact NUL-separated tokens, as admiral-init's nvidia.TegraChip: "tegra234",
// "tegra264" or "" (not a Jetson). Both tokens at once are refused.
func TegraChip(compatible []byte) (string, error) {
	orin, thor := false, false
	for _, t := range bytes.Split(compatible, []byte{0}) {
		t = bytes.TrimSpace(t)
		orin = orin || string(t) == "nvidia,tegra234"
		thor = thor || string(t) == "nvidia,tegra264"
	}
	switch {
	case orin && thor:
		return "", errors.New("the device tree names both nvidia,tegra234 and nvidia,tegra264")
	case thor:
		return "tegra264", nil
	case orin:
		return "tegra234", nil
	}
	return "", nil
}

// tegraChip reads the running device tree's chip.
func (h *Host) tegraChip() (string, error) {
	b, err := os.ReadFile(h.P("/proc/device-tree/compatible")) // #nosec G304 -- fixed procfs path under the host root
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read /proc/device-tree/compatible: %w", err)
	}
	return TegraChip(b)
}

// ReadTegraESRT returns fw_version of the Jetson boot firmware's ESRT entry
// (fw_class TegraESRTClass) under /sys/firmware/efi/esrt/entries. Several
// entries of that class must agree (equal duplicates are fine): firmware
// that reports two versions cannot prove which one boots.
func ReadTegraESRT(h *Host) (uint32, error) {
	dirs, _ := filepath.Glob(h.P("/sys/firmware/efi/esrt/entries/*"))
	sort.Strings(dirs)
	var got uint32
	first := ""
	for _, d := range dirs {
		rel := "/sys/firmware/efi/esrt/entries/" + filepath.Base(d)
		if !strings.EqualFold(h.read(rel+"/fw_class"), TegraESRTClass) {
			continue
		}
		s := h.read(rel + "/fw_version")
		v, err := strconv.ParseUint(s, 0, 32)
		if err != nil || v == 0 {
			return 0, fmt.Errorf("the firmware's ESRT entry %s has an unreadable fw_version %q", filepath.Base(d), s)
		}
		switch {
		case first == "":
			got, first = uint32(v), filepath.Base(d)
		case uint32(v) != got:
			return 0, fmt.Errorf("the firmware's ESRT entries %s (L4T %s) and %s (L4T %s) disagree on the Jetson boot firmware's version",
				first, L4TString(got), filepath.Base(d), L4TString(uint32(v)))
		}
	}
	if first == "" {
		return 0, errors.New("no ESRT entry for the Jetson boot firmware (fw_class " + TegraESRTClass + ") under /sys/firmware/efi/esrt/entries")
	}
	return got, nil
}

// L4TFromESRT decodes an ESRT fw_version (0xMMmmpp): 0x270201 is 39.2.1
// (admrl-core onboard.L4TFromESRT).
func L4TFromESRT(v uint32) (major, minor, patch int) {
	return int(v>>16) & 0xff, int(v>>8) & 0xff, int(v) & 0xff
}

// L4TString formats L4TFromESRT(v) as "major.minor.patch".
func L4TString(v uint32) string {
	a, b, c := L4TFromESRT(v)
	return fmt.Sprintf("%d.%d.%d", a, b, c)
}

// l4tReleaseRe is an L4T release: major.minor or major.minor.patch, digits
// only.
var l4tReleaseRe = regexp.MustCompile(`^([0-9]{1,3})\.([0-9]{1,3})(\.[0-9]{1,3})?$`)

// ValidL4TRelease reports whether rel is "N.N" or "N.N.N" (digits only).
func ValidL4TRelease(rel string) bool { return l4tReleaseRe.MatchString(rel) }

// L4TCompatible reports whether firmware ESRT version v may boot an image
// built for L4T release rel ("39.2.1" or "39.2"): major and minor must
// match (admrl-core onboard.L4TCompatible). Anything but N.N or N.N.N is
// incompatible.
func L4TCompatible(v uint32, rel string) bool {
	m := l4tReleaseRe.FindStringSubmatch(rel)
	if m == nil {
		return false
	}
	a, b, _ := L4TFromESRT(v)
	return m[1] == strconv.Itoa(a) && m[2] == strconv.Itoa(b)
}

// CheckL4T refuses an installer whose L4T release does not match the
// firmware's in major and minor; the message names both. It says nothing
// about what was written: the caller adds that.
func CheckL4T(esrt uint32, rel string) error {
	if L4TCompatible(esrt, rel) {
		return nil
	}
	a, b, _ := L4TFromESRT(esrt)
	return fmt.Errorf("the boot firmware runs L4T %s (ESRT version %#x) but the installer is built for L4T %s: their major and minor versions must match. "+
		"Update the firmware by hand to an L4T %s.x release first, or use an installer built for L4T %d.%d",
		L4TString(esrt), esrt, rel, majorMinor(rel), a, b)
}

func majorMinor(rel string) string {
	f := strings.SplitN(rel, ".", 3)
	if len(f) >= 2 {
		return f[0] + "." + f[1]
	}
	return rel
}

// ParseAdmiralRelease returns L4T_VERSION of an /etc/admiral-release file
// (shell assignments, optionally "export ", the value optionally in one
// pair of quotes). The value must be N.N or N.N.N; two different values
// are refused.
func ParseAdmiralRelease(b []byte) (string, error) {
	sc := bufio.NewScanner(bytes.NewReader(b))
	found := ""
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if e, ok := strings.CutPrefix(l, "export "); ok {
			l = strings.TrimSpace(e)
		}
		v, ok := strings.CutPrefix(l, "L4T_VERSION=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
		}
		if !ValidL4TRelease(v) {
			return "", fmt.Errorf("%s: L4T_VERSION %q is not a release (N.N or N.N.N)", AdmiralReleasePath, v)
		}
		if found != "" && found != v {
			return "", fmt.Errorf("%s sets L4T_VERSION twice (%s and %s)", AdmiralReleasePath, found, v)
		}
		found = v
	}
	if found == "" {
		return "", fmt.Errorf("%s has no L4T_VERSION", AdmiralReleasePath)
	}
	return found, nil
}

// ParseDriverManifest returns the library names of an Admiral NVIDIA driver
// manifest, sorted. Every name must be a plain driver library name, as the
// agent requires.
func ParseDriverManifest(b []byte) ([]string, error) {
	var m struct {
		Libraries map[string]string `json:"libraries"`
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("NVIDIA driver manifest: %w", err)
	}
	var out []string
	for name := range m.Libraries {
		driver := strings.HasPrefix(name, "libnv") || strings.HasPrefix(name, "libcuda")
		if path.Base(name) != name || !driver || !strings.Contains(name, ".so") {
			return nil, fmt.Errorf("NVIDIA driver manifest: invalid library name %q", name)
		}
		out = append(out, name)
	}
	if len(out) == 0 {
		return nil, errors.New("NVIDIA driver manifest lists no libraries")
	}
	sort.Strings(out)
	return out, nil
}

// IsTegraDriverLib reports whether p is one of libs (driver library base
// names) in a system library directory: the capture replaces it with a link
// to the library Admiral injects (design 3.6).
func IsTegraDriverLib(p string, libs map[string]bool) bool {
	if !libs[path.Base(p)] {
		return false
	}
	for _, r := range nvidiaLibRoots {
		if pathUnder(path.Dir(p), r) && !pathUnder(p, r+"/modules") && !pathUnder(p, r+"/firmware") {
			return true
		}
	}
	return false
}

// KitFirmwareFor is the kit's firmware facts for ESRT version esrt.
func KitFirmwareFor(esrt uint32) *KitFirmware {
	return &KitFirmware{Platform: PlatformTegra234, L4TRelease: L4TString(esrt), ESRTVersion: esrt}
}

// boardIDRe is the backend's rule for board_id (OnboardHost: letters,
// digits, '.', '_' and '-', at most 64), required non-empty here.
var boardIDRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// BoardIDRule describes ValidBoardID for refusals.
const BoardIDRule = "1 to 64 letters, digits, '.', '_' or '-'"

// ValidBoardID reports whether s is a board id the backend accepts.
func ValidBoardID(s string) bool { return boardIDRe.MatchString(s) }

// checkTegra is the arm64 gate: only a Jetson Orin (Tegra234) is accepted,
// with --board and a readable ESRT entry for its boot firmware.
func (h *Host) checkTegra(r *Report, o Options) {
	chip, err := h.tegraChip()
	switch {
	case err != nil:
		r.problem("cannot identify this arm64 machine: %v", err)
		return
	case chip == "tegra264":
		r.problem("Jetson Thor (Tegra264) cannot be onboarded yet: this version onboards Jetson Orin (Tegra234) boards only")
		return
	case chip != PlatformTegra234:
		r.problem("this arm64 machine is not a supported Jetson Orin: onboarding on arm64 needs a Tegra234 board (nvidia,tegra234 in /proc/device-tree/compatible)")
		return
	}
	r.Tegra = true
	switch {
	case o.BoardID == "":
		r.problem("--board is required on a Jetson: give the Admiral board id of this board (a board cannot identify itself; the dashboard's Boards page lists the ids)")
	case !ValidBoardID(o.BoardID):
		r.problem("--board %q is not an Admiral board id (%s)", o.BoardID, BoardIDRule)
	}
	v, err := ReadTegraESRT(h)
	if err != nil {
		r.problem("cannot prove the boot firmware's L4T version: %v", err)
		return
	}
	r.ESRTVersion = v
}

// InstallerMedia is what the downloaded installer's root filesystem says:
// its boot slot size (partition-layout.json; 0 = none), and on Tegra its
// L4T release and the driver libraries Admiral injects.
type InstallerMedia struct {
	BootBytes       int64
	L4TRelease      string
	DriverLibraries []string
}

// CheckMedia is the Tegra check after the download: the installer's L4T
// must match the firmware's in major and minor. Nil on x86. The caller
// says what the download left behind.
func CheckMedia(r *Report, m *InstallerMedia) error {
	if !r.Tegra {
		return nil
	}
	if m == nil || m.L4TRelease == "" {
		return fmt.Errorf("the installer has no %s with L4T_VERSION, so it cannot be checked against the boot firmware (L4T %s)", AdmiralReleasePath, L4TString(r.ESRTVersion))
	}
	return CheckL4T(r.ESRTVersion, m.L4TRelease)
}

// TegraLinkTarget is the injected path a replaced driver library points to.
func TegraLinkTarget(name string) string { return TegraDriverLinkDir + "/" + name }

// TegraCaptureLibs is the library set the capture replaces (design 3.6).
func TegraCaptureLibs(names []string) map[string]bool {
	if len(names) == 0 {
		return nil
	}
	out := make(map[string]bool, len(names))
	for _, n := range names {
		out[n] = true
	}
	return out
}

// GRUBEnv is a 1024-byte GRUB environment block with the given lines.
func GRUBEnv(vars ...string) []byte {
	b := []byte("# GRUB Environment Block\n")
	for _, v := range vars {
		b = append(b, v+"\n"...)
	}
	for len(b) < 1024 {
		b = append(b, '#')
	}
	return b
}
