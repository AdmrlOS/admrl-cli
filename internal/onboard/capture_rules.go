package onboard

import (
	"bufio"
	"bytes"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// Capture selection and adjustment rules (design spec 2, contract 6.1):
// which paths are left out, which mounts are walked, and which files the
// capture changes. The walk itself is capture_linux.go.

// PreAdmiralDir holds the originals of every adjusted file inside the
// image, with CHANGES listing the adjustments.
const PreAdmiralDir = "/.pre-admiral"

// preAdmiralChanges is the change list in the image.
const preAdmiralChanges = PreAdmiralDir + "/CHANGES"

// resolvPlaceholder replaces /etc/resolv.conf; the agent writes the host's
// resolver there when the workload starts.
const resolvPlaceholder = "# pre-admiral: Admiral writes the host's resolver here when the workload starts.\n"

// captureMovedFiles are moved aside: a container has no block devices.
var captureMovedFiles = []string{"/etc/fstab", "/etc/crypttab"}

// captureResolvConf is replaced by resolvPlaceholder.
const captureResolvConf = "/etc/resolv.conf"

// maskDir is where the capture masks units (symlinks to /dev/null).
const maskDir = "/etc/systemd/system"

// unitDirs are searched for units to mask.
var unitDirs = []string{"/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system", "/usr/local/lib/systemd/system"}

// maskPatterns are the units masked in the image (path.Match patterns on
// the unit file name). Application runtimes and their sockets (including
// Docker, containerd and snapd) retain their original enablement. ssh stays.
var maskPatterns = []string{
	"systemd-udevd*", "systemd-udev-*", "systemd-modules-load.service",
	"systemd-networkd*", "systemd-network-generator.service", "NetworkManager*",
	"wpa_supplicant*", "netplan*", "dhcpcd*", "systemd-resolved.service",
	"fwupd*",
	"plymouth*", "cloud-init*", "cloud-config.*", "cloud-final.*",
	"*.swap", "systemd-fsck*", "grub*", "initramfs*",
}

// maskTTYPatterns are masked unless --tty gives the workload the console.
var maskTTYPatterns = []string{"getty@.service", "autovt@.service"}

// localFSTypes are walked when mounted under the root; every other
// filesystem type (network, pseudo, fuse, squashfs, overlay) is left out.
var localFSTypes = map[string]bool{
	"ext2": true, "ext3": true, "ext4": true, "xfs": true, "btrfs": true, "vfat": true, "msdos": true,
	"exfat": true, "f2fs": true, "jfs": true, "reiserfs": true, "zfs": true, "bcachefs": true,
	"ntfs": true, "ntfs3": true,
}

// nvidiaLibRoots hold the driver userspace libraries Admiral injects.
var nvidiaLibRoots = []string{"/usr/lib", "/usr/lib64", "/usr/lib32", "/lib", "/lib64", "/lib32"}

// nvidiaBinDirs hold the driver tools (nvidia-smi and friends).
var nvidiaBinDirs = []string{"/usr/bin", "/usr/sbin", "/bin", "/sbin"}

// isNvidiaUserspace reports whether p is NVIDIA driver userspace the
// capture removes (libnvidia*, libcuda* in system library dirs, nvidia-*
// tools in system bin dirs).
func isNvidiaUserspace(p string) bool {
	base := path.Base(p)
	if strings.HasPrefix(base, "nvidia-") {
		d := path.Dir(p)
		for _, b := range nvidiaBinDirs {
			if d == b {
				return true
			}
		}
		return false
	}
	if !strings.HasPrefix(base, "libnvidia") && !strings.HasPrefix(base, "libcuda") {
		return false
	}
	for _, r := range nvidiaLibRoots {
		if pathUnder(path.Dir(p), r) && !pathUnder(p, r+"/modules") && !pathUnder(p, r+"/firmware") {
			return true
		}
	}
	return false
}

// selection is the capture's decision on one path.
type selection int

const (
	selInclude selection = iota // captured with everything below it
	selExclude                  // left out (a directory stays as an empty directory)
	selPartial                  // under a default exclude, but an --include lies below: kept, children decided one by one
)

// captureRules are the exclusions in effect.
type captureRules struct {
	defaults, include, exclude []string
}

func newCaptureRules(opts CaptureOptions) *captureRules {
	clean := func(in []string) []string {
		var out []string
		for _, p := range in {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, path.Clean("/"+p))
			}
		}
		return out
	}
	return &captureRules{defaults: clean(DefaultCaptureExcludes), include: clean(opts.Include), exclude: clean(opts.Exclude)}
}

// decide is DefaultCaptureExcludes minus --include plus --exclude for the
// system path p. The capture's own /.pre-admiral (from an earlier capture)
// and the staging directory (the capture being written, the installer) are
// always left out, --include or not.
func (r *captureRules) decide(p string) selection {
	if pathUnder(p, PreAdmiralDir) || pathUnder(p, DefaultStageDir) {
		return selExclude
	}
	for _, x := range r.exclude {
		if pathUnder(p, x) {
			return selExclude
		}
	}
	for _, d := range r.defaults {
		if !pathUnder(p, d) {
			continue
		}
		partial := false
		for _, in := range r.include {
			if pathUnder(p, in) {
				return selInclude
			}
			if pathUnder(in, p) {
				partial = true
			}
		}
		if partial {
			return selPartial
		}
		return selExclude
	}
	return selInclude
}

// mountEntry is one /proc/self/mountinfo line.
type mountEntry struct {
	MajMin, FSRoot, Point, FSType string
}

func parseMountinfo(b []byte) []mountEntry {
	var out []mountEntry
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		sep := -1
		for i, x := range fs {
			if x == "-" {
				sep = i
				break
			}
		}
		if sep < 6 || sep+1 >= len(fs) {
			continue
		}
		out = append(out, mountEntry{MajMin: fs[2], FSRoot: unescapeMount(fs[3]), Point: unescapeMount(fs[4]), FSType: fs[sep+1]})
	}
	return out
}

// sysPath maps a host path to the captured system's path ("" when it is
// not under root).
func sysPath(root, p string) string {
	root, p = filepath.Clean(root), filepath.Clean(p)
	if root == "/" {
		return p
	}
	if p == root {
		return "/"
	}
	if rel, ok := strings.CutPrefix(p, root+"/"); ok {
		return "/" + rel
	}
	return ""
}

// mountPlan says whether the walk enters one mount point.
type mountPlan struct {
	Walk   bool
	FSType string
}

// planMounts decides every mount below root: local filesystems are walked
// once each; non-local ones, excluded ones and bind mounts of a tree that
// is already walked are not.
func planMounts(entries []mountEntry, root string, rules *captureRules) map[string]mountPlan {
	top := map[string]mountEntry{} // the visible (last) mount at each point
	for _, e := range entries {
		if sp := sysPath(root, e.Point); sp != "" {
			top[sp] = e
		}
	}
	points := make([]string, 0, len(top))
	for p := range top {
		points = append(points, p)
	}
	sort.Slice(points, func(i, j int) bool {
		di, dj := strings.Count(points[i], "/"), strings.Count(points[j], "/")
		if points[i] == "/" || points[j] == "/" {
			return points[i] == "/" && points[j] != "/"
		}
		if di != dj {
			return di < dj
		}
		return points[i] < points[j]
	})
	plan := map[string]mountPlan{}
	var walked []mountEntry
	for _, sp := range points {
		e := top[sp]
		mp := mountPlan{FSType: e.FSType}
		switch {
		case sp == "/":
			mp.Walk = true
		case rules.decide(sp) == selExclude, !localFSTypes[e.FSType]:
		default:
			mp.Walk = true
			for _, n := range walked {
				if n.MajMin == e.MajMin && pathUnder(e.FSRoot, n.FSRoot) {
					mp.Walk = false // a bind mount of a tree already captured
					break
				}
			}
		}
		if mp.Walk {
			walked = append(walked, e)
		}
		plan[sp] = mp
	}
	return plan
}

// WalkedMounts are the visible mounts of the host's mount table that the
// capture walks (planMounts on the system paths), sorted by mount point.
func WalkedMounts(h *Host, opts CaptureOptions) []Mount {
	ms := h.Mounts()
	es := make([]mountEntry, 0, len(ms))
	top := map[string]Mount{}
	for _, m := range ms {
		es = append(es, mountEntry{MajMin: m.MajMin, FSRoot: m.FSRoot, Point: m.Point, FSType: m.FSType})
		top[path.Clean(m.Point)] = m
	}
	var out []Mount
	for p, mp := range planMounts(es, "/", newCaptureRules(opts)) {
		if m, ok := top[p]; ok && mp.Walk {
			out = append(out, m)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Point < out[j].Point })
	return out
}

// parseSwapFiles returns the swap files of /proc/swaps under root.
func parseSwapFiles(b []byte, root string) map[string]bool {
	out := map[string]bool{}
	for i, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if i == 0 || len(f) < 2 || f[1] != "file" {
			continue
		}
		if sp := sysPath(root, unescapeMount(f[0])); sp != "" {
			out[sp] = true
		}
	}
	return out
}

// unitsToMask lists the unit names of the tree at root that maskPatterns
// (and maskTTYPatterns without tty) match, sorted.
func unitsToMask(root string, tty bool) []string {
	pats := maskPatterns
	if !tty {
		pats = append(append([]string(nil), maskPatterns...), maskTTYPatterns...)
	}
	seen := map[string]bool{}
	for _, d := range unitDirs {
		rd, err := resolveInRoot(root, d)
		if err != nil {
			continue
		}
		ents, err := os.ReadDir(filepath.Join(root, rd))
		if err != nil {
			continue
		}
		for _, e := range ents {
			n := e.Name()
			if e.IsDir() || strings.HasSuffix(n, ".d") || strings.HasSuffix(n, ".wants") || strings.HasSuffix(n, ".requires") {
				continue
			}
			for _, p := range pats {
				if ok, _ := path.Match(p, n); ok {
					seen[n] = true
					break
				}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for n := range seen {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}
