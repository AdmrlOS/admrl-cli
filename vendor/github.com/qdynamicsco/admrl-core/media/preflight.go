package media

import (
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
)

// Userspace image tools, checked before assembly: refuse to run with a
// missing or older tool rather than fail the first build. Minimums are what
// the assembly relies on and was tested with (Debian 13 trixie ships each).
//   - e2fsprogs 1.47: debugfs/e2fsck on "image?offset=N" (1.43+), 64-bit and
//     metadata_csum_seed / orphan_file features used by current mkfs.ext4.
//   - btrfs-progs 6.6: mkfs.btrfs --rootdir with -U fsid on a regular file,
//     "btrfs restore" to list and read MAIN without mounting.
//   - mtools 4.0.43: image@@offset drives, mcopy -D s (refuse overwrite).
//   - xorriso 1.5.0: -as mkisofs -append_partition / -appended_part_as_gpt.
//   - util-linux sfdisk 2.38: -J output, -N resize of a regular file.
//   - gzip: only presence (Shipwright's upload compresses in-process; gzip -t
//     is the operator's check of artifacts).
type requiredTool struct {
	pkg, min  string
	versionOf string   // binary whose --version is parsed
	args      []string // version arguments
	re        string   // version capture
	also      []string // other binaries from the same package
}

var requiredTools = []requiredTool{
	{pkg: "e2fsprogs", min: "1.47", versionOf: "debugfs", args: []string{"-V"}, re: `debugfs ([0-9.]+)`, also: []string{"e2fsck"}},
	{pkg: "btrfs-progs", min: "6.6", versionOf: "mkfs.btrfs", args: []string{"--version"}, re: `btrfs-progs v([0-9.]+)`, also: []string{"btrfs"}},
	{pkg: "mtools", min: "4.0.43", versionOf: "mtools", args: []string{"--version"}, re: `mtools\)? ([0-9.]+)`, also: []string{"mdir", "mcopy", "mtype"}},
	{pkg: "xorriso", min: "1.5.0", versionOf: "xorriso", args: []string{"-version"}, re: `xorriso ([0-9.]+)`},
	{pkg: "util-linux sfdisk", min: "2.38", versionOf: "sfdisk", args: []string{"--version"}, re: `util-linux ([0-9.]+)`},
	{pkg: "gzip", min: "1.10", versionOf: "gzip", args: []string{"--version"}, re: `gzip ([0-9.]+)`},
}

// PreflightTools returns "pkg version, ..." or the first missing/old tool.
func PreflightTools() (string, error) {
	var found []string
	for _, t := range requiredTools {
		for _, bin := range append([]string{t.versionOf}, t.also...) {
			if _, err := exec.LookPath(bin); err != nil {
				return "", fmt.Errorf("%s not found on PATH (install %s >= %s)", bin, t.pkg, t.min)
			}
		}
		out, _ := exec.Command(t.versionOf, t.args...).CombinedOutput()
		m := regexp.MustCompile(t.re).FindSubmatch(out)
		if m == nil {
			return "", fmt.Errorf("%s: cannot read version from %q", t.versionOf, strings.TrimSpace(string(out)))
		}
		v := strings.TrimSuffix(string(m[1]), ".")
		if !VersionAtLeast(v, t.min) {
			return "", fmt.Errorf("%s %s is older than the required %s", t.pkg, v, t.min)
		}
		found = append(found, t.pkg+" "+v)
	}
	help, _ := exec.Command("mkfs.btrfs", "--help").CombinedOutput()
	if !strings.Contains(string(help), "--rootdir") {
		return "", fmt.Errorf("mkfs.btrfs lacks --rootdir")
	}
	return strings.Join(found, ", "), nil
}

// VersionAtLeast compares dotted numeric versions; missing parts are zero.
func VersionAtLeast(have, min string) bool {
	h, m := strings.Split(have, "."), strings.Split(min, ".")
	for i := 0; i < len(h) || i < len(m); i++ {
		var a, b int
		if i < len(h) {
			a, _ = strconv.Atoi(h[i])
		}
		if i < len(m) {
			b, _ = strconv.Atoi(m[i])
		}
		if a != b {
			return a > b
		}
	}
	return true
}
