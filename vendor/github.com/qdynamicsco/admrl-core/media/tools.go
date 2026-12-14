package media

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Loop-free image editing: every filesystem is changed in place inside the
// image file with userspace tools, never through mount or a loop device, so
// the assembler runs with all capabilities dropped. Every write is read back
// through a separate tool invocation.

// Partition is a byte range of an image file.
type Partition struct {
	Image        string
	Offset, Size int64
}

// Spec is the e2fsprogs "file?offset=N" device name.
func (p Partition) Spec() string { return fmt.Sprintf("%s?offset=%d", p.Image, p.Offset) }

// Mtools is the mtools "file@@offset" drive name.
func (p Partition) Mtools() string { return fmt.Sprintf("%s@@%d", p.Image, p.Offset) }

// Tool runs a command and returns stdout and stderr; a non-zero exit returns
// stderr in the error. MTOOLS_SKIP_CHECK=1 is always set.
func Tool(ctx context.Context, stdin io.Reader, name string, args ...string) ([]byte, []byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, &stdout, &stderr
	cmd.Env = append(os.Environ(), "MTOOLS_SKIP_CHECK=1")
	err := cmd.Run()
	if err != nil {
		err = fmt.Errorf("%s: %w: %s", name, err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), stderr.Bytes(), err
}

// fsMagic reads the filesystem type at the start of a partition.
func fsMagic(p Partition) (string, error) {
	f, err := os.Open(p.Image)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b := make([]byte, 0x10048)
	if _, err := f.ReadAt(b, p.Offset); err != nil {
		return "", err
	}
	switch {
	case b[0x438] == 0x53 && b[0x439] == 0xef:
		return "ext4", nil
	case string(b[0x10040:0x10048]) == "_BHRfS_M":
		return "btrfs", nil
	case string(b[0x52:0x57]) == "FAT32" || string(b[0x36:0x39]) == "FAT":
		return "vfat", nil
	}
	return "unknown", nil
}

// ---- ext4 (DATA): debugfs -w at the partition offset ----

// ext4Check checks the superblock: the filesystem must be ext2/3/4 and fit the partition.
func ext4Check(p Partition) error {
	if kind, err := fsMagic(p); err != nil || kind != "ext4" {
		return fmt.Errorf("DATA is not ext4 (%s, %v)", kind, err)
	}
	f, err := os.Open(p.Image)
	if err != nil {
		return err
	}
	defer f.Close()
	sb := make([]byte, 1024)
	if _, err := f.ReadAt(sb, p.Offset+1024); err != nil {
		return err
	}
	le32 := func(o int) uint64 {
		return uint64(sb[o]) | uint64(sb[o+1])<<8 | uint64(sb[o+2])<<16 | uint64(sb[o+3])<<24
	}
	blocks := le32(4)
	if le32(0x60)&0x80 != 0 { // INCOMPAT_64BIT: high half of the block count
		blocks |= le32(0x150) << 32
	}
	if bytes := blocks * (1024 << le32(0x18)); bytes > uint64(p.Size) {
		return fmt.Errorf("DATA filesystem (%d bytes) is larger than its partition (%d bytes)", bytes, p.Size)
	}
	return nil
}

// Ext4List returns the root directory of an ext4 partition: name -> i_mode.
func Ext4List(ctx context.Context, p Partition) (map[string]uint32, error) {
	if err := ext4Check(p); err != nil {
		return nil, err
	}
	out, stderr, err := Tool(ctx, nil, "debugfs", "-R", "ls -p /", p.Spec())
	if err != nil {
		return nil, err
	}
	if msg := DebugfsErrors(stderr); msg != "" {
		return nil, fmt.Errorf("debugfs ls: %s", msg)
	}
	entries := map[string]uint32{}
	for _, line := range strings.Split(string(out), "\n") {
		// /inode/mode/uid/gid/name/size/
		f := strings.Split(line, "/")
		if len(f) < 7 || f[5] == "." || f[5] == ".." {
			continue
		}
		mode, err := strconv.ParseUint(f[2], 8, 32)
		if err != nil {
			return nil, fmt.Errorf("debugfs ls: bad mode in %q", line)
		}
		entries[f[5]] = uint32(mode)
	}
	return entries, nil
}

// DebugfsErrors returns the error lines of debugfs stderr. debugfs exits 0 even
// when a request fails, so its stderr is the only signal; the banner is ignored.
func DebugfsErrors(stderr []byte) string {
	var bad []string
	for _, line := range strings.Split(strings.TrimSpace(string(stderr)), "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "debugfs ") {
			bad = append(bad, line)
		}
	}
	return strings.Join(bad, "; ")
}

// Ext4Read returns one file (path relative to the root), at most limit bytes.
func Ext4Read(ctx context.Context, p Partition, name string, limit int64) ([]byte, error) {
	out, stderr, err := Tool(ctx, nil, "debugfs", "-R", "cat /"+name, p.Spec())
	if err != nil {
		return nil, err
	}
	if msg := DebugfsErrors(stderr); msg != "" {
		return nil, fmt.Errorf("debugfs cat %s: %s", name, msg)
	}
	if int64(len(out)) > limit {
		return nil, fmt.Errorf("%s larger than %d bytes", name, limit)
	}
	return out, nil
}

var ext4Name = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,255}$`)

// Ext4WriteDir writes every regular file of dir into the root of the ext4
// partition with the file's permission bits, owner 0:0, replacing an existing
// regular file of the same name, and removes the names in remove. It then
// requires a clean e2fsck and an exact readback of every written file.
func Ext4WriteDir(ctx context.Context, p Partition, dir string, remove []string) error {
	entries, err := Ext4List(ctx, p)
	if err != nil {
		return err
	}
	files, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var cmds strings.Builder
	for _, name := range remove {
		if !ext4Name.MatchString(name) {
			return fmt.Errorf("unsafe DATA name %q", name)
		}
		if mode, ok := entries[name]; ok {
			if mode&0170000 != 0100000 {
				return fmt.Errorf("DATA %s is not a regular file", name)
			}
			fmt.Fprintf(&cmds, "rm /%s\n", name)
		}
	}
	want := map[string][]byte{}
	for _, e := range files {
		name := e.Name()
		info, err := e.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() || !ext4Name.MatchString(name) {
			return fmt.Errorf("unsafe staged file %q", name)
		}
		if mode, ok := entries[name]; ok {
			if mode&0170000 != 0100000 {
				return fmt.Errorf("DATA %s exists and is not a regular file", name)
			}
			// write never overwrites: remove first, as os.WriteFile replaced it.
			fmt.Fprintf(&cmds, "rm /%s\n", name)
		}
		src := filepath.Join(dir, name)
		if strings.ContainsAny(src, " \t\n\"") {
			return fmt.Errorf("unsafe staging path %q", src)
		}
		fmt.Fprintf(&cmds, "write %s %s\nsif /%s mode 0%o\nsif /%s uid 0\nsif /%s gid 0\n", src, name, name, 0100000|uint32(info.Mode().Perm()), name, name)
		if want[name], err = os.ReadFile(src); err != nil {
			return err
		}
	}
	if cmds.Len() == 0 {
		return nil
	}
	_, stderr, err := Tool(ctx, strings.NewReader(cmds.String()), "debugfs", "-w", "-f", "-", p.Spec())
	if err != nil {
		return err
	}
	if msg := DebugfsErrors(stderr); msg != "" {
		return fmt.Errorf("debugfs write: %s", msg)
	}
	if _, _, err := Tool(ctx, nil, "e2fsck", "-fn", p.Spec()); err != nil {
		return fmt.Errorf("DATA not clean after write: %w", err)
	}
	after, err := Ext4List(ctx, p)
	if err != nil {
		return err
	}
	for _, name := range remove {
		if _, ok := after[name]; ok && want[name] == nil {
			return fmt.Errorf("DATA %s still present", name)
		}
	}
	for _, e := range files {
		name := e.Name()
		info, _ := e.Info()
		if after[name] != 0100000|uint32(info.Mode().Perm()) {
			return fmt.Errorf("DATA %s mode %o after write", name, after[name])
		}
		got, err := Ext4Read(ctx, p, name, int64(len(want[name])))
		if err != nil {
			return err
		}
		if !bytes.Equal(got, want[name]) {
			return fmt.Errorf("DATA %s readback mismatch", name)
		}
	}
	return nil
}

// ---- FAT (boot A/B slots, ESP): mtools with image@@offset ----

// FATSlot is a FAT partition edited with mtools. Scratch holds the staged
// copy of each file: mcopy from stdin exits 0 on a full disk and leaves a
// truncated file, mcopy from a file exits 1.
type FATSlot struct {
	P       Partition
	Scratch string
}

// Entries lists every path in the slot, recursively (directories end in "/").
func (s FATSlot) Entries(ctx context.Context) ([]string, error) {
	if kind, err := fsMagic(s.P); err != nil || kind != "vfat" {
		return nil, fmt.Errorf("boot slot is not FAT (%s, %v)", kind, err)
	}
	out, _, err := Tool(ctx, nil, "mdir", "-/", "-a", "-b", "-i", s.P.Mtools(), "::/")
	if err != nil {
		return nil, err
	}
	var names []string
	for _, line := range strings.Split(string(out), "\n") {
		if line = strings.TrimPrefix(strings.TrimSpace(line), "::/"); line != "" {
			names = append(names, line)
		}
	}
	return names, nil
}

// Create writes a new root file; an existing name is an error, never overwritten.
func (s FATSlot) Create(ctx context.Context, name string, data []byte) error {
	f, err := os.CreateTemp(s.Scratch, "slot-file-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if _, _, err := Tool(ctx, nil, "mcopy", "-D", "s", "-i", s.P.Mtools(), f.Name(), "::/"+name); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

// Read returns a root file, refusing more than limit bytes.
func (s FATSlot) Read(ctx context.Context, name string, limit int64) ([]byte, error) {
	out, _, err := Tool(ctx, nil, "mtype", "-i", s.P.Mtools(), "::/"+name)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if int64(len(out)) > limit {
		return nil, fmt.Errorf("%s: larger than %d bytes", name, limit)
	}
	return out, nil
}

// ---- btrfs (MAIN): recreate with mkfs.btrfs --rootdir, then grow the partition ----

// CodeBaseMainNotEmpty is the error code of a base MAIN that holds anything
// beyond boot_slot.txt (boot_slot=A) and empty preload/ or images/.
const CodeBaseMainNotEmpty = "base_main_not_empty"

// btrfsIdentity returns the fsid and label of a btrfs partition.
func btrfsIdentity(p Partition) (fsid, label string, err error) {
	if kind, err := fsMagic(p); err != nil || kind != "btrfs" {
		return "", "", fmt.Errorf("MAIN is not btrfs (%s, %v)", kind, err)
	}
	f, err := os.Open(p.Image)
	if err != nil {
		return "", "", err
	}
	defer f.Close()
	sb := make([]byte, 4096)
	if _, err := f.ReadAt(sb, p.Offset+0x10000); err != nil {
		return "", "", err
	}
	u := sb[0x20:0x30]
	fsid = fmt.Sprintf("%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
	label = string(bytes.TrimRight(sb[0x12b:0x12b+256], "\x00"))
	return fsid, label, nil
}

// btrfsEntries lists every path of a btrfs filesystem image (dry-run restore,
// no privileges). Paths are relative, directories included.
func btrfsEntries(ctx context.Context, fsImage string) ([]string, error) {
	out, _, err := Tool(ctx, nil, "btrfs", "restore", "-D", "-v", "-v", fsImage, "/nonexistent-restore-target")
	if err != nil {
		return nil, err
	}
	return btrfsRestoreNames(string(out)), nil
}

// btrfsRestoreNames parses the "Restoring <target>/<path>" lines of a dry-run
// restore. btrfs-progs 7 prints "<target>//<path>"; 6.x prints one slash.
func btrfsRestoreNames(out string) []string {
	var names []string
	for _, line := range strings.Split(out, "\n") {
		if rest, ok := strings.CutPrefix(line, "Restoring /nonexistent-restore-target/"); ok {
			names = append(names, strings.TrimPrefix(rest, "/"))
		}
	}
	sort.Strings(names)
	return names
}

// copyRange copies n bytes between files at the given offsets.
func copyRange(dst *os.File, dstOff int64, src *os.File, srcOff, n int64) error {
	w := io.NewOffsetWriter(dst, dstOff)
	_, err := io.Copy(w, io.NewSectionReader(src, srcOff, n))
	return err
}

// rangeSum hashes n bytes of a file at off.
func rangeSum(path string, off, n int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, io.NewSectionReader(f, off, n)); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}

// writeMain replaces the MAIN btrfs (the last partition, number num) with a
// fresh filesystem holding preload/<name> for every entry of files and a
// hard link or copy of every tar in preload/. The base MAIN must be empty by
// the agent's rule (only boot_slot.txt = "boot_slot=A\n" and empty preload/ or
// images/); its fsid and label are kept. MAIN grows to max(base, sum of the
// tars + 200 MiB); without tars it keeps its size.
func writeMain(ctx context.Context, img string, num int, files map[string][]byte, tars []string, scratch string) error {
	sf, err := ReadTable(ctx, img)
	if err != nil {
		return err
	}
	parts := sf.PartitionTable.Partitions
	if num != len(parts) {
		return errors.New("MAIN must be the last partition")
	}
	sector := sf.SectorSize()
	m := parts[num-1]
	base := Partition{Image: img, Offset: m.Start * sector, Size: m.Size * sector}
	fsid, label, err := btrfsIdentity(base)
	if err != nil {
		return err
	}
	work, err := os.MkdirTemp(scratch, "main-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	// The base MAIN is read through an extracted copy (it is small: 256 MiB).
	baseFS := filepath.Join(work, "base.btrfs")
	in, err := os.Open(img)
	if err != nil {
		return err
	}
	defer in.Close()
	bf, err := os.Create(baseFS)
	if err != nil {
		return err
	}
	err = errors.Join(copyRange(bf, 0, in, base.Offset, base.Size), bf.Close())
	if err != nil {
		return err
	}
	names, err := btrfsEntries(ctx, baseFS)
	if err != nil {
		return err
	}
	root := filepath.Join(work, "root")
	if err := os.MkdirAll(filepath.Join(root, "preload"), 0755); err != nil {
		return err
	}
	for _, n := range names {
		switch n {
		case "preload", "images":
			if err := os.MkdirAll(filepath.Join(root, n), 0755); err != nil {
				return err
			}
		case "boot_slot.txt":
			out := filepath.Join(work, "restore")
			if err := os.Mkdir(out, 0700); err != nil {
				return err
			}
			if _, _, err := Tool(ctx, nil, "btrfs", "restore", "--path-regex", `^/(|boot_slot\.txt)$`, baseFS, out); err != nil {
				return err
			}
			hint, err := os.ReadFile(filepath.Join(out, "boot_slot.txt"))
			if err != nil || string(hint) != "boot_slot=A\n" {
				return Coded(CodeBaseMainNotEmpty, errors.New("base MAIN boot_slot.txt is not boot_slot=A"))
			}
			if err := os.WriteFile(filepath.Join(root, n), hint, 0644); err != nil {
				return err
			}
		default:
			return Coded(CodeBaseMainNotEmpty, fmt.Errorf("base MAIN holds %s; refusing to drop it", n))
		}
	}
	os.Remove(baseFS)
	for name, data := range files {
		if !safeFileName(name) {
			return fmt.Errorf("unsafe preload name %q", name)
		}
		if err := os.WriteFile(filepath.Join(root, "preload", name), data, 0644); err != nil {
			return err
		}
	}
	size := base.Size
	if len(tars) > 0 {
		var total int64
		for _, tar := range tars {
			info, err := os.Stat(tar)
			if err != nil {
				return err
			}
			total += info.Size()
			dst := filepath.Join(root, "preload", filepath.Base(tar))
			if _, err := os.Lstat(dst); err == nil {
				return fmt.Errorf("preload %s named twice", filepath.Base(tar))
			}
			if err := linkOrCopy(ctx, tar, dst); err != nil {
				return err
			}
		}
		if need := total + 200<<20; need > size {
			size = need
		}
	}
	size = (size + 1<<20 - 1) &^ (1<<20 - 1)
	fs := filepath.Join(work, "main.btrfs")
	if err := os.WriteFile(fs, nil, 0600); err != nil {
		return err
	}
	if err := os.Truncate(fs, size); err != nil {
		return err
	}
	if _, _, err := Tool(ctx, nil, "mkfs.btrfs", "-q", "-f", "-L", label, "-U", fsid, "-m", "dup", "--rootdir", root, fs); err != nil {
		return err
	}
	if _, _, err := Tool(ctx, nil, "btrfs", "check", "--readonly", fs); err != nil {
		return fmt.Errorf("new MAIN not clean: %w", err)
	}
	if err := os.RemoveAll(root); err != nil {
		return err
	}
	// Grow the image and the partition (keeps the start, moves the backup GPT).
	if size > base.Size {
		if err := os.Truncate(img, base.Offset+size+34*sector); err != nil {
			return err
		}
		if _, _, err := Tool(ctx, strings.NewReader(fmt.Sprintf(", %d\n", size/sector)), "sfdisk", "-q", "--no-reread", "--no-tell-kernel", "-N", strconv.Itoa(num), img); err != nil {
			return err
		}
		if _, _, err := Tool(ctx, nil, "sfdisk", "-V", img); err != nil {
			return err
		}
	}
	out, err := os.OpenFile(img, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	src, err := os.Open(fs)
	if err != nil {
		out.Close()
		return err
	}
	err = copyRange(out, base.Offset, src, 0, size)
	err = errors.Join(err, src.Close(), out.Close())
	if err != nil {
		return err
	}
	// Readback: the partition now holds exactly the checked filesystem.
	want, err := rangeSum(fs, 0, size)
	if err != nil {
		return err
	}
	if got, err := rangeSum(img, base.Offset, size); err != nil || !bytes.Equal(got, want) {
		return fmt.Errorf("MAIN readback mismatch (%v)", err)
	}
	after, err := ReadTable(ctx, img)
	if err != nil {
		return err
	}
	if p := after.PartitionTable.Partitions[num-1]; p.Start != m.Start || p.Size*sector < size {
		return fmt.Errorf("MAIN partition is %d+%d after grow", p.Start, p.Size)
	}
	if got, gotLabel, err := btrfsIdentity(base); err != nil || got != fsid || gotLabel != label {
		return fmt.Errorf("MAIN readback: %s %s %v", got, gotLabel, err)
	}
	return nil
}

// ---- files ----

// contextReader stops a copy when its context ends.
type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r *contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

// CopyFile copies src to dst (created or truncated), stopping when ctx ends.
func CopyFile(ctx context.Context, src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, &contextReader{ctx: ctx, r: in})
	return errors.Join(err, out.Close())
}

// linkOrCopy hard-links src to dst (zero scratch) or copies across filesystems.
func linkOrCopy(ctx context.Context, src, dst string) error {
	if err := os.Link(src, dst); err == nil {
		return nil
	}
	return CopyFile(ctx, src, dst)
}

// ---- partition table ----

// Table is `sfdisk -J` output.
type Table struct {
	PartitionTable struct {
		SectorSize int64 `json:"sectorsize"`
		Partitions []struct {
			Start int64  `json:"start"`
			Size  int64  `json:"size"`
			Name  string `json:"name"`
			UUID  string `json:"uuid"`
		} `json:"partitions"`
	} `json:"partitiontable"`
}

// ReadTable reads the partition table of an image file.
func ReadTable(ctx context.Context, img string) (Table, error) {
	var sf Table
	out, _, err := Tool(ctx, nil, "sfdisk", "-J", img)
	if err != nil {
		return sf, fmt.Errorf("sfdisk parse failed: %w", err)
	}
	return sf, json.Unmarshal(out, &sf)
}

// SectorSize is the table's sector size (512 when sfdisk omits it).
func (o Table) SectorSize() int64 {
	if o.PartitionTable.SectorSize == 0 {
		return 512
	}
	return o.PartitionTable.SectorSize
}

// Partition returns partition number n (1-based) of the table as a byte range of img.
func (o Table) Partition(img string, n int) Partition {
	p := o.PartitionTable.Partitions[n-1]
	return Partition{Image: img, Offset: p.Start * o.SectorSize(), Size: p.Size * o.SectorSize()}
}
