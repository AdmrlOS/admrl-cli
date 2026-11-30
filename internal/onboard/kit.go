package onboard

import (
	"archive/tar"
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

// Restore kit (contract 1.4, 2.2 and addendum B3): kit.json, esp.tar and
// originals/ in one uncompressed tar. The JSON types reimplement admrl-core
// api/onboard (the CLI does not vendor admrl-core) with identical tags;
// testdata/kit.json is a copy of that package's golden fixture and must
// round-trip byte for byte.

// KitVersion is Kit.Version.
const KitVersion = 1

// LocalImageHost is the reserved registry host of the captured image.
const LocalImageHost = "admrl.local"

// Filesystem types a kit records (D4).
const (
	KitFSExt4 = "ext4"
	KitFSXFS  = "xfs"
	KitFSVFAT = "vfat"
	KitFSSwap = "swap"
)

// Adjustment kinds.
const (
	AdjustMoved    = "moved"
	AdjustMasked   = "masked"
	AdjustReplaced = "replaced"
	AdjustRemoved  = "removed"
)

// Kit tar entry names.
const (
	KitJSONName    = "kit.json"
	KitESPName     = "esp.tar"
	KitOriginalDir = "originals"
)

// KitPartition is one GPT entry of the original disk (bytes).
type KitPartition struct {
	Index      int    `json:"index"`
	Start      int64  `json:"start"`
	Size       int64  `json:"size"`
	TypeGUID   string `json:"typeGuid"`
	PartGUID   string `json:"partGuid"`
	Name       string `json:"name,omitempty"`
	Attributes uint64 `json:"attributes,omitempty"`
}

// KitDisk is the original disk and its partition table.
type KitDisk struct {
	Model      string         `json:"model,omitempty"`
	Serial     string         `json:"serial,omitempty"`
	Bytes      int64          `json:"bytes"`
	Table      string         `json:"table"`
	DiskGUID   string         `json:"diskGuid"`
	SectorSize int            `json:"sectorSize"`
	Partitions []KitPartition `json:"partitions"`
}

// KitFilesystem is one filesystem of the original disk. A swap
// partition's UUID is in UUID (addendum B3).
type KitFilesystem struct {
	Partition    int      `json:"partition"`
	Type         string   `json:"type"`
	UUID         string   `json:"uuid,omitempty"`
	Label        string   `json:"label,omitempty"`
	Mount        string   `json:"mount,omitempty"`
	Captured     bool     `json:"captured"`
	Ext4Features []string `json:"ext4Features,omitempty"`
	InodeSize    int      `json:"inodeSize,omitempty"`
	BlockSize    int      `json:"blockSize,omitempty"`
	XFSOptions   []string `json:"xfsOptions,omitempty"`
}

// KitBootEntry is one firmware Boot#### variable (EFI_LOAD_OPTION bytes,
// without the 4-byte efivarfs attributes).
type KitBootEntry struct {
	Num  uint16 `json:"num"`
	Data []byte `json:"data"`
}

// KitAdjustment is one change the capture made to the image.
type KitAdjustment struct {
	Path     string `json:"path"`
	Kind     string `json:"kind"`
	Original string `json:"original,omitempty"`
}

// Kit is kit.json.
type Kit struct {
	Version     int             `json:"version"`
	CaptureID   string          `json:"captureId"`
	Hostname    string          `json:"hostname"`
	OSRelease   string          `json:"osRelease"`
	Arch        string          `json:"arch"`
	Kernel      string          `json:"kernel"`
	CapturedAt  time.Time       `json:"capturedAt"`
	ImageRef    string          `json:"imageRef"`
	Disk        KitDisk         `json:"disk"`
	Filesystems []KitFilesystem `json:"filesystems"`
	ESP         int             `json:"esp,omitempty"`
	BootEntries []KitBootEntry  `json:"bootEntries,omitempty"`
	BootOrder   []uint16        `json:"bootOrder,omitempty"`
	BootCurrent uint16          `json:"bootCurrent,omitempty"`
	Adjustments []KitAdjustment `json:"adjustments,omitempty"`
	Excluded    []string        `json:"excluded,omitempty"`
	Systemd     bool            `json:"systemd"`
	// Firmware is set on Jetson captures only (nil elsewhere, so x86 kits
	// stay byte-identical; admrl-core onboard.Kit.Firmware).
	Firmware *KitFirmware `json:"firmware,omitempty"`
}

// KitFirmware is the boot firmware the captured OS ran on (admrl-core
// onboard.Firmware).
type KitFirmware struct {
	Platform    string `json:"platform"`    // PlatformTegra234
	L4TRelease  string `json:"l4tRelease"`  // "39.2.1", from ESRTVersion
	ESRTVersion uint32 `json:"esrtVersion"` // ESRT fw_version, e.g. 0x270201
}

// EncodeKit is kit.json: two-space indent and a trailing newline.
func EncodeKit(k *Kit) ([]byte, error) {
	b, err := json.MarshalIndent(k, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

var (
	kitCaptureIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	kitGUIDRe      = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
)

// IsLocalImage reports whether ref names an image under LocalImageHost
// (admrl-core onboard.IsLocalImage).
func IsLocalImage(ref string) bool {
	i := strings.IndexByte(ref, '/')
	if i <= 0 {
		return false
	}
	host := ref[:i]
	if j := strings.IndexByte(host, ':'); j >= 0 {
		host = host[:j]
	}
	return strings.EqualFold(host, LocalImageHost)
}

// Validate mirrors admrl-core Kit.Validate, so a kit the agent would
// refuse is refused before anything is staged.
func (k *Kit) Validate() error {
	if k.Version != KitVersion {
		return fmt.Errorf("version: %d not supported (want %d)", k.Version, KitVersion)
	}
	if !kitCaptureIDRe.MatchString(k.CaptureID) {
		return fmt.Errorf("captureId: %q invalid", k.CaptureID)
	}
	if !IsLocalImage(k.ImageRef) {
		return fmt.Errorf("imageRef: %q is not under %s", k.ImageRef, LocalImageHost)
	}
	switch k.Arch {
	case "amd64", "arm64":
	default:
		return fmt.Errorf("arch: %q (amd64 or arm64)", k.Arch)
	}
	d := k.Disk
	if d.Table != "gpt" {
		return fmt.Errorf("disk.table: %q (only gpt)", d.Table)
	}
	if d.SectorSize != 512 && d.SectorSize != 4096 {
		return fmt.Errorf("disk.sectorSize: %d", d.SectorSize)
	}
	if d.Bytes <= 0 || !kitGUIDRe.MatchString(d.DiskGUID) {
		return errors.New("disk: bytes and diskGuid are required")
	}
	byIndex := map[int]bool{}
	var prevEnd int64
	for i, p := range d.Partitions {
		if p.Index < 1 || p.Index > 128 {
			return fmt.Errorf("disk.partitions[%d]: index %d", i, p.Index)
		}
		if byIndex[p.Index] {
			return fmt.Errorf("disk.partitions[%d]: index %d twice", i, p.Index)
		}
		ss := int64(d.SectorSize)
		if p.Start <= 0 || p.Size <= 0 || p.Start%ss != 0 || p.Size%ss != 0 {
			return fmt.Errorf("disk.partitions[%d]: start/size must be positive sector multiples", i)
		}
		if p.Start < prevEnd || p.Start+p.Size > d.Bytes {
			return fmt.Errorf("disk.partitions[%d]: overlaps or exceeds the disk (partitions must be sorted by start)", i)
		}
		if !kitGUIDRe.MatchString(p.TypeGUID) || !kitGUIDRe.MatchString(p.PartGUID) {
			return fmt.Errorf("disk.partitions[%d]: typeGuid and partGuid must be GUIDs", i)
		}
		prevEnd = p.Start + p.Size
		byIndex[p.Index] = true
	}
	seen := map[int]bool{}
	for i, f := range k.Filesystems {
		if !byIndex[f.Partition] {
			return fmt.Errorf("filesystems[%d]: partition %d not in the table", i, f.Partition)
		}
		if seen[f.Partition] {
			return fmt.Errorf("filesystems[%d]: partition %d twice", i, f.Partition)
		}
		seen[f.Partition] = true
		switch f.Type {
		case KitFSExt4, KitFSXFS, KitFSVFAT, KitFSSwap:
		default:
			return fmt.Errorf("filesystems[%d]: type %q not supported", i, f.Type)
		}
		if f.Mount != "" && !strings.HasPrefix(f.Mount, "/") {
			return fmt.Errorf("filesystems[%d]: mount %q must be absolute", i, f.Mount)
		}
	}
	if k.ESP != 0 && !byIndex[k.ESP] {
		return fmt.Errorf("esp: partition %d not in the table", k.ESP)
	}
	if f := k.Firmware; f != nil {
		if f.Platform != PlatformTegra234 || k.Arch != "arm64" {
			return fmt.Errorf("firmware: platform %q on %s not supported", f.Platform, k.Arch)
		}
		if f.ESRTVersion == 0 || f.L4TRelease != L4TString(f.ESRTVersion) {
			return fmt.Errorf("firmware: l4tRelease %q does not match esrtVersion %#x", f.L4TRelease, f.ESRTVersion)
		}
	}
	for i, a := range k.Adjustments {
		switch a.Kind {
		case AdjustMoved, AdjustMasked, AdjustReplaced, AdjustRemoved:
		default:
			return fmt.Errorf("adjustments[%d]: kind %q", i, a.Kind)
		}
		if !strings.HasPrefix(a.Path, "/") {
			return fmt.Errorf("adjustments[%d]: path must be absolute", i)
		}
		if a.Original != "" && (strings.HasPrefix(a.Original, "/") || strings.Contains(a.Original, "..") || !strings.HasPrefix(a.Original, KitOriginalDir+"/")) {
			return fmt.Errorf("adjustments[%d]: original %q must be under originals/", i, a.Original)
		}
	}
	return nil
}

// ---- builder ----

// MaxKitOriginals bounds the bytes of original copies held for the kit
// (fstab, crypttab, resolv.conf and similar small files).
const MaxKitOriginals = 64 * MiB

// Original is the saved copy of an adjusted file, for AddOriginal.
type Original struct {
	Mode    fs.FileMode // permission bits; 0 = 0644
	UID     int
	GID     int
	ModTime time.Time
	Data    []byte // regular file content
	Link    string // symlink target; set for a symlink (Data ignored)
}

type kitOriginal struct {
	name string // originals/<abs path without leading slash>
	o    Original
}

// KitBuilder assembles the kit file. The capture's layer writer calls
// AddAdjustment / AddOriginal for each file it changes and AddExcluded for
// each path it leaves out; WriteTo writes the tar. Safe for concurrent use.
type KitBuilder struct {
	mu        sync.Mutex
	kit       Kit
	espDir    string // mounted ESP tree ("" = an empty esp.tar)
	originals []kitOriginal
	origBytes int64
	include   []string
	err       error
}

// NewKitBuilder starts from the collected facts (CollectKit).
func NewKitBuilder(k Kit, espDir string) *KitBuilder {
	return &KitBuilder{kit: k, espDir: espDir}
}

// Kit returns a copy of the kit as it stands.
func (b *KitBuilder) Kit() Kit {
	b.mu.Lock()
	defer b.mu.Unlock()
	k := b.kit
	k.Adjustments = append([]KitAdjustment(nil), b.kit.Adjustments...)
	k.Excluded = append([]string(nil), b.kit.Excluded...)
	return k
}

// SetImage records the captured image and whether it boots systemd.
func (b *KitBuilder) SetImage(ref string, systemd bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.kit.ImageRef, b.kit.Systemd = ref, systemd
}

// SetInclude records the --include paths (re-included default excludes),
// used to decide which filesystems were captured.
func (b *KitBuilder) SetInclude(paths []string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.include = append([]string(nil), paths...)
}

// AddAdjustment records one change to the captured tree. original is the
// file's content before the change (nil: nothing to keep, e.g. a masked
// unit); it is stored as a 0644 root-owned file under originals/<path>.
func (b *KitBuilder) AddAdjustment(path, kind string, original []byte) {
	var o *Original
	if original != nil {
		o = &Original{Mode: 0o644, Data: original}
	}
	b.AddOriginal(path, kind, o)
}

// AddOriginal is AddAdjustment with the original's metadata, or a symlink
// (o.Link). o nil keeps no original.
func (b *KitBuilder) AddOriginal(p, kind string, o *Original) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.err != nil {
		return
	}
	clean := path.Clean("/" + strings.TrimPrefix(p, "/"))
	if !strings.HasPrefix(p, "/") || clean != p || p == "/" {
		b.err = fmt.Errorf("kit: adjustment path %q must be a clean absolute path", p)
		return
	}
	switch kind {
	case AdjustMoved, AdjustMasked, AdjustReplaced, AdjustRemoved:
	default:
		b.err = fmt.Errorf("kit: adjustment %s: kind %q", p, kind)
		return
	}
	a := KitAdjustment{Path: p, Kind: kind}
	if o != nil {
		name := KitOriginalDir + p
		for _, x := range b.originals {
			if x.name == name {
				b.err = fmt.Errorf("kit: the original of %s is recorded twice", p)
				return
			}
		}
		b.origBytes += int64(len(o.Data))
		if b.origBytes > MaxKitOriginals {
			b.err = fmt.Errorf("kit: original copies exceed %s; keep large removed files out of the kit", HumanBytes(MaxKitOriginals))
			return
		}
		b.originals = append(b.originals, kitOriginal{name: name, o: *o})
		a.Original = name
	}
	b.kit.Adjustments = append(b.kit.Adjustments, a)
}

// AddExcluded records a path left out of the capture by request.
func (b *KitBuilder) AddExcluded(p string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, x := range b.kit.Excluded {
		if x == p {
			return
		}
	}
	b.kit.Excluded = append(b.kit.Excluded, p)
}

// pathUnder reports whether p is root or below it.
func pathUnder(p, root string) bool {
	return p == root || root == "/" || strings.HasPrefix(p, strings.TrimSuffix(root, "/")+"/")
}

// mountCaptured reports whether the filesystem mounted at mount is in the
// image: not excluded by request, and not under a default exclude unless
// re-included.
func mountCaptured(mount string, include, exclude []string) bool {
	if mount == "" || mount == "/boot/efi" || pathUnder(mount, DefaultStageDir) || pathUnder(mount, PreAdmiralDir) {
		return false
	}
	for _, x := range exclude {
		if pathUnder(mount, x) {
			return false
		}
	}
	for _, x := range DefaultCaptureExcludes {
		if pathUnder(mount, x) {
			for _, in := range include {
				if pathUnder(mount, in) {
					return true
				}
			}
			return false
		}
	}
	return true
}

// Final returns the kit as WriteTo writes it: captured flags settled and
// validated.
func (b *KitBuilder) Final() (*Kit, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.err != nil {
		return nil, b.err
	}
	k := b.kit
	k.Filesystems = append([]KitFilesystem(nil), b.kit.Filesystems...)
	for i := range k.Filesystems {
		f := &k.Filesystems[i]
		switch {
		case k.ESP != 0 && f.Partition == k.ESP:
			f.Captured = b.espDir != ""
		case f.Type == KitFSSwap:
			f.Captured = false
		default:
			f.Captured = mountCaptured(f.Mount, b.include, k.Excluded)
		}
	}
	if err := k.Validate(); err != nil {
		return nil, fmt.Errorf("kit: %w", err)
	}
	return &k, nil
}

// WriteTo writes the kit tar: kit.json, esp.tar, then the originals in
// path order with their parent directories.
func (b *KitBuilder) WriteTo(w io.Writer) (int64, error) {
	k, err := b.Final()
	if err != nil {
		return 0, err
	}
	js, err := EncodeKit(k)
	if err != nil {
		return 0, err
	}
	cw := &countWriter{w: w}
	tw := tar.NewWriter(cw)
	mt := k.CapturedAt
	if err := tarFile(tw, KitJSONName, 0o644, mt, js); err != nil {
		return cw.n, err
	}
	espSize, err := espTarSize(b.espDir)
	if err != nil {
		return cw.n, err
	}
	if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: KitESPName, Mode: 0o600, Size: espSize, ModTime: mt, Format: tar.FormatPAX}); err != nil {
		return cw.n, err
	}
	n, err := WriteESPTar(tw, b.espDir)
	if err != nil {
		return cw.n, fmt.Errorf("esp.tar: %w", err)
	}
	if n != espSize {
		return cw.n, fmt.Errorf("esp.tar: the ESP changed while it was read (%d then %d bytes); try again", espSize, n)
	}
	b.mu.Lock()
	origs := append([]kitOriginal(nil), b.originals...)
	b.mu.Unlock()
	sort.Slice(origs, func(i, j int) bool { return origs[i].name < origs[j].name })
	dirs := map[string]bool{}
	for _, o := range origs {
		parts := strings.Split(path.Dir(o.name), "/")
		for i := range parts {
			d := strings.Join(parts[:i+1], "/")
			if dirs[d] {
				continue
			}
			dirs[d] = true
			if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: d + "/", Mode: 0o755, ModTime: mt, Format: tar.FormatPAX}); err != nil {
				return cw.n, err
			}
		}
		mode := int64(o.o.Mode.Perm())
		if mode == 0 {
			mode = 0o644
		}
		omt := o.o.ModTime
		if omt.IsZero() {
			omt = mt
		}
		h := &tar.Header{Name: o.name, Mode: mode, Uid: o.o.UID, Gid: o.o.GID, ModTime: omt, Format: tar.FormatPAX}
		if o.o.Link != "" {
			h.Typeflag, h.Linkname = tar.TypeSymlink, o.o.Link
			if err := tw.WriteHeader(h); err != nil {
				return cw.n, err
			}
			continue
		}
		h.Typeflag, h.Size = tar.TypeReg, int64(len(o.o.Data))
		if err := tw.WriteHeader(h); err != nil {
			return cw.n, err
		}
		if _, err := tw.Write(o.o.Data); err != nil {
			return cw.n, err
		}
	}
	if err := tw.Close(); err != nil {
		return cw.n, err
	}
	return cw.n, nil
}

func tarFile(tw *tar.Writer, name string, mode int64, mt time.Time, data []byte) error {
	if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: mode, Size: int64(len(data)), ModTime: mt, Format: tar.FormatPAX}); err != nil {
		return err
	}
	_, err := tw.Write(data)
	return err
}

type countWriter struct {
	w io.Writer
	n int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

func espTarSize(dir string) (int64, error) {
	return WriteESPTar(io.Discard, dir)
}

// WriteESPTar writes the tree at dir (the mounted ESP) as a tar with modes
// and mtimes, paths relative to the ESP root, in lexical order. Only
// directories and regular files are kept (vfat has nothing else). dir ""
// writes an empty archive. It returns the bytes written.
func WriteESPTar(w io.Writer, dir string) (int64, error) {
	cw := &countWriter{w: w}
	tw := tar.NewWriter(cw)
	if dir != "" {
		// Root-scoped: nothing below the ESP mount can lead the walk out of it.
		root, err := os.OpenRoot(dir)
		if err != nil {
			return 0, err
		}
		defer root.Close()
		err = fs.WalkDir(root.FS(), ".", func(rel string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if rel == "." {
				return nil
			}
			info, err := d.Info()
			if err != nil {
				return err
			}
			h := &tar.Header{Name: rel, Mode: int64(info.Mode().Perm()), ModTime: info.ModTime().Truncate(time.Second), Format: tar.FormatPAX}
			switch {
			case info.IsDir():
				h.Typeflag, h.Name = tar.TypeDir, rel+"/"
				return tw.WriteHeader(h)
			case info.Mode().IsRegular():
				h.Typeflag, h.Size = tar.TypeReg, info.Size()
				f, err := root.Open(rel)
				if err != nil {
					return err
				}
				defer f.Close()
				if err := tw.WriteHeader(h); err != nil {
					return err
				}
				n, err := io.Copy(tw, f)
				if err == nil && n != info.Size() {
					err = fmt.Errorf("%s changed size while it was read", rel)
				}
				return err
			}
			return nil // vfat has no symlinks, devices or sockets
		})
		if err != nil {
			return cw.n, err
		}
	}
	if err := tw.Close(); err != nil {
		return cw.n, err
	}
	return cw.n, nil
}

// ---- parsers for the collection tools' output ----

// ParseBlkidExport parses `blkid -o export <dev>` (KEY=value lines, values
// shell-escaped with backslashes).
func ParseBlkidExport(out []byte) map[string]string {
	m := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		k, v, ok := strings.Cut(strings.TrimSpace(sc.Text()), "=")
		if !ok || k == "" {
			continue
		}
		var b strings.Builder
		for i := 0; i < len(v); i++ {
			if v[i] == '\\' && i+1 < len(v) {
				i++
			}
			b.WriteByte(v[i])
		}
		m[k] = b.String()
	}
	return m
}

// Ext4Facts are what mkfs.ext4 needs from `dumpe2fs -h`.
type Ext4Facts struct {
	Features  []string
	InodeSize int
	BlockSize int
	UUID      string
	Label     string
}

// ParseDumpe2fs parses the header `dumpe2fs -h` prints.
func ParseDumpe2fs(out []byte) (Ext4Facts, error) {
	var f Ext4Facts
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.TrimSpace(k) {
		case "Filesystem features":
			// needs_recovery and orphan_present are state of a mounted
			// filesystem, not mkfs features.
			for _, x := range strings.Fields(v) {
				if x != "needs_recovery" && x != "orphan_present" {
					f.Features = append(f.Features, x)
				}
			}
		case "Inode size":
			f.InodeSize, _ = strconv.Atoi(v)
		case "Block size":
			f.BlockSize, _ = strconv.Atoi(v)
		case "Filesystem UUID":
			f.UUID = v
		case "Filesystem volume name":
			if v != "<none>" {
				f.Label = v
			}
		}
	}
	if len(f.Features) == 0 || f.InodeSize <= 0 || f.BlockSize <= 0 {
		return f, errors.New("dumpe2fs: no features, inode size or block size in the output")
	}
	return f, nil
}

// XFSFacts are what mkfs.xfs needs from `xfs_info`.
type XFSFacts struct {
	Options   []string // key=value for the mkfs -m/-i/-n options that matter
	InodeSize int
	BlockSize int
}

// xfsOptionKeys are the xfs_info fields recorded as XFSOptions, in order.
var xfsOptionKeys = []string{"crc", "finobt", "rmapbt", "reflink", "bigtime", "inobtcount", "sparse", "nrext64", "ftype", "attr", "projid32bit"}

// ParseXFSInfo parses `xfs_info` (meta-data / data / naming sections of
// key=value fields).
func ParseXFSInfo(out []byte) (XFSFacts, error) {
	var f XFSFacts
	vals := map[string]string{}
	section := ""
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		line := sc.Text()
		// A section starts at column 0: "meta-data=/dev/sda1 isize=512 ...",
		// "data     =  bsize=4096 ...", "naming   =version 2 ...".
		if line != "" && !unicode.IsSpace(rune(line[0])) {
			if i := strings.IndexByte(line, '='); i > 0 {
				section = strings.TrimSpace(line[:i])
			}
		}
		for _, tok := range strings.FieldsFunc(line, func(r rune) bool { return unicode.IsSpace(r) || r == ',' }) {
			k, v, ok := strings.Cut(tok, "=")
			if !ok || k == "" || v == "" {
				continue
			}
			if key := section + "." + k; vals[key] == "" {
				vals[key] = v
			}
		}
	}
	f.InodeSize, _ = strconv.Atoi(vals["meta-data.isize"])
	f.BlockSize, _ = strconv.Atoi(vals["data.bsize"])
	for _, k := range xfsOptionKeys {
		v := vals["meta-data."+k]
		if v == "" {
			v = vals["naming."+k]
		}
		if v != "" {
			f.Options = append(f.Options, k+"="+v)
		}
	}
	if f.InodeSize <= 0 || f.BlockSize <= 0 {
		return f, errors.New("xfs_info: no inode size or block size in the output")
	}
	return f, nil
}

// ParseBootOrder decodes a BootOrder (or BootCurrent) efivarfs payload:
// 4 attribute bytes then little-endian uint16s.
func ParseBootOrder(payload []byte) ([]uint16, error) {
	if len(payload) < 4 || (len(payload)-4)%2 != 0 {
		return nil, fmt.Errorf("efivar of %d bytes is not a uint16 list", len(payload))
	}
	var out []uint16
	for i := 4; i+1 < len(payload); i += 2 {
		out = append(out, uint16(payload[i])|uint16(payload[i+1])<<8)
	}
	return out, nil
}

// CaptureID is <tag-hostname>-<yyyymmdd>-<6 hex>.
func CaptureID(hostname string, t time.Time, suffix string) string {
	return TagHostname(hostname) + "-" + t.UTC().Format("20060102") + "-" + suffix
}
