package onboard

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Filesystem magics (statfs f_type).
const (
	fsExt4    = 0xef53
	fsXFS     = 0x58465342
	fsBtrfs   = 0x9123683e
	fsZFS     = 0x2fc12fc1
	fsOverlay = 0x794c7630
	fsTmpfs   = 0x01021994
)

// fsTypeName names a statfs magic for messages.
func fsTypeName(t int64) string {
	switch t {
	case fsExt4:
		return "ext4"
	case fsXFS:
		return "xfs"
	case fsBtrfs:
		return "btrfs"
	case fsZFS:
		return "zfs"
	case fsOverlay:
		return "overlay"
	case fsTmpfs:
		return "tmpfs"
	}
	return fmt.Sprintf("filesystem type 0x%x", t)
}

// Sizes and floors.
const (
	MiB = int64(1) << 20
	GiB = int64(1) << 30

	// MinDiskBytes is the smallest target disk accepted: the Admiral layout
	// (ESP, two boot slots, data) is about 2.5 GiB and main needs room for
	// workload images.
	MinDiskBytes = 16 * GiB
	// RAMHeadroom is the memory needed on top of the installer, which the
	// onboard boot copies into RAM before the disk is touched.
	RAMHeadroom = 512 * MiB
	// StageAlign is the alignment of files on a raw --stage device.
	StageAlign = MiB
)

// DefaultStageDir is where the staged files live on the root filesystem.
const DefaultStageDir = "/var/lib/admrl-onboard"

// Host is the machine as the preflight sees it. Every path is read under
// Root, and every system call is a field, so tests run against a fake tree.
type Host struct {
	Root     string // "" for the real system
	Euid     func() int
	GOARCH   string
	Kernel   string // uname release
	Hostname func() (string, error)
	// StatDev returns st_dev of the filesystem holding path.
	StatDev func(path string) (uint64, error)
	// Statfs returns the filesystem type, free bytes for root and total bytes.
	Statfs func(path string) (fsType int64, avail, total int64, err error)
	// OpenDisk opens a whole-disk device read-only.
	OpenDisk func(path string) (DiskReader, error)
}

// DiskReader reads a disk.
type DiskReader interface {
	io.ReaderAt
	io.Closer
}

// P maps an absolute system path to the host's tree.
func (h *Host) P(path string) string {
	if h.Root == "" {
		return path
	}
	return filepath.Join(h.Root, path)
}

func (h *Host) read(path string) string {
	b, err := os.ReadFile(h.P(path)) // #nosec G304 -- fixed sysfs/procfs paths under the host root
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func (h *Host) readInt(path string) (int64, bool) {
	v, err := strconv.ParseInt(h.read(path), 10, 64)
	return v, err == nil
}

// BlockDev is a block device resolved from a device number.
type BlockDev struct {
	Name      string // nvme0n1p2, sda1, sda
	Disk      string // the whole disk: nvme0n1, sda
	Partition int    // partition number, 0 for a whole disk
	Start     int64  // bytes from the start of the disk
	Size      int64  // bytes
	MajMin    string
}

// Part is a partition of a disk, for the plan.
type Part struct {
	Name   string
	Number int
	Start  int64
	Size   int64
	Label  string // GPT name
	Mount  string // where it is mounted, if it is
	FSType string // from the mount table, if mounted
}

// Disk is a whole disk.
type Disk struct {
	Name         string
	Path         string // /dev/<name>
	Bytes        int64
	Model        string
	Serial       string
	KernelSerial string // sysfs serial only (iso-init's source); "" = match by size
	Removable    bool
	LogicalBlock int
	MajMin       string
	Partitions   []Part
	GPT          *GPT
}

// Label is how the disk is shown: path, model, size, serial.
func (d *Disk) Label() string {
	s := d.Path
	if d.Model != "" {
		s += " " + d.Model
	}
	s += ", " + HumanBytes(d.Bytes)
	if d.Serial != "" {
		s += ", serial " + d.Serial
	}
	return s
}

// HumanBytes renders a size in binary units.
func HumanBytes(n int64) string {
	switch {
	case n >= GiB:
		return fmt.Sprintf("%.1f GiB", float64(n)/float64(GiB))
	case n >= MiB:
		return fmt.Sprintf("%.1f MiB", float64(n)/float64(MiB))
	}
	return fmt.Sprintf("%d bytes", n)
}

// refusedDevice reports why a block device name cannot hold in-place
// staging (its offsets are not offsets on a physical disk), or "".
func refusedDevice(name string) string {
	switch {
	case strings.HasPrefix(name, "dm-"):
		return "a device-mapper device (LVM, dm-crypt/LUKS or similar)"
	case strings.HasPrefix(name, "md"):
		return "a software RAID (md) device"
	case strings.HasPrefix(name, "loop"):
		return "a loop device"
	case strings.HasPrefix(name, "zram"), strings.HasPrefix(name, "ram"):
		return "a RAM disk"
	case strings.HasPrefix(name, "nbd"), strings.HasPrefix(name, "rbd"):
		return "a network block device"
	case strings.HasPrefix(name, "sr"):
		return "an optical drive"
	}
	return ""
}

// ResolveDev maps a device number to its block device through
// /sys/dev/block/MAJ:MIN.
func (h *Host) ResolveDev(dev uint64) (*BlockDev, error) {
	mm := fmt.Sprintf("%d:%d", devMajor(dev), devMinor(dev))
	link := h.P("/sys/dev/block/" + mm)
	real, err := filepath.EvalSymlinks(link)
	if err != nil {
		return nil, fmt.Errorf("device %s is not a block device (no %s)", mm, "/sys/dev/block/"+mm)
	}
	b := &BlockDev{Name: filepath.Base(real), MajMin: mm}
	rel := h.sysRel(real)
	if _, err := os.Stat(filepath.Join(real, "partition")); err == nil {
		n, _ := h.readInt(rel + "/partition")
		b.Partition = int(n)
		b.Disk = filepath.Base(filepath.Dir(real))
		st, _ := h.readInt(rel + "/start")
		b.Start = st * 512
	} else {
		b.Disk = b.Name
	}
	sz, _ := h.readInt(rel + "/size")
	b.Size = sz * 512
	return b, nil
}

// sysRel turns a real path under Root back into an absolute system path.
func (h *Host) sysRel(real string) string {
	if h.Root == "" {
		return real
	}
	root, err := filepath.EvalSymlinks(h.Root)
	if err != nil {
		root = h.Root
	}
	r, err := filepath.Rel(root, real)
	if err != nil {
		return real
	}
	return "/" + r
}

// devMajor and devMinor decode a Linux dev_t (glibc encoding).
func devMajor(dev uint64) uint32 {
	return uint32(((dev >> 8) & 0xfff) | ((dev >> 32) & 0xfffff000)) // #nosec G115 -- masked
}

func devMinor(dev uint64) uint32 {
	return uint32((dev & 0xff) | ((dev >> 12) & 0xffffff00)) // #nosec G115 -- masked
}

// Mkdev encodes a Linux dev_t (glibc encoding), for tests.
func Mkdev(major, minor uint32) uint64 {
	d := (uint64(major) & 0x00000fff) << 8
	d |= (uint64(major) & 0xfffff000) << 32
	d |= (uint64(minor) & 0x000000ff) << 0
	d |= (uint64(minor) & 0xffffff00) << 12
	return d
}

// DiskByName reads a whole disk from /sys/block/<name>.
func (h *Host) DiskByName(name string) (*Disk, error) {
	name = strings.TrimPrefix(name, "/dev/")
	if name == "" || strings.ContainsAny(name, "/.") && !strings.HasPrefix(name, "disk/") {
		return nil, fmt.Errorf("%q is not a disk name", name)
	}
	if strings.HasPrefix(name, "disk/") { // /dev/disk/by-id/... symlink
		real, err := filepath.EvalSymlinks(h.P("/dev/" + name))
		if err != nil {
			return nil, fmt.Errorf("/dev/%s does not exist", name)
		}
		name = filepath.Base(real)
	}
	base := "/sys/block/" + name
	if _, err := os.Stat(h.P(base)); err != nil {
		if _, perr := os.Stat(h.P("/sys/class/block/" + name + "/partition")); perr == nil {
			return nil, fmt.Errorf("/dev/%s is a partition: give the whole disk", name)
		}
		return nil, fmt.Errorf("/dev/%s is not a disk", name)
	}
	d := &Disk{Name: name, Path: "/dev/" + name, MajMin: h.read(base + "/dev")}
	sz, _ := h.readInt(base + "/size")
	d.Bytes = sz * 512
	d.Removable = h.read(base+"/removable") == "1"
	d.Model = strings.Join(strings.Fields(h.read(base+"/device/model")), " ")
	// KernelSerial is what iso-init can read (no udev there): the map's
	// target_serial must come from it, in iso-init's order.
	d.KernelSerial = strings.TrimSpace(h.read(base + "/serial"))
	if d.KernelSerial == "" {
		d.KernelSerial = strings.TrimSpace(h.read(base + "/device/serial"))
	}
	d.Serial = d.KernelSerial
	if d.Serial == "" && d.MajMin != "" {
		d.Serial = udevProp(h.read("/run/udev/data/b"+d.MajMin), "ID_SERIAL_SHORT")
	}
	lb, ok := h.readInt(base + "/queue/logical_block_size")
	if !ok || lb <= 0 {
		lb = 512
	}
	d.LogicalBlock = int(lb)
	ents, _ := os.ReadDir(h.P(base))
	for _, e := range ents {
		p := base + "/" + e.Name()
		if _, err := os.Stat(h.P(p + "/partition")); err != nil {
			continue
		}
		n, _ := h.readInt(p + "/partition")
		st, _ := h.readInt(p + "/start")
		ps, _ := h.readInt(p + "/size")
		d.Partitions = append(d.Partitions, Part{Name: e.Name(), Number: int(n), Start: st * 512, Size: ps * 512})
	}
	return d, nil
}

func udevProp(data, key string) string {
	for _, l := range strings.Split(data, "\n") {
		if v, ok := strings.CutPrefix(l, "E:"+key+"="); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// Mount is one line of /proc/self/mountinfo.
type Mount struct {
	MajMin, Point, FSType, Source string
	// FSRoot is the root of the mount within its filesystem (bind mounts
	// and btrfs subvolumes).
	FSRoot   string
	ReadOnly bool
}

// Mounts parses /proc/self/mountinfo.
func (h *Host) Mounts() []Mount {
	f, err := os.Open(h.P("/proc/self/mountinfo"))
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []Mount
	sc := bufio.NewScanner(f)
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
		if sep < 6 || sep+2 >= len(fs) {
			continue
		}
		m := Mount{MajMin: fs[2], FSRoot: unescapeMount(fs[3]), Point: unescapeMount(fs[4]), FSType: fs[sep+1], Source: fs[sep+2]}
		for _, o := range strings.Split(fs[5], ",") {
			if o == "ro" {
				m.ReadOnly = true
			}
		}
		out = append(out, m)
	}
	return out
}

func unescapeMount(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// Options are the operator's choices that change the preflight.
type Options struct {
	Disk     string // --disk; "" = the disk holding /
	Stage    string // --stage raw device; "" = in place under StageDir
	StageDir string // "" = DefaultStageDir
	Handoff  string // "", "kexec" or "bootnext"
	// BoardID is --board: the Admiral board id of a Jetson (required there,
	// refused elsewhere).
	BoardID string
	// AllowLoop accepts loop disks as target/stage (privileged tests only).
	AllowLoop bool
}

// Handoff methods.
const (
	HandoffKexec    = "kexec"
	HandoffBootNext = "bootnext"
)

// ESP is the mounted EFI System Partition used by the BootNext handoff.
type ESP struct {
	Mount    string
	Dev      *BlockDev
	Disk     *Disk
	PartNum  uint32
	StartLBA uint64
	SizeLBA  uint64
	GUID     [16]byte
	Avail    int64
}

// Report is the preflight result. Problems refuse the onboard; Warnings
// are printed and the operator decides.
type Report struct {
	Arch      string
	Host      HostInfo
	Target    *Disk
	StageDir  string    // in place: the directory of the staged files
	StagePart *BlockDev // in place: the partition holding StageDir
	StageFS   string
	StageFree int64
	StageSize int64
	StageDisk *Disk // --stage: the raw device
	MemTotal  int64

	KexecOK        bool
	KexecWhy       string // why kexec is not possible or not preferred
	PreferBootNext bool
	BootNextOK     bool
	BootNextWhy    string
	ESP            *ESP
	EFIVars        string // efivarfs directory (system path)
	Handoff        string // the chosen method

	// Tegra is set on a Jetson Orin (Tegra234); ESRTVersion is then the
	// boot firmware's ESRT fw_version (its L4T release).
	Tegra       bool
	ESRTVersion uint32

	Problems []string
	Warnings []string
}

func (r *Report) problem(format string, a ...any) {
	r.Problems = append(r.Problems, fmt.Sprintf(format, a...))
}
func (r *Report) warn(format string, a ...any) {
	r.Warnings = append(r.Warnings, fmt.Sprintf(format, a...))
}

// Err joins the problems, or is nil.
func (r *Report) Err() error {
	if len(r.Problems) == 0 {
		return nil
	}
	return &PreflightError{Problems: r.Problems}
}

// PreflightError lists every refusal.
type PreflightError struct{ Problems []string }

func (e *PreflightError) Error() string {
	if len(e.Problems) == 1 {
		return "preflight: " + e.Problems[0]
	}
	return "preflight refused the onboard:\n  - " + strings.Join(e.Problems, "\n  - ")
}

// Preflight runs every check that does not need the installer size. It
// writes nothing.
func Preflight(h *Host, o Options) *Report {
	r := &Report{Arch: h.GOARCH, StageDir: o.StageDir}
	if r.StageDir == "" {
		r.StageDir = DefaultStageDir
	}
	if h.Euid != nil && h.Euid() != 0 {
		r.problem("run as root (sudo admrl onboard ...)")
	}
	switch h.GOARCH {
	case "amd64":
		if o.BoardID != "" {
			r.problem("--board applies to Jetson boards only: leave it out on this machine")
		}
	case "arm64":
		h.checkTegra(r, o)
	default:
		r.problem("unsupported architecture %s", h.GOARCH)
	}
	if _, err := os.Stat(h.P("/sys/firmware/efi")); err != nil {
		r.problem("the machine did not boot with UEFI (no /sys/firmware/efi): legacy BIOS machines need the USB installer")
	} else if secureBootOn(h) {
		r.problem("Secure Boot is on: Admiral's installer is signed by the Admiral CA only. Turn Secure Boot off in the firmware setup, or install from USB and enrol Admiral's keys")
	}
	r.Host = h.hostInfo()
	if b, err := DetectBoard(h); err == nil {
		r.Host.Board = b
	}
	if r.Tegra {
		r.Host.BoardID = o.BoardID
	}
	if mt, ok := memTotal(h); ok {
		r.MemTotal = mt
	}

	mounts := h.Mounts()
	r.Target = h.targetDisk(r, o)
	if r.Target != nil {
		h.checkTarget(r, o, mounts)
		r.Host.Disk = r.Target.Path
	}
	if alreadyAdmiral(h, r.Target) {
		r.problem("this machine already runs Admiral (an ADMRL-DATA partition exists)")
	}
	if o.Stage != "" {
		h.checkRawStage(r, o, mounts)
	} else if r.Target != nil {
		h.checkInPlace(r, o)
	}
	h.checkHandoff(r, o, mounts)
	if w := staticIPWarning(h); w != "" {
		r.warn("%s", w)
	}
	return r
}

func secureBootOn(h *Host) bool {
	b, err := os.ReadFile(h.P("/sys/firmware/efi/efivars/SecureBoot-" + EFIGlobalGUID))
	return err == nil && len(b) >= 5 && b[4] == 1
}

func memTotal(h *Host) (int64, bool) {
	for _, l := range strings.Split(h.read("/proc/meminfo"), "\n") {
		if v, ok := strings.CutPrefix(l, "MemTotal:"); ok {
			f := strings.Fields(v)
			if len(f) >= 1 {
				kb, err := strconv.ParseInt(f[0], 10, 64)
				if err == nil {
					return kb * 1024, true
				}
			}
		}
	}
	return 0, false
}

func (h *Host) hostInfo() HostInfo {
	hi := HostInfo{Arch: h.GOARCH, Kernel: h.Kernel, MachineID: h.read("/etc/machine-id")}
	if h.Hostname != nil {
		hi.Hostname, _ = h.Hostname()
	}
	osr := h.read("/etc/os-release")
	if osr == "" {
		osr = h.read("/usr/lib/os-release")
	}
	for _, l := range strings.Split(osr, "\n") {
		if v, ok := strings.CutPrefix(l, "PRETTY_NAME="); ok {
			hi.OSRelease = strings.Trim(v, `"'`)
		}
	}
	return hi
}

// targetDisk is --disk, else the disk holding /.
func (h *Host) targetDisk(r *Report, o Options) *Disk {
	if o.Disk != "" {
		d, err := h.DiskByName(o.Disk)
		if err != nil {
			r.problem("--disk: %v", err)
			return nil
		}
		return d
	}
	if h.StatDev == nil {
		r.problem("cannot find the disk holding /: pass --disk")
		return nil
	}
	dev, err := h.StatDev(h.P("/"))
	if err != nil {
		r.problem("cannot find the disk holding /: %v; pass --disk", err)
		return nil
	}
	b, err := h.ResolveDev(dev)
	if err != nil {
		r.problem("cannot find the disk holding / (%v): pass --disk", err)
		return nil
	}
	if why := refusedDevice(b.Disk); why != "" && !(o.AllowLoop && strings.HasPrefix(b.Disk, "loop")) {
		r.problem("/ is on %s (/dev/%s), not directly on a disk: pass --disk with the disk to install to, and --stage with a spare disk to stage the installer on", why, b.Name)
		return nil
	}
	d, err := h.DiskByName(b.Disk)
	if err != nil {
		r.problem("cannot read the disk holding /: %v", err)
		return nil
	}
	return d
}

func (h *Host) checkTarget(r *Report, o Options, mounts []Mount) {
	d := r.Target
	if why := refusedDevice(d.Name); why != "" && !(o.AllowLoop && strings.HasPrefix(d.Name, "loop")) {
		r.problem("%s is %s, not a disk", d.Path, why)
	}
	if d.Removable {
		r.problem("%s is removable media: Admiral installs to a fixed disk", d.Path)
	}
	if d.Bytes < MinDiskBytes {
		r.problem("%s is %s; Admiral needs a disk of at least %s", d.Path, HumanBytes(d.Bytes), HumanBytes(MinDiskBytes))
	}
	// Contract addendum D-2: the Admiral layout assumes 512-byte sectors.
	if d.LogicalBlock != 512 {
		r.problem("the target disk uses %d-byte sectors; onboard supports 512-byte sectors only", d.LogicalBlock)
	}
	if h.OpenDisk != nil {
		if f, err := h.OpenDisk(h.P(d.Path)); err == nil {
			if g, gerr := ReadGPT(f, d.LogicalBlock); gerr == nil {
				d.GPT = g
			}
			_ = f.Close()
		}
	}
	byMM := map[string]Mount{}
	for _, m := range mounts {
		if _, seen := byMM[m.MajMin]; !seen {
			byMM[m.MajMin] = m
		}
	}
	for i := range d.Partitions {
		p := &d.Partitions[i]
		if m, ok := byMM[h.read("/sys/block/"+d.Name+"/"+p.Name+"/dev")]; ok {
			p.Mount, p.FSType = m.Point, m.FSType
		}
		if d.GPT != nil {
			if gp := d.GPT.ByStart(p.Start); gp != nil {
				p.Label = gp.Name
			}
		}
	}
}

func alreadyAdmiral(h *Host, d *Disk) bool {
	for _, p := range []string{"/dev/disk/by-label/ADMRL-DATA", "/dev/disk/by-partlabel/ADMRL-DATA"} {
		if _, err := os.Lstat(h.P(p)); err == nil {
			return true
		}
	}
	if d != nil && d.GPT != nil {
		for _, p := range d.GPT.Partitions {
			if p.Name == "ADMRL-DATA" {
				return true
			}
		}
	}
	return false
}

// existingParent is path or its nearest existing ancestor.
func (h *Host) existingParent(path string) string {
	for p := path; ; p = filepath.Dir(p) {
		if _, err := os.Stat(h.P(p)); err == nil || p == "/" {
			return p
		}
	}
}

func (h *Host) checkInPlace(r *Report, o Options) {
	if h.StatDev == nil || h.Statfs == nil {
		r.problem("cannot inspect the filesystem of %s", r.StageDir)
		return
	}
	at := h.existingParent(r.StageDir)
	t, avail, total, err := h.Statfs(h.P(at))
	if err != nil {
		r.problem("cannot inspect the filesystem of %s: %v", at, err)
		return
	}
	r.StageFS, r.StageFree, r.StageSize = fsTypeName(t), avail, total
	if t != fsExt4 && t != fsXFS {
		r.problem("%s is on %s: in-place staging needs ext4 or xfs directly on a partition of the target disk; use --stage with a spare disk", r.StageDir, fsTypeName(t))
		return
	}
	dev, err := h.StatDev(h.P(at))
	if err != nil {
		r.problem("cannot find the device of %s: %v", at, err)
		return
	}
	b, err := h.ResolveDev(dev)
	if err != nil {
		r.problem("%s is not on a block device (%v): use --stage with a spare disk", r.StageDir, err)
		return
	}
	if why := refusedDevice(b.Disk); why != "" && !(o.AllowLoop && strings.HasPrefix(b.Disk, "loop")) {
		r.problem("%s is on %s (/dev/%s): extents would not be disk offsets; use --stage with a spare disk", r.StageDir, why, b.Name)
		return
	}
	if b.Partition == 0 {
		r.problem("%s is on the whole disk /dev/%s without a partition table: use --stage with a spare disk", r.StageDir, b.Name)
		return
	}
	if b.Disk != r.Target.Name {
		r.problem("%s is on /dev/%s, not on the target disk %s: use --stage, or choose that disk with --disk", r.StageDir, b.Disk, r.Target.Path)
		return
	}
	if b.Start%Block != 0 {
		r.problem("partition /dev/%s does not start on a %d-byte boundary", b.Name, Block)
		return
	}
	r.StagePart = b
}

func (h *Host) checkRawStage(r *Report, o Options, mounts []Mount) {
	d, err := h.DiskByName(o.Stage)
	if err != nil {
		r.problem("--stage: %v", err)
		return
	}
	if why := refusedDevice(d.Name); why != "" && !(o.AllowLoop && strings.HasPrefix(d.Name, "loop")) {
		r.problem("--stage %s is %s: give a whole physical disk", d.Path, why)
		return
	}
	if r.Target != nil && d.Name == r.Target.Name {
		r.problem("--stage %s is the target disk: without --stage the installer is staged in place on it", d.Path)
		return
	}
	mm := map[string]bool{d.MajMin: true}
	for _, p := range d.Partitions {
		mm[h.read("/sys/block/"+d.Name+"/"+p.Name+"/dev")] = true
	}
	for _, m := range mounts {
		if mm[m.MajMin] {
			r.problem("--stage %s is in use (%s is mounted on it): it is overwritten, so unmount it first", d.Path, m.Point)
			return
		}
	}
	if sw := h.read("/proc/swaps"); sw != "" {
		for _, l := range strings.Split(sw, "\n")[1:] {
			f := strings.Fields(l)
			if len(f) > 0 && (f[0] == d.Path || strings.HasPrefix(f[0], d.Path)) {
				r.problem("--stage %s is in use as swap", d.Path)
				return
			}
		}
	}
	r.StageDisk = d
}

func (h *Host) checkHandoff(r *Report, o Options, mounts []Mount) {
	r.KexecOK = true
	lockdown := ""
	if h.read("/proc/sys/kernel/kexec_load_disabled") == "1" {
		r.KexecOK, r.KexecWhy = false, "kexec is disabled (kernel.kexec_load_disabled=1)"
	} else if l := h.read("/sys/kernel/security/lockdown"); l != "" && !strings.Contains(l, "[none]") && h.GOARCH != "arm64" {
		r.KexecOK, r.KexecWhy = false, "kernel lockdown is active ("+l+")"
	} else if l != "" && !strings.Contains(l, "[none]") {
		// arm64: lockdown does not rule out kexec_file_load (a Jetson in
		// integrity lockdown loads the installer); it is tried, and the
		// warning (worded once BootNextOK is known, below) says what a
		// refusal does.
		lockdown = l
	} else if _, err := os.Stat(h.P("/sys/module/nvidia")); err == nil && !r.Tegra {
		// On a Jetson kexec is proven with the NVIDIA module loaded and stays
		// first (design 14a D3); BootNext is only its fallback.
		r.PreferBootNext, r.KexecWhy = true, "the NVIDIA driver is loaded (kexec is unreliable with it)"
	}

	efivars := ""
	for _, m := range mounts {
		if m.FSType == "efivarfs" {
			efivars = m.Point
			if m.ReadOnly {
				r.BootNextWhy = "efivarfs is mounted read-only (mount -o remount,rw " + m.Point + ")"
			}
			break
		}
	}
	if efivars == "" && r.BootNextWhy == "" {
		r.BootNextWhy = "efivarfs is not mounted"
	}
	r.EFIVars = efivars
	r.ESP = h.findESP(mounts)
	if r.ESP == nil && r.BootNextWhy == "" {
		r.BootNextWhy = "no mounted EFI System Partition (looked at /boot/efi, /efi and /boot)"
	}
	r.BootNextOK = r.BootNextWhy == ""
	if lockdown != "" {
		if r.BootNextOK {
			r.warn("kernel lockdown is active (%s): kexec is tried first, and a UEFI BootNext restart is used if the kernel refuses to load the installer", lockdown)
		} else {
			r.warn("kernel lockdown is active (%s): kexec is tried, but there is no BootNext fallback (%s); if the kernel refuses to load the installer the run ends with nothing changed and the capture is dropped", lockdown, r.BootNextWhy)
		}
	}

	switch o.Handoff {
	case HandoffKexec:
		if !r.KexecOK {
			r.problem("--handoff kexec: %s", r.KexecWhy)
		}
		r.Handoff = HandoffKexec
	case HandoffBootNext:
		if !r.BootNextOK {
			r.problem("--handoff bootnext: %s", r.BootNextWhy)
		}
		r.Handoff = HandoffBootNext
	case "":
		switch {
		case r.KexecOK && !(r.PreferBootNext && r.BootNextOK):
			r.Handoff = HandoffKexec
		case r.BootNextOK:
			r.Handoff = HandoffBootNext
		default:
			r.problem("no way to start the installer: %s, and %s", r.KexecWhy, r.BootNextWhy)
		}
	default:
		r.problem("--handoff must be kexec or bootnext")
	}
}

// findESP returns the mounted vfat EFI System Partition.
func (h *Host) findESP(mounts []Mount) *ESP {
	for _, want := range []string{"/boot/efi", "/efi", "/boot"} {
		for _, m := range mounts {
			if m.Point != want || m.FSType != "vfat" {
				continue
			}
			var maj, min uint32
			if _, err := fmt.Sscanf(m.MajMin, "%d:%d", &maj, &min); err != nil {
				continue
			}
			b, err := h.ResolveDev(Mkdev(maj, min))
			if err != nil || b.Partition == 0 {
				continue
			}
			d, err := h.DiskByName(b.Disk)
			if err != nil || h.OpenDisk == nil {
				continue
			}
			f, err := h.OpenDisk(h.P(d.Path))
			if err != nil {
				continue
			}
			g, err := ReadGPT(f, d.LogicalBlock)
			_ = f.Close()
			if err != nil {
				continue
			}
			gp := g.ByStart(b.Start)
			if gp == nil || gp.TypeGUID != ESPTypeGUID {
				continue
			}
			e := &ESP{Mount: m.Point, Dev: b, Disk: d, PartNum: uint32(gp.Index), // #nosec G115 -- GPT index <= 4096
				StartLBA: gp.FirstLBA, SizeLBA: gp.LastLBA - gp.FirstLBA + 1, GUID: gp.GUIDBytes()}
			if h.Statfs != nil {
				if _, avail, _, err := h.Statfs(h.P(m.Point)); err == nil {
					e.Avail = avail
				}
			}
			return e
		}
	}
	return nil
}

// CheckMemory is the RAM floor: the onboard boot copies the installer into
// RAM before the disk is touched.
func CheckMemory(h *Host, r *Report, installerBytes int64) []string {
	if mt, ok := memTotal(h); ok {
		r.MemTotal = mt
	}
	need := installerBytes + RAMHeadroom
	if r.MemTotal > 0 && r.MemTotal < need {
		return []string{fmt.Sprintf("not enough memory: the installer runs from RAM and needs %s (installer %s + %s), the machine has %s",
			HumanBytes(need), HumanBytes(installerBytes), HumanBytes(RAMHeadroom), HumanBytes(r.MemTotal))}
	}
	return nil
}

// CheckSize runs the checks that need the installer size: RAM (the onboard
// boot copies the installer into RAM), free space for the staged files and
// the room on a raw stage device. Run it once the build is ready; run
// CheckMemory again right before the handoff.
func CheckSize(h *Host, r *Report, installerBytes, haveBytes int64) []string {
	p := CheckMemory(h, r, installerBytes)
	switch {
	case r.StageDisk != nil:
		room := 2*StageAlign + alignUp(installerBytes, StageAlign) // map + files + the cleared tail
		if r.StageDisk.Bytes < room {
			p = append(p, fmt.Sprintf("--stage %s is %s; staging needs %s", r.StageDisk.Path, HumanBytes(r.StageDisk.Bytes), HumanBytes(room)))
		}
	case r.StagePart != nil:
		if h.Statfs != nil {
			if _, avail, total, err := h.Statfs(h.P(h.existingParent(r.StageDir))); err == nil {
				r.StageFree, r.StageSize = avail, total
			}
		}
		need := installerBytes - haveBytes + 2*Block
		keep := r.StageSize / 20
		if r.StageFree-need < keep {
			p = append(p, fmt.Sprintf("not enough free space on %s: staging needs %s and leaves 5 percent (%s) free; %s is free. Free some space or use --stage with a spare disk",
				r.StageDir, HumanBytes(need), HumanBytes(keep), HumanBytes(r.StageFree)))
		}
	}
	return p
}

func alignUp(n, a int64) int64 { return (n + a - 1) / a * a }

// DetectBoard is nvidia-tegra234 on a Jetson Orin (arm64 with the
// nvidia,tegra234 device-tree token). Otherwise it is x86-nvidia when any
// PCI function is an NVIDIA (0x10de) display controller (class 0x03xxxx),
// else x86.
func DetectBoard(h *Host) (string, error) {
	if h.GOARCH == "arm64" {
		chip, err := h.tegraChip()
		if err != nil {
			return "", err
		}
		if chip == PlatformTegra234 {
			return BoardTegra234, nil
		}
		return "", fmt.Errorf("not a Jetson Orin")
	}
	ents, err := os.ReadDir(h.P("/sys/bus/pci/devices"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return BoardX86, nil
		}
		return "", err
	}
	for _, e := range ents {
		base := "/sys/bus/pci/devices/" + e.Name()
		v := strings.ToLower(h.read(base + "/vendor"))
		c := strings.ToLower(h.read(base + "/class"))
		if v == "0x10de" && strings.HasPrefix(c, "0x03") {
			return BoardX86Nvidia, nil
		}
	}
	return BoardX86, nil
}

// staticIPWarning warns when the interface of the default route has no
// DHCP lease: the installer and first boot use DHCP only.
func staticIPWarning(h *Host) string {
	iface := ""
	for _, l := range strings.Split(h.read("/proc/net/route"), "\n")[1:] {
		f := strings.Fields(l)
		if len(f) >= 8 && f[1] == "00000000" && f[7] == "00000000" {
			iface = f[0]
			break
		}
	}
	if iface == "" {
		return "no default route: the device needs a DHCP network to reach Admiral after the install"
	}
	idx := h.read("/sys/class/net/" + iface + "/ifindex")
	var globs []string
	if idx != "" {
		globs = append(globs, "/run/systemd/netif/leases/"+idx)
		if strings.Contains(h.read("/run/NetworkManager/devices/"+idx), "dhcp4") {
			return ""
		}
	}
	for _, d := range []string{"/var/lib/NetworkManager", "/var/lib/dhcp", "/var/lib/dhclient", "/var/lib/dhcpcd", "/run/dhcpcd", "/run"} {
		globs = append(globs, d+"/*"+iface+"*.lease*", d+"/dhclient*"+iface+"*")
	}
	for _, g := range globs {
		if m, _ := filepath.Glob(h.P(g)); len(m) > 0 {
			return ""
		}
	}
	return "no DHCP lease found for " + iface + ": if it has a static address, the device comes up without network after the install (Admiral uses DHCP)"
}
