//go:build linux

package onboard

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ErrNoFilesystem is what a KitCollector runner returns for blkid when the
// partition holds no recognisable filesystem (blkid exit status 2).
var ErrNoFilesystem = errors.New("no filesystem")

// KitCollector gathers the restore kit facts of the target disk: the GPT,
// per-partition filesystem identities (blkid, dumpe2fs, xfs_info), mount
// points, the ESP tree and the firmware boot entries. It reads only.
type KitCollector struct {
	Host   *Host
	Report *Report
	// Run runs a read-only tool and returns its stdout; nil = exec.
	Run func(ctx context.Context, name string, args ...string) ([]byte, error)
	// Now and Suffix default to the clock and 6 random hex digits.
	Now    func() time.Time
	Suffix func() string
}

// RunTool is the default KitCollector.Run: the tool with LC_ALL=C, stdout
// only; blkid's "nothing found" (exit 2) becomes ErrNoFilesystem.
func RunTool(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...) // #nosec G204 -- fixed tool names (blkid, dumpe2fs, xfs_info) on device paths from sysfs
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	out, err := cmd.Output()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if name == "blkid" && ee.ExitCode() == 2 {
			return nil, ErrNoFilesystem
		}
		if msg := strings.TrimSpace(string(ee.Stderr)); msg != "" {
			return nil, fmt.Errorf("%s: %s", name, firstLine(msg))
		}
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return out, nil
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

func randomSuffix() string {
	b := make([]byte, 3)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%06x", time.Now().UnixNano()&0xffffff)
	}
	return hex.EncodeToString(b)
}

// Collect reads the kit facts. Warnings name what the restore will not be
// able to bring back; an error refuses the capture.
func (c *KitCollector) Collect(ctx context.Context, opts CaptureOptions) (*KitBuilder, []string, error) {
	h, rep := c.Host, c.Report
	run := c.Run
	if run == nil {
		run = RunTool
	}
	now := time.Now
	if c.Now != nil {
		now = c.Now
	}
	suffix := randomSuffix
	if c.Suffix != nil {
		suffix = c.Suffix
	}
	if rep == nil || rep.Target == nil {
		return nil, nil, errors.New("kit: no target disk")
	}
	t := rep.Target
	var warn []string

	// The partition table, read again (not the preflight's copy).
	if h.OpenDisk == nil {
		return nil, nil, errors.New("kit: cannot open the target disk")
	}
	f, err := h.OpenDisk(h.P(t.Path))
	if err != nil {
		return nil, nil, fmt.Errorf("kit: open %s: %w", t.Path, err)
	}
	g, err := ReadGPT(f, t.LogicalBlock)
	_ = f.Close()
	if err != nil {
		return nil, nil, fmt.Errorf("kit: %s: %w (the restore needs a GPT disk)", t.Path, err)
	}
	at := now().UTC().Truncate(time.Second)
	hi := rep.Host
	k := Kit{Version: KitVersion, CaptureID: CaptureID(hi.Hostname, at, suffix()), Hostname: hi.Hostname, OSRelease: hi.OSRelease,
		Arch: hi.Arch, Kernel: hi.Kernel, CapturedAt: at, ImageRef: ImageRef(hi.Hostname, at),
		Disk: KitDisk{Model: t.Model, Serial: t.Serial, Bytes: t.Bytes, Table: "gpt", DiskGUID: g.DiskGUID, SectorSize: g.SectorSize}}
	ss := int64(g.SectorSize)
	parts := append([]GPTPartition(nil), g.Partitions...)
	sort.Slice(parts, func(i, j int) bool { return parts[i].FirstLBA < parts[j].FirstLBA })
	for _, p := range parts {
		k.Disk.Partitions = append(k.Disk.Partitions, KitPartition{Index: p.Index, Start: int64(p.FirstLBA) * ss, // #nosec G115 -- LBAs of a real disk fit int64
			Size: int64(p.LastLBA-p.FirstLBA+1) * ss, TypeGUID: p.TypeGUID, PartGUID: p.PartGUID, Name: p.Name, Attributes: p.Attrs}) // #nosec G115 -- as above
	}

	mounts := h.Mounts()
	espDir := ""
	if e := rep.ESP; e != nil && e.Disk != nil && e.Disk.Name == t.Name {
		k.ESP = int(e.PartNum)
		espDir = h.P(e.Mount)
	}
	walked := WalkedMounts(h, opts)
	rootSeen := false
	for _, p := range parts {
		sp := sysPart(t, int64(p.FirstLBA)*ss) // #nosec G115 -- as above
		if sp == nil {
			warn = append(warn, fmt.Sprintf("partition %d of %s has no device node; it comes back empty after a restore", p.Index, t.Path))
			continue
		}
		dev := "/dev/" + sp.Name
		mount := shortestMount(mounts, h.read("/sys/block/"+t.Name+"/"+sp.Name+"/dev"))
		if mount == "/" {
			rootSeen = true
		}
		out, err := run(ctx, "blkid", "-o", "export", dev)
		if errors.Is(err, ErrNoFilesystem) {
			if p.TypeGUID == ESPTypeGUID {
				return nil, warn, fmt.Errorf("kit: the EFI System Partition %s has no filesystem; the restore could not boot", dev)
			}
			continue
		}
		if err != nil {
			return nil, warn, fmt.Errorf("kit: %s: %w", dev, err)
		}
		id := ParseBlkidExport(out)
		fsys := KitFilesystem{Partition: p.Index, Type: id["TYPE"], UUID: id["UUID"], Label: id["LABEL"], Mount: mount}
		captured := mountCaptured(mount, opts.Include, opts.Exclude)
		switch fsys.Type {
		case KitFSExt4:
			out, err := run(ctx, "dumpe2fs", "-h", dev)
			if err != nil {
				return nil, warn, fmt.Errorf("kit: %s: %w", dev, err)
			}
			x, err := ParseDumpe2fs(out)
			if err != nil {
				return nil, warn, fmt.Errorf("kit: %s: %w", dev, err)
			}
			fsys.Ext4Features, fsys.InodeSize, fsys.BlockSize = x.Features, x.InodeSize, x.BlockSize
		case KitFSXFS:
			target := dev
			if mount != "" {
				target = mount // older xfs_info needs the mount point
			}
			out, err := run(ctx, "xfs_info", target)
			if err != nil {
				return nil, warn, fmt.Errorf("kit: %s: %w", dev, err)
			}
			x, err := ParseXFSInfo(out)
			if err != nil {
				return nil, warn, fmt.Errorf("kit: %s: %w", dev, err)
			}
			fsys.XFSOptions, fsys.InodeSize, fsys.BlockSize = x.Options, x.InodeSize, x.BlockSize
		case KitFSVFAT:
			if p.Index == k.ESP {
				fsys.Mount = rep.ESP.Mount
			}
		case KitFSSwap:
			fsys.Mount = ""
		default:
			what := fsys.Type
			if what == "" {
				what = "an unknown filesystem"
			}
			via := ""
			if captured {
				via = mount
			}
			if via == "" {
				via = c.stackedMount(sp.Name, fsys, walked)
			}
			// "/" not directly on a partition is the rootSeen warning: the
			// restore refuses such a kit, so nothing is recreated wrongly.
			if via != "" && via != "/" {
				return nil, warn, fmt.Errorf("%s (%s) is captured from %s, but the restore can only recreate ext4, xfs, vfat and swap directly on a partition; leave it out with --exclude %s", via, what, dev, via)
			}
			warn = append(warn, fmt.Sprintf("%s is %s, which the restore cannot recreate: it comes back empty", dev, what))
			continue
		}
		if p.TypeGUID == ESPTypeGUID && k.ESP == 0 {
			return nil, warn, fmt.Errorf("the EFI System Partition %s is not mounted: mount it at /boot/efi so the restore kit keeps the boot loader, then run the command again", dev)
		}
		if mount != "" && !captured && fsys.Type != KitFSSwap && p.Index != k.ESP {
			warn = append(warn, fmt.Sprintf("%s (%s) is not captured: it comes back empty after a restore", mount, dev))
		}
		if mount == "" && fsys.Type != KitFSSwap && p.Index != k.ESP {
			warn = append(warn, fmt.Sprintf("%s (%s) is not mounted, so its files are not captured: it comes back empty after a restore", dev, fsys.Type))
		}
		k.Filesystems = append(k.Filesystems, fsys)
	}
	if !rootSeen {
		warn = append(warn, "/ is not directly on a partition of "+t.Path+": the device can run the captured system, but `admrl device exit --restore` cannot put it back")
	}
	if err := c.firmware(&k, &warn); err != nil {
		return nil, warn, err
	}
	if rep.Tegra {
		if rep.ESRTVersion == 0 {
			return nil, warn, errors.New("kit: the boot firmware's ESRT version is unknown")
		}
		k.Firmware = KitFirmwareFor(rep.ESRTVersion)
	}
	b := NewKitBuilder(k, espDir)
	b.SetInclude(opts.Include)
	for _, x := range opts.Exclude {
		b.AddExcluded(x)
	}
	return b, warn, nil
}

// stackedMount is the shortest walked mount whose filesystem lives on
// partition pn other than directly: on a device-mapper or md device stacked
// on it (LUKS, LVM, RAID; sysfs holders, recursively), as a btrfs device
// (the mount's source names it or another device of the same filesystem),
// or a zfs dataset when pn is a zfs pool member. "" when there is none.
func (c *KitCollector) stackedMount(pn string, fsys KitFilesystem, walked []Mount) string {
	h := c.Host
	devs := map[string]bool{}  // maj:min of the stacked devices
	names := map[string]bool{} // device names under /dev (dm-0, mapper/home, md0, nvme0n1p2)
	var visit func(name string, depth int)
	visit = func(name string, depth int) {
		if depth > 8 || names[name] {
			return
		}
		names[name] = true
		ents, err := os.ReadDir(h.P("/sys/class/block/" + name + "/holders"))
		if err != nil {
			return
		}
		for _, e := range ents {
			hn := e.Name()
			if mm := h.read("/sys/class/block/" + hn + "/dev"); mm != "" {
				devs[mm] = true
			}
			if dn := h.read("/sys/class/block/" + hn + "/dm/name"); dn != "" {
				names["mapper/"+dn] = true
			}
			visit(hn, depth+1)
		}
	}
	visit(pn, 0)
	if fsys.Type == "btrfs" && fsys.UUID != "" && !strings.ContainsAny(fsys.UUID, "/.") {
		if ents, err := os.ReadDir(h.P("/sys/fs/btrfs/" + fsys.UUID + "/devices")); err == nil {
			for _, e := range ents {
				names[e.Name()] = true
			}
		}
	}
	best := ""
	for _, m := range walked {
		src, isDev := strings.CutPrefix(m.Source, "/dev/")
		hit := devs[m.MajMin] || (isDev && names[src]) || zfsOfPool(fsys, m)
		if hit && (best == "" || len(m.Point) < len(best)) {
			best = m.Point
		}
	}
	return best
}

// zfsOfPool reports whether walked mount m is a zfs dataset of the pool
// the zfs_member filesystem fsys belongs to (addendum F3): blkid's LABEL
// of a zfs_member is the pool name, and a dataset's mount source is
// "<pool>" or "<pool>/<dataset>". A zfs_member without a label cannot be
// matched, so every zfs mount counts (the refusal errs on the safe side).
func zfsOfPool(fsys KitFilesystem, m Mount) bool {
	if fsys.Type != "zfs_member" || m.FSType != "zfs" {
		return false
	}
	return fsys.Label == "" || m.Source == fsys.Label || strings.HasPrefix(m.Source, fsys.Label+"/")
}

// sysPart is the sysfs partition of t starting at byte start.
func sysPart(t *Disk, start int64) *Part {
	for i := range t.Partitions {
		if t.Partitions[i].Start == start {
			return &t.Partitions[i]
		}
	}
	return nil
}

// shortestMount is the mount point of a device (maj:min), preferring the
// shortest path when it is mounted more than once (bind mounts).
func shortestMount(mounts []Mount, majmin string) string {
	best := ""
	if majmin == "" {
		return ""
	}
	for _, m := range mounts {
		if m.MajMin == majmin && (best == "" || len(m.Point) < len(best)) {
			best = m.Point
		}
	}
	return best
}

// firmware records Boot####, BootOrder and BootCurrent from efivarfs,
// leaving out an entry a previous onboard attempt created.
func (c *KitCollector) firmware(k *Kit, warn *[]string) error {
	dir := c.Report.EFIVars
	if dir == "" {
		*warn = append(*warn, "efivarfs is not mounted: the firmware boot entries are not kept (the restored disk boots through the firmware's default path only)")
		return nil
	}
	ents, err := os.ReadDir(c.Host.P(dir))
	if err != nil {
		return fmt.Errorf("kit: read %s: %w", dir, err)
	}
	skip := map[uint16]bool{}
	for _, e := range ents {
		m := bootVarRe.FindStringSubmatch(e.Name())
		if m == nil {
			continue
		}
		n, err := strconv.ParseUint(m[1], 16, 16)
		if err != nil {
			continue
		}
		num := uint16(n)                                              // #nosec G115 -- ParseUint bitSize 16
		b, err := os.ReadFile(filepath.Join(c.Host.P(dir), e.Name())) // #nosec G304 -- a Boot#### variable under efivarfs
		if err != nil || len(b) < 4 {
			return fmt.Errorf("kit: read %s: %v", e.Name(), err)
		}
		opt := b[4:]
		if LoadOptionDescription(opt) == BootDescription {
			skip[num] = true
			continue
		}
		k.BootEntries = append(k.BootEntries, KitBootEntry{Num: num, Data: append([]byte(nil), opt...)})
	}
	sort.Slice(k.BootEntries, func(i, j int) bool { return k.BootEntries[i].Num < k.BootEntries[j].Num })
	if b, err := os.ReadFile(filepath.Join(c.Host.P(dir), "BootOrder-"+EFIGlobalGUID)); err == nil { // #nosec G304 -- efivarfs
		order, err := ParseBootOrder(b)
		if err != nil {
			return fmt.Errorf("kit: BootOrder: %w", err)
		}
		for _, n := range order {
			if !skip[n] {
				k.BootOrder = append(k.BootOrder, n)
			}
		}
	}
	if b, err := os.ReadFile(filepath.Join(c.Host.P(dir), "BootCurrent-"+EFIGlobalGUID)); err == nil { // #nosec G304 -- efivarfs
		if cur, err := ParseBootOrder(b); err == nil && len(cur) == 1 {
			k.BootCurrent = cur[0]
		}
	}
	return nil
}
