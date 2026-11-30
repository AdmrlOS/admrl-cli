// Package onboardtest builds fake machines (a sysfs/procfs/dev tree under a
// temporary root) for tests of the onboard preflight and the commands
// that use it. Test-only: nothing in the CLI imports it.
package onboardtest

import (
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/qdynamicsco/admrl-cli/internal/onboard"
)

// Partition types.
const (
	TypeESP   = onboard.ESPTypeGUID
	TypeLinux = "0fc63daf-8483-4772-8e79-3d69d8477de4"
)

// Part describes a fake partition. Start and Size are bytes.
type Part struct {
	Num      int
	Start    int64
	Size     int64
	Minor    int
	Type     string
	GUID     string
	Label    string
	FSType   string // for Mount
	Mount    string // mounted at, "" for not mounted
	FSMagic  int64  // statfs type for paths under Mount
	ReadOnly bool
}

// Disk describes a fake whole disk.
type Disk struct {
	Name      string
	Major     int
	Minor     int
	Bytes     int64
	Model     string
	Serial    string
	Removable bool
	GUID      string
	Parts     []Part
	NoGPT     bool
}

// Machine is a fake host tree.
type Machine struct {
	t     testing.TB
	Root  string
	disks []Disk
	mount []string // mountinfo lines
	devOf map[string]uint64
	fsOf  map[string]int64
	Free  int64 // statfs avail for every filesystem
	Total int64
	Euid  int
	Arch  string
}

// New returns a UEFI amd64 machine with 16 GiB of RAM, a DHCP lease on
// eth0, efivarfs mounted, Secure Boot off and no disks.
func New(t testing.TB) *Machine {
	t.Helper()
	m := &Machine{t: t, Root: t.TempDir(), devOf: map[string]uint64{}, fsOf: map[string]int64{},
		Free: 100 * onboard.GiB, Total: 200 * onboard.GiB, Arch: "amd64"}
	m.Write("/sys/firmware/efi/efivars/SecureBoot-"+onboard.EFIGlobalGUID, "\x06\x00\x00\x00\x00")
	m.Write("/proc/meminfo", "MemTotal:       16384000 kB\nMemFree:        8000000 kB\n")
	m.Write("/etc/os-release", "NAME=\"Ubuntu\"\nPRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\n")
	m.Write("/etc/machine-id", "0123456789abcdef0123456789abcdef\n")
	m.Write("/proc/net/route", "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"+
		"eth0\t00000000\t0100000A\t0003\t0\t0\t100\t00000000\t0\t0\t0\n")
	m.Write("/sys/class/net/eth0/ifindex", "2\n")
	m.Write("/run/systemd/netif/leases/2", "ADDRESS=10.0.0.5\n")
	m.Write("/proc/sys/kernel/kexec_load_disabled", "0\n")
	m.Write("/sys/kernel/security/lockdown", "[none] integrity confidentiality\n")
	m.AddMount(0, 30, "/sys/firmware/efi/efivars", "efivarfs", "efivarfs", false)
	return m
}

// Write creates a file under the root.
func (m *Machine) Write(path, content string) {
	m.t.Helper()
	p := filepath.Join(m.Root, path)
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		m.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		m.t.Fatal(err)
	}
}

// Remove deletes a path under the root.
func (m *Machine) Remove(path string) {
	m.t.Helper()
	if err := os.RemoveAll(filepath.Join(m.Root, path)); err != nil {
		m.t.Fatal(err)
	}
}

func (m *Machine) symlink(target, link string) {
	m.t.Helper()
	p := filepath.Join(m.Root, link)
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		m.t.Fatal(err)
	}
	if err := os.Symlink(target, p); err != nil {
		m.t.Fatal(err)
	}
}

// AddMount adds a mountinfo line.
func (m *Machine) AddMount(major, minor int, point, fstype, source string, ro bool) {
	opt := "rw"
	if ro {
		opt = "ro"
	}
	m.mount = append(m.mount, fmt.Sprintf("%d 1 %d:%d / %s %s,relatime shared:1 - %s %s rw",
		20+len(m.mount), major, minor, point, opt, fstype, source))
	m.Write("/proc/self/mountinfo", strings.Join(m.mount, "\n")+"\n")
}

// AddStacked adds a device-mapper or md device (name, e.g. dm-0) with
// major:minor stacked on the given partitions, as sysfs shows it: dev,
// dm/name (when dmName is set), slaves, and a holders entry under each
// partition.
func (m *Machine) AddStacked(name, dmName string, major, minor int, partitions ...string) {
	m.t.Helper()
	dir := "/sys/devices/virtual/block/" + name
	m.Write(dir+"/dev", fmt.Sprintf("%d:%d\n", major, minor))
	if dmName != "" {
		m.Write(dir+"/dm/name", dmName+"\n")
	}
	m.symlink("../../devices/virtual/block/"+name, "/sys/class/block/"+name)
	m.symlink("../devices/virtual/block/"+name, "/sys/block/"+name)
	m.symlink("../../devices/virtual/block/"+name, fmt.Sprintf("/sys/dev/block/%d:%d", major, minor))
	for _, p := range partitions {
		m.symlink("../../../../../class/block/"+p, dir+"/slaves/"+p)
		m.symlink("../../../../../virtual/block/"+name, "/sys/class/block/"+p+"/holders/"+name)
	}
}

// ClearMounts empties the mount table.
func (m *Machine) ClearMounts() {
	m.mount = nil
	m.Write("/proc/self/mountinfo", "")
}

// SetPathDev makes StatDev report dev for path (and everything below it
// that has no closer entry), with filesystem magic fs.
func (m *Machine) SetPathDev(path string, major, minor int, fs int64) {
	m.devOf[path] = onboard.Mkdev(uint32(major), uint32(minor)) // #nosec G115 -- test values
	m.fsOf[path] = fs
}

// AddDisk creates the sysfs entries, /dev node (a sparse file holding a
// GPT) and mounts of a disk.
func (m *Machine) AddDisk(d Disk) {
	m.t.Helper()
	m.disks = append(m.disks, d)
	devdir := "/sys/devices/pci0000:00/block/" + d.Name
	m.Write(devdir+"/size", strconv.FormatInt(d.Bytes/512, 10)+"\n")
	m.Write(devdir+"/dev", fmt.Sprintf("%d:%d\n", d.Major, d.Minor))
	rem := "0"
	if d.Removable {
		rem = "1"
	}
	m.Write(devdir+"/removable", rem+"\n")
	m.Write(devdir+"/queue/logical_block_size", "512\n")
	if d.Model != "" {
		m.Write(devdir+"/device/model", d.Model+"   \n")
	}
	if d.Serial != "" {
		m.Write(devdir+"/device/serial", "  "+d.Serial+"  \n")
	}
	m.symlink("../devices/pci0000:00/block/"+d.Name, "/sys/block/"+d.Name)
	m.symlink("../../devices/pci0000:00/block/"+d.Name, fmt.Sprintf("/sys/dev/block/%d:%d", d.Major, d.Minor))
	m.symlink("../../devices/pci0000:00/block/"+d.Name, "/sys/class/block/"+d.Name)
	for _, p := range d.Parts {
		pn := partName(d.Name, p.Num)
		pd := devdir + "/" + pn
		m.Write(pd+"/partition", strconv.Itoa(p.Num)+"\n")
		m.Write(pd+"/start", strconv.FormatInt(p.Start/512, 10)+"\n")
		m.Write(pd+"/size", strconv.FormatInt(p.Size/512, 10)+"\n")
		m.Write(pd+"/dev", fmt.Sprintf("%d:%d\n", d.Major, p.Minor))
		m.symlink("../../devices/pci0000:00/block/"+d.Name+"/"+pn, fmt.Sprintf("/sys/dev/block/%d:%d", d.Major, p.Minor))
		m.symlink("../../devices/pci0000:00/block/"+d.Name+"/"+pn, "/sys/class/block/"+pn)
		if p.Mount != "" {
			if err := os.MkdirAll(filepath.Join(m.Root, p.Mount), 0o750); err != nil {
				m.t.Fatal(err)
			}
			m.AddMount(d.Major, p.Minor, p.Mount, p.FSType, "/dev/"+pn, p.ReadOnly)
			m.SetPathDev(p.Mount, d.Major, p.Minor, p.FSMagic)
		}
		if p.Label == "ADMRL-DATA" {
			m.symlink("../../"+pn, "/dev/disk/by-partlabel/ADMRL-DATA")
		}
	}
	m.writeDev(d)
}

func partName(disk string, n int) string {
	if c := disk[len(disk)-1]; c >= '0' && c <= '9' {
		return fmt.Sprintf("%sp%d", disk, n)
	}
	return fmt.Sprintf("%s%d", disk, n)
}

func (m *Machine) writeDev(d Disk) {
	m.t.Helper()
	p := filepath.Join(m.Root, "dev", d.Name)
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		m.t.Fatal(err)
	}
	f, err := os.Create(p) // #nosec G304 -- test temp dir
	if err != nil {
		m.t.Fatal(err)
	}
	defer f.Close()
	if err := f.Truncate(d.Bytes); err != nil {
		m.t.Fatal(err)
	}
	if d.NoGPT {
		return
	}
	var parts []GPTEntry
	for i, p := range d.Parts {
		g := p.GUID
		if g == "" {
			g = fmt.Sprintf("6a0d8c6e-5b7f-4c41-9d0e-%012x", i+1)
		}
		ty := p.Type
		if ty == "" {
			ty = TypeLinux
		}
		parts = append(parts, GPTEntry{Index: p.Num, Type: ty, GUID: g, Name: p.Label,
			First: uint64(p.Start / 512), Last: uint64((p.Start+p.Size)/512 - 1)}) // #nosec G115 -- test values
	}
	dg := d.GUID
	if dg == "" {
		dg = "11111111-2222-4333-8444-555555555555"
	}
	if err := WriteGPT(f, d.Bytes, 512, dg, parts); err != nil {
		m.t.Fatal(err)
	}
}

// GPTEntry is one entry for WriteGPT (LBAs inclusive).
type GPTEntry struct {
	Index       int
	Type, GUID  string
	Name        string
	First, Last uint64
}

// WriteGPT writes a primary GPT (header at LBA 1, 128 entries at LBA 2).
func WriteGPT(w interface {
	WriteAt([]byte, int64) (int, error)
}, diskBytes int64, ss int, diskGUID string, parts []GPTEntry) error {
	const n, esz = 128, 128
	ents := make([]byte, n*esz)
	for _, p := range parts {
		if p.Index < 1 || p.Index > n {
			return fmt.Errorf("bad index %d", p.Index)
		}
		e := ents[(p.Index-1)*esz:]
		tg, err := onboard.ParseGUID(p.Type)
		if err != nil {
			return err
		}
		pg, err := onboard.ParseGUID(p.GUID)
		if err != nil {
			return err
		}
		copy(e[0:], tg[:])
		copy(e[16:], pg[:])
		binary.LittleEndian.PutUint64(e[32:], p.First)
		binary.LittleEndian.PutUint64(e[40:], p.Last)
		for i, c := range utf16.Encode([]rune(p.Name)) {
			binary.LittleEndian.PutUint16(e[56+2*i:], c)
		}
	}
	dg, err := onboard.ParseGUID(diskGUID)
	if err != nil {
		return err
	}
	last := uint64(diskBytes/int64(ss)) - 1 // #nosec G115 -- test values
	h := make([]byte, 92)
	copy(h, "EFI PART")
	binary.LittleEndian.PutUint32(h[8:], 0x00010000)
	binary.LittleEndian.PutUint32(h[12:], 92)
	binary.LittleEndian.PutUint64(h[24:], 1)
	binary.LittleEndian.PutUint64(h[32:], last)
	binary.LittleEndian.PutUint64(h[40:], 34)
	binary.LittleEndian.PutUint64(h[48:], last-33)
	copy(h[56:], dg[:])
	binary.LittleEndian.PutUint64(h[72:], 2)
	binary.LittleEndian.PutUint32(h[80:], n)
	binary.LittleEndian.PutUint32(h[84:], esz)
	binary.LittleEndian.PutUint32(h[88:], crc32.ChecksumIEEE(ents))
	binary.LittleEndian.PutUint32(h[16:], crc32.ChecksumIEEE(h))
	if _, err := w.WriteAt(h, int64(ss)); err != nil {
		return err
	}
	_, err = w.WriteAt(ents, 2*int64(ss))
	return err
}

// Host returns an onboard.Host over the fake tree.
func (m *Machine) Host() *onboard.Host {
	lookup := func(path string, tab map[string]uint64) (string, bool) {
		rel := "/" + strings.TrimPrefix(strings.TrimPrefix(path, m.Root), "/")
		for p := filepath.Clean(rel); ; p = filepath.Dir(p) {
			if _, ok := tab[p]; ok {
				return p, true
			}
			if p == "/" {
				return "", false
			}
		}
	}
	return &onboard.Host{
		Root: m.Root, Euid: func() int { return m.Euid }, GOARCH: m.Arch, Kernel: "6.8.0-45-generic",
		Hostname: func() (string, error) { return "line-pc-07", nil },
		StatDev: func(path string) (uint64, error) {
			p, ok := lookup(path, m.devOf)
			if !ok {
				return 0, fmt.Errorf("no device for %s", path)
			}
			return m.devOf[p], nil
		},
		Statfs: func(path string) (int64, int64, int64, error) {
			p, ok := lookup(path, m.devOf)
			if !ok {
				return 0, 0, 0, fmt.Errorf("no filesystem for %s", path)
			}
			return m.fsOf[p], m.Free, m.Total, nil
		},
		OpenDisk: func(path string) (onboard.DiskReader, error) { return os.Open(path) }, // #nosec G304 -- test temp dir
	}
}

// TegraESRTVersion is the ESRT fw_version of the Tegra fixture (L4T 39.2.1).
const TegraESRTVersion = 0x270201

// MakeTegra turns the machine into a Jetson Orin Nano devkit as sysfs
// shows it: arm64, the devkit's device-tree compatible and the boot
// firmware's ESRT entry at L4T 39.2.1 (fw_version 2556417).
func (m *Machine) MakeTegra() {
	m.Arch = "arm64"
	m.Write("/proc/device-tree/compatible", "nvidia,p3768-0000+p3767-0005\x00nvidia,p3767-0005\x00nvidia,tegra234\x00")
	e := "/sys/firmware/efi/esrt/entries/entry0/"
	m.Write(e+"fw_class", onboard.TegraESRTClass+"\n")
	m.Write(e+"fw_type", "1\n")
	m.Write(e+"fw_version", strconv.Itoa(TegraESRTVersion)+"\n")
	m.Write(e+"last_attempt_status", "0\n")
}

// StandardDisk is a 512 GB NVMe disk with an ESP (/boot/efi) and an ext4
// root (/), the common Ubuntu layout.
func StandardDisk() Disk {
	return Disk{Name: "nvme0n1", Major: 259, Minor: 0, Bytes: 512110190592, Model: "ACME NVMe SSD 512GB", Serial: "SN0001TEST",
		Parts: []Part{
			{Num: 1, Start: 1 * onboard.MiB, Size: 512 * onboard.MiB, Minor: 1, Type: TypeESP,
				GUID: "a1b2c3d4-e5f6-4789-8abc-def012345678", Label: "EFI System Partition",
				FSType: "vfat", Mount: "/boot/efi", FSMagic: 0x4d44},
			{Num: 2, Start: 513 * onboard.MiB, Size: 400 * onboard.GiB, Minor: 2, FSType: "ext4", Mount: "/", FSMagic: 0xef53},
		}}
}
