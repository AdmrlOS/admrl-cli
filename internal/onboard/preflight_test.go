package onboard_test

import (
	"strings"
	"testing"

	"github.com/qdynamicsco/admrl-cli/internal/onboard"
	"github.com/qdynamicsco/admrl-cli/internal/onboard/onboardtest"
)

const (
	magicExt4  = 0xef53
	magicXFS   = 0x58465342
	magicBtrfs = 0x9123683e
)

func standard(t *testing.T) *onboardtest.Machine {
	t.Helper()
	m := onboardtest.New(t)
	m.AddDisk(onboardtest.StandardDisk())
	return m
}

func problems(r *onboard.Report) string { return strings.Join(r.Problems, "\n") }

func wantProblem(t *testing.T, r *onboard.Report, sub string) {
	t.Helper()
	if !strings.Contains(problems(r), sub) {
		t.Fatalf("want a problem containing %q, got:\n%s", sub, problems(r))
	}
}

func TestPreflightStandardMachine(t *testing.T) {
	m := standard(t)
	r := onboard.Preflight(m.Host(), onboard.Options{})
	if len(r.Problems) != 0 || len(r.Warnings) != 0 {
		t.Fatalf("problems %v warnings %v", r.Problems, r.Warnings)
	}
	if r.Target == nil || r.Target.Path != "/dev/nvme0n1" || r.Target.Serial != "SN0001TEST" || r.Target.Model != "ACME NVMe SSD 512GB" {
		t.Fatalf("target %+v", r.Target)
	}
	if r.StagePart == nil || r.StagePart.Name != "nvme0n1p2" || r.StagePart.Start != 513*onboard.MiB || r.StageFS != "ext4" {
		t.Fatalf("stage %+v", r.StagePart)
	}
	if r.Handoff != onboard.HandoffKexec || !r.KexecOK || !r.BootNextOK {
		t.Fatalf("handoff %s kexec=%v bootnext=%v (%s)", r.Handoff, r.KexecOK, r.BootNextOK, r.BootNextWhy)
	}
	e := r.ESP
	if e == nil || e.Mount != "/boot/efi" || e.PartNum != 1 || e.StartLBA != 2048 || e.SizeLBA != 1048576 ||
		onboard.GUIDString(e.GUID) != "a1b2c3d4-e5f6-4789-8abc-def012345678" {
		t.Fatalf("esp %+v", e)
	}
	h := r.Host
	if h.Hostname != "line-pc-07" || h.OSRelease != "Ubuntu 24.04.1 LTS" || h.MachineID != "0123456789abcdef0123456789abcdef" ||
		h.Arch != "amd64" || h.Board != "x86" || h.Disk != "/dev/nvme0n1" || h.Kernel == "" {
		t.Fatalf("host %+v", h)
	}
	if r.MemTotal != 16384000*1024 {
		t.Fatalf("mem %d", r.MemTotal)
	}
	parts := r.Target.Partitions
	if len(parts) != 2 || parts[0].Mount != "/boot/efi" || parts[0].Label != "EFI System Partition" || parts[1].FSType != "ext4" {
		t.Fatalf("parts %+v", parts)
	}
	if r.Err() != nil {
		t.Fatal(r.Err())
	}
}

func TestPreflightRefusals(t *testing.T) {
	cases := []struct {
		name string
		edit func(m *onboardtest.Machine)
		opt  onboard.Options
		want string
	}{
		{"not root", func(m *onboardtest.Machine) { m.Euid = 1000 }, onboard.Options{}, "run as root"},
		{"arm64", func(m *onboardtest.Machine) { m.Arch = "arm64" }, onboard.Options{}, "this arm64 machine is not a supported Jetson Orin"},
		{"bios", func(m *onboardtest.Machine) { m.Remove("/sys/firmware/efi") }, onboard.Options{}, "did not boot with UEFI"},
		{"secure boot", func(m *onboardtest.Machine) {
			m.Write("/sys/firmware/efi/efivars/SecureBoot-"+onboard.EFIGlobalGUID, "\x06\x00\x00\x00\x01")
		}, onboard.Options{}, "Secure Boot is on"},
		{"btrfs", func(m *onboardtest.Machine) { m.SetPathDev("/", 259, 2, magicBtrfs) }, onboard.Options{}, "is on btrfs"},
		{"disk missing", nil, onboard.Options{Disk: "sdz"}, "/dev/sdz is not a disk"},
		{"partition as disk", nil, onboard.Options{Disk: "/dev/nvme0n1p2"}, "is a partition"},
		{"stage is target", nil, onboard.Options{Stage: "nvme0n1"}, "--stage /dev/nvme0n1 is the target disk"},
		{"4kn disk", func(m *onboardtest.Machine) {
			m.Write("/sys/devices/pci0000:00/block/nvme0n1/queue/logical_block_size", "4096\n")
		}, onboard.Options{}, "the target disk uses 4096-byte sectors; onboard supports 512-byte sectors only"},
		{"kexec forced", func(m *onboardtest.Machine) { m.Write("/proc/sys/kernel/kexec_load_disabled", "1") },
			onboard.Options{Handoff: "kexec"}, "--handoff kexec: kexec is disabled"},
		{"no handoff", func(m *onboardtest.Machine) {
			m.Write("/sys/kernel/security/lockdown", "none [integrity] confidentiality")
			m.Remove("/proc/self/mountinfo")
		}, onboard.Options{}, "no way to start the installer: kernel lockdown is active"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := standard(t)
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

func TestPreflightDiskShapes(t *testing.T) {
	t.Run("removable and small", func(t *testing.T) {
		m := onboardtest.New(t)
		d := onboardtest.StandardDisk()
		d.Removable, d.Bytes = true, 8*onboard.GiB
		d.Parts[1].Size = 7 * onboard.GiB
		m.AddDisk(d)
		r := onboard.Preflight(m.Host(), onboard.Options{})
		wantProblem(t, r, "removable media")
		wantProblem(t, r, "needs a disk of at least 16.0 GiB")
	})
	t.Run("already admiral", func(t *testing.T) {
		m := onboardtest.New(t)
		d := onboardtest.StandardDisk()
		d.Parts = append(d.Parts, onboardtest.Part{Num: 3, Start: 401 * onboard.GiB, Size: onboard.GiB, Minor: 3, Label: "ADMRL-DATA"})
		m.AddDisk(d)
		wantProblem(t, onboard.Preflight(m.Host(), onboard.Options{}), "already runs Admiral")
	})
	t.Run("lvm root", func(t *testing.T) {
		m := onboardtest.New(t)
		d := onboardtest.StandardDisk()
		d.Parts[1].Mount = ""
		m.AddDisk(d)
		m.AddDisk(onboardtest.Disk{Name: "dm-0", Major: 253, Minor: 0, Bytes: 400 * onboard.GiB, NoGPT: true})
		m.AddMount(253, 0, "/", "ext4", "/dev/mapper/vg-root", false)
		m.SetPathDev("/", 253, 0, magicExt4)
		r := onboard.Preflight(m.Host(), onboard.Options{})
		wantProblem(t, r, "/ is on a device-mapper device")
		// With --disk the target is known, but in-place staging is still refused.
		r = onboard.Preflight(m.Host(), onboard.Options{Disk: "nvme0n1"})
		wantProblem(t, r, "is on a device-mapper device (LVM, dm-crypt/LUKS or similar) (/dev/dm-0)")
		// --stage on a spare disk passes.
		m.AddDisk(onboardtest.Disk{Name: "sdb", Major: 8, Minor: 16, Bytes: 32 * onboard.GiB, Removable: true, NoGPT: true})
		r = onboard.Preflight(m.Host(), onboard.Options{Disk: "/dev/nvme0n1", Stage: "/dev/sdb"})
		if len(r.Problems) != 0 || r.StageDisk == nil || r.StageDisk.Name != "sdb" || r.StagePart != nil {
			t.Fatalf("%v %+v", r.Problems, r.StageDisk)
		}
	})
	t.Run("stage dir on another disk", func(t *testing.T) {
		m := standard(t)
		m.AddDisk(onboardtest.Disk{Name: "sda", Major: 8, Minor: 0, Bytes: 1000 * onboard.GiB, Parts: []onboardtest.Part{
			{Num: 1, Start: onboard.MiB, Size: 900 * onboard.GiB, Minor: 1, FSType: "xfs", Mount: "/var", FSMagic: magicXFS}}})
		r := onboard.Preflight(m.Host(), onboard.Options{})
		wantProblem(t, r, "is on /dev/sda, not on the target disk /dev/nvme0n1")
		r = onboard.Preflight(m.Host(), onboard.Options{Disk: "sda"})
		if len(r.Problems) != 0 || r.StagePart.Name != "sda1" || r.StageFS != "xfs" {
			t.Fatalf("%v %+v", r.Problems, r.StagePart)
		}
	})
	t.Run("stage in use", func(t *testing.T) {
		m := standard(t)
		m.AddDisk(onboardtest.Disk{Name: "sdb", Major: 8, Minor: 16, Bytes: 32 * onboard.GiB, Parts: []onboardtest.Part{
			{Num: 1, Start: onboard.MiB, Size: 31 * onboard.GiB, Minor: 17, FSType: "vfat", Mount: "/media/usb", FSMagic: 0x4d44}}})
		wantProblem(t, onboard.Preflight(m.Host(), onboard.Options{Stage: "sdb"}), "is in use (/media/usb is mounted on it)")
		m.Write("/proc/swaps", "Filename Type Size Used Priority\n/dev/sdc1 partition 1 0 -2\n")
		m.AddDisk(onboardtest.Disk{Name: "sdc", Major: 8, Minor: 32, Bytes: 32 * onboard.GiB, NoGPT: true})
		wantProblem(t, onboard.Preflight(m.Host(), onboard.Options{Stage: "sdc"}), "in use as swap")
		wantProblem(t, onboard.Preflight(m.Host(), onboard.Options{Stage: "loop0"}), "is not a disk")
	})
}

func TestPreflightHandoffChoice(t *testing.T) {
	t.Run("lockdown uses bootnext", func(t *testing.T) {
		m := standard(t)
		m.Write("/sys/kernel/security/lockdown", "none [integrity] confidentiality")
		r := onboard.Preflight(m.Host(), onboard.Options{})
		if r.Handoff != onboard.HandoffBootNext || r.KexecOK || !strings.Contains(r.KexecWhy, "lockdown") || len(r.Problems) != 0 {
			t.Fatalf("%s %v %s", r.Handoff, r.Problems, r.KexecWhy)
		}
	})
	t.Run("nvidia prefers bootnext and sets the board", func(t *testing.T) {
		m := standard(t)
		m.Write("/sys/module/nvidia/refcnt", "3\n")
		m.Write("/sys/bus/pci/devices/0000:00:02.0/vendor", "0x8086\n")
		m.Write("/sys/bus/pci/devices/0000:00:02.0/class", "0x030000\n")
		m.Write("/sys/bus/pci/devices/0000:01:00.1/vendor", "0x10de\n")
		m.Write("/sys/bus/pci/devices/0000:01:00.1/class", "0x040300\n") // NVIDIA audio: not a GPU
		r := onboard.Preflight(m.Host(), onboard.Options{})
		if r.Host.Board != onboard.BoardX86 {
			t.Fatalf("board %s", r.Host.Board)
		}
		m.Write("/sys/bus/pci/devices/0000:01:00.0/vendor", "0x10de\n")
		m.Write("/sys/bus/pci/devices/0000:01:00.0/class", "0x030200\n")
		r = onboard.Preflight(m.Host(), onboard.Options{})
		if r.Host.Board != onboard.BoardX86Nvidia || r.Handoff != onboard.HandoffBootNext || !r.KexecOK || !r.PreferBootNext {
			t.Fatalf("%s %s", r.Host.Board, r.Handoff)
		}
		if r = onboard.Preflight(m.Host(), onboard.Options{Handoff: "kexec"}); r.Handoff != onboard.HandoffKexec || len(r.Problems) != 0 {
			t.Fatalf("forced kexec: %s %v", r.Handoff, r.Problems)
		}
	})
	t.Run("read-only efivarfs", func(t *testing.T) {
		m := onboardtest.New(t)
		m.ClearMounts()
		m.AddMount(0, 30, "/sys/firmware/efi/efivars", "efivarfs", "efivarfs", true)
		m.AddDisk(onboardtest.StandardDisk())
		r := onboard.Preflight(m.Host(), onboard.Options{Handoff: "bootnext"})
		wantProblem(t, r, "efivarfs is mounted read-only")
	})
	t.Run("no esp", func(t *testing.T) {
		m := onboardtest.New(t)
		d := onboardtest.StandardDisk()
		d.Parts[0].Type = onboardtest.TypeLinux // vfat at /boot/efi, but not an ESP
		m.AddDisk(d)
		r := onboard.Preflight(m.Host(), onboard.Options{})
		if r.Handoff != onboard.HandoffKexec || r.BootNextOK || !strings.Contains(r.BootNextWhy, "no mounted EFI System Partition") {
			t.Fatalf("%s %s", r.Handoff, r.BootNextWhy)
		}
	})
	t.Run("bad flag", func(t *testing.T) {
		wantProblem(t, onboard.Preflight(standard(t).Host(), onboard.Options{Handoff: "pxe"}), "--handoff must be")
	})
}

func TestPreflightStaticIPWarning(t *testing.T) {
	m := standard(t)
	m.Remove("/run/systemd/netif/leases/2")
	r := onboard.Preflight(m.Host(), onboard.Options{})
	if len(r.Warnings) != 1 || !strings.Contains(r.Warnings[0], "no DHCP lease found for eth0") || len(r.Problems) != 0 {
		t.Fatalf("%v", r.Warnings)
	}
	m.Write("/var/lib/NetworkManager/internal-1234-eth0.lease", "x")
	if r = onboard.Preflight(m.Host(), onboard.Options{}); len(r.Warnings) != 0 {
		t.Fatalf("NetworkManager lease not seen: %v", r.Warnings)
	}
	m.Write("/proc/net/route", "Iface\tDestination\n")
	if r = onboard.Preflight(m.Host(), onboard.Options{}); len(r.Warnings) != 1 || !strings.Contains(r.Warnings[0], "no default route") {
		t.Fatalf("%v", r.Warnings)
	}
}

func TestCheckSize(t *testing.T) {
	m := standard(t)
	h := m.Host()
	r := onboard.Preflight(h, onboard.Options{})
	if p := onboard.CheckSize(h, r, 2*onboard.GiB, 0); len(p) != 0 {
		t.Fatal(p)
	}
	m.Write("/proc/meminfo", "MemTotal:        2000000 kB\n")
	if p := onboard.CheckSize(h, r, 2*onboard.GiB, 0); len(p) != 1 || !strings.Contains(p[0], "not enough memory") {
		t.Fatal(p)
	}
	m.Write("/proc/meminfo", "MemTotal:       16384000 kB\n")
	m.Free, m.Total = 12*onboard.GiB, 200*onboard.GiB // 5 percent of 200 GiB is 10 GiB
	if p := onboard.CheckSize(h, r, 3*onboard.GiB, 0); len(p) != 1 || !strings.Contains(p[0], "not enough free space") {
		t.Fatal(p)
	}
	// A resumed download needs only the rest.
	if p := onboard.CheckSize(h, r, 3*onboard.GiB, 2*onboard.GiB); len(p) != 0 {
		t.Fatal(p)
	}
	m.AddDisk(onboardtest.Disk{Name: "sdb", Major: 8, Minor: 16, Bytes: 2 * onboard.GiB, NoGPT: true})
	r = onboard.Preflight(h, onboard.Options{Stage: "sdb"})
	if p := onboard.CheckSize(h, r, 3*onboard.GiB, 0); len(p) != 1 || !strings.Contains(p[0], "--stage /dev/sdb is 2.0 GiB") {
		t.Fatal(p)
	}
}

func TestMkdevRoundTrip(t *testing.T) {
	m := onboardtest.New(t)
	m.AddDisk(onboardtest.Disk{Name: "nvme1n1", Major: 259, Minor: 300, Bytes: 32 * onboard.GiB, NoGPT: true})
	b, err := m.Host().ResolveDev(onboard.Mkdev(259, 300))
	if err != nil || b.Name != "nvme1n1" || b.Disk != "nvme1n1" || b.Partition != 0 || b.Size != 32*onboard.GiB {
		t.Fatalf("%v %+v", err, b)
	}
	if _, err := m.Host().ResolveDev(onboard.Mkdev(1, 2)); err == nil {
		t.Fatal("unknown device resolved")
	}
}
