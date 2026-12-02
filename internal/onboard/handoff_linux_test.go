//go:build linux

package onboard

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

type fakeSys struct {
	calls   []string
	kexecFn func(cmdline string) error
	cmdline string
	restart []int
}

func newFakeHandoff(t *testing.T, root string, r *Report) (*Handoff, *fakeSys) {
	t.Helper()
	fs := &fakeSys{}
	h := &Host{Root: root, Statfs: func(string) (int64, int64, int64, error) { return 0x4d44, 400 * MiB, 512 * MiB, nil }}
	x := &Handoff{Host: h, Report: r, Out: &bytes.Buffer{},
		Run: func(_ context.Context, name string, args ...string) error {
			fs.calls = append(fs.calls, name+" "+strings.Join(args, " "))
			if name == "mount" {
				dir := args[len(args)-1]
				if err := os.WriteFile(filepath.Join(dir, "bzImage"), []byte("MZkernel"), 0o600); err != nil {
					return err
				}
				return os.WriteFile(filepath.Join(dir, "rootfs.cpio"), []byte("070701initrd"), 0o600)
			}
			return nil
		},
		KexecLoad: func(k, i int, cmdline string, flags int) error {
			fs.calls = append(fs.calls, "kexec_file_load")
			fs.cmdline = cmdline
			if fs.kexecFn != nil {
				return fs.kexecFn(cmdline)
			}
			return nil
		},
		Restart: func(cmd int) error {
			fs.calls = append(fs.calls, "restart")
			fs.restart = append(fs.restart, cmd)
			return nil
		},
		Sync:     func() { fs.calls = append(fs.calls, "sync") },
		LookPath: func(string) (string, error) { return "", errors.New("not found") },
	}
	return x, fs
}

func TestExtractAndKexec(t *testing.T) {
	root := t.TempDir()
	x, fs := newFakeHandoff(t, root, &Report{})
	st := &Staged{InstallerPath: "/dev/sdb", InstallerOffset: MiB, InstallerSize: 5000, Cmdline: "rw admrl.onboard=1,0,4096,ab"}
	b, err := x.Extract(context.Background(), st)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs.calls) < 2 || !strings.HasPrefix(fs.calls[0], "mount -t iso9660 -o ro,loop,offset=1048576,sizelimit=5000 "+filepath.Join(root, "/dev/sdb")+" ") ||
		!strings.HasPrefix(fs.calls[1], "umount ") {
		t.Fatalf("calls %q", fs.calls)
	}
	if k, _ := os.ReadFile(b.Kernel); string(k) != "MZkernel" || b.Initrd != filepath.Join(root, WorkDir, "rootfs.cpio") {
		t.Fatalf("%+v", b)
	}
	fs.calls = nil
	if err := x.Kexec(b); err == nil || !strings.Contains(err.Error(), "returned") {
		t.Fatalf("kexec: %v", err)
	}
	if strings.Join(fs.calls, ",") != "kexec_file_load,sync,restart" || fs.restart[0] != unix.LINUX_REBOOT_CMD_KEXEC || fs.cmdline != st.Cmdline {
		t.Fatalf("calls %v restart %#x", fs.calls, fs.restart)
	}
	fs.calls, fs.kexecFn = nil, func(string) error { return unix.ENOSYS }
	if err := x.Kexec(b); !errors.Is(err, ErrKexecLoad) || len(fs.calls) != 1 {
		t.Fatalf("refused load: %v %v", err, fs.calls)
	}
	// In place: no offset options.
	fs.calls = nil
	if _, err := x.Extract(context.Background(), &Staged{InstallerPath: "/var/lib/admrl-onboard/installer.iso"}); err != nil || len(fs.calls) == 0 ||
		!strings.Contains(fs.calls[0], "-o ro,loop "+root+"/var/lib/") {
		t.Fatalf("%v %q", err, fs.calls)
	}
}

// Under systemd the switch goes through `systemctl kexec`, never the
// system call: only systemd disarms the hardware watchdog it holds before
// the kexec (stock JetPack: Tegra WDT, 2 min; the installer kernel cannot
// feed it and the board resets mid-install).
func TestKexecUnderSystemd(t *testing.T) {
	root := t.TempDir()
	x, fs := newFakeHandoff(t, root, &Report{})
	b, err := x.Extract(context.Background(), &Staged{InstallerPath: "/var/lib/admrl-onboard/installer.iso", Cmdline: "rw admrl.onboard=1,0,4096,ab"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "run/systemd/system"), 0o755); err != nil {
		t.Fatal(err)
	}
	x.LookPath = func(string) (string, error) { return "/usr/bin/systemctl", nil }
	fs.calls = nil
	if err := x.Kexec(b); err != nil {
		t.Fatalf("kexec: %v", err)
	}
	if strings.Join(fs.calls, ",") != "kexec_file_load,sync,systemctl kexec" || len(fs.restart) != 0 || !x.Loaded {
		t.Fatalf("calls %v restart %v loaded %v", fs.calls, fs.restart, x.Loaded)
	}
	// systemd without systemctl: refuse rather than kexec past systemd.
	x.LookPath = func(string) (string, error) { return "", errors.New("not found") }
	fs.calls = nil
	if err := x.Kexec(b); err == nil || errors.Is(err, ErrKexecLoad) || len(fs.restart) != 0 {
		t.Fatalf("no systemctl: %v calls %v restart %v", err, fs.calls, fs.restart)
	}
	// systemctl kexec refused: an error, still no system call.
	x.LookPath = func(string) (string, error) { return "/usr/bin/systemctl", nil }
	x.Run = func(_ context.Context, name string, args ...string) error {
		fs.calls = append(fs.calls, name+" "+strings.Join(args, " "))
		return errors.New("Failed to start kexec.target")
	}
	fs.calls = nil
	if err := x.Kexec(b); err == nil || !strings.Contains(err.Error(), "kexec.target") || len(fs.restart) != 0 {
		t.Fatalf("refused: %v calls %v restart %v", err, fs.calls, fs.restart)
	}
}

func TestInstallBootNext(t *testing.T) {
	root := t.TempDir()
	g, _ := ParseGUID(testGUID)
	r := &Report{EFIVars: "/sys/firmware/efi/efivars", ESP: &ESP{Mount: "/boot/efi", PartNum: 1, StartLBA: 2048, SizeLBA: 1048576, GUID: g}}
	vars := filepath.Join(root, r.EFIVars)
	if err := os.MkdirAll(vars, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"Boot0000", "Boot0001", "Boot0003", "BootOrder", "Boot0002-00000000-0000-0000-0000-000000000000"} {
		name := n
		if !strings.Contains(n, "-") {
			name += "-" + EFIGlobalGUID
		}
		if err := os.WriteFile(filepath.Join(vars, name), []byte{7, 0, 0, 0}, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(vars, "BootNext-"+EFIGlobalGUID), []byte{7, 0, 0, 0, 1, 0}, 0o644); err != nil {
		t.Fatal(err)
	}
	x, fs := newFakeHandoff(t, root, r)
	work := filepath.Join(root, "work")
	_ = os.MkdirAll(work, 0o700)
	b := &Boot{Kernel: filepath.Join(work, "bzImage"), Initrd: filepath.Join(work, "rootfs.cpio"), Cmdline: "rw admrl.onboard=1,0,4096,ab"}
	_ = os.WriteFile(b.Kernel, []byte("MZkernel"), 0o600)
	_ = os.WriteFile(b.Initrd, []byte("070701"), 0o600)

	e, err := x.InstallBootNext(b)
	if err != nil {
		t.Fatal(err)
	}
	if e.Num != 2 || e.KernelPath != `\EFI\admrl-onboard\bzImage` {
		t.Fatalf("%+v", e)
	}
	if k, _ := os.ReadFile(filepath.Join(root, "boot/efi/EFI/admrl-onboard/bzImage")); string(k) != "MZkernel" {
		t.Fatal("kernel not on the ESP")
	}
	got, _ := os.ReadFile(filepath.Join(vars, BootVarName(2)))
	opt, _ := KernelLoadOption(BootDescription, 1, 2048, 1048576, g, `\EFI\admrl-onboard\bzImage`,
		`initrd=\EFI\admrl-onboard\rootfs.cpio rw admrl.onboard=1,0,4096,ab`)
	if !bytes.Equal(got, append([]byte{7, 0, 0, 0}, opt...)) {
		t.Fatalf("Boot0002 % x", got)
	}
	if len(got) < 4 || LoadOptionDescription(got[4:]) != BootDescription {
		t.Fatal("description")
	}
	next, _ := os.ReadFile(filepath.Join(vars, "BootNext-"+EFIGlobalGUID))
	if !bytes.Equal(next, []byte{7, 0, 0, 0, 2, 0}) {
		t.Fatalf("BootNext % x", next)
	}
	if err := x.RestartFirmware(context.Background()); err != nil || fs.restart[len(fs.restart)-1] != unix.LINUX_REBOOT_CMD_RESTART {
		t.Fatalf("restart: %v %v", err, fs.restart)
	}
	x.LookPath = func(string) (string, error) { return "/usr/bin/systemctl", nil }
	fs.calls = nil
	if err := x.RestartFirmware(context.Background()); err != nil || strings.Join(fs.calls, ",") != "sync,systemctl reboot" {
		t.Fatalf("systemctl: %v %v", err, fs.calls)
	}

	x.Host.Statfs = func(string) (int64, int64, int64, error) { return 0x4d44, 100, 512 * MiB, nil }
	if _, err := x.InstallBootNext(b); err == nil || !strings.Contains(err.Error(), "has 100 bytes free") {
		t.Fatalf("full ESP: %v", err)
	}
	x.Report = &Report{BootNextWhy: "efivarfs is not mounted"}
	if _, err := x.InstallBootNext(b); err == nil || !strings.Contains(err.Error(), "efivarfs is not mounted") {
		t.Fatalf("no ESP: %v", err)
	}
}

func TestFreeBootNum(t *testing.T) {
	d := t.TempDir()
	if n, err := FreeBootNum(d); err != nil || n != 0 {
		t.Fatalf("%d %v", n, err)
	}
	for _, n := range []string{"Boot0000", "Boot000a", "Boot0001"} {
		_ = os.WriteFile(filepath.Join(d, n+"-"+EFIGlobalGUID), nil, 0o644)
	}
	if n, _ := FreeBootNum(d); n != 2 {
		t.Fatalf("%d", n)
	}
	if _, err := FreeBootNum(filepath.Join(d, "missing")); err == nil {
		t.Fatal("missing dir")
	}
}

func TestStageRejectsUnknownExtra(t *testing.T) {
	s := &Stager{Host: &Host{}, Report: &Report{}, Extra: []StageFile{{Name: "notes", Path: "/x"}}}
	if _, err := s.Stage(context.Background()); err == nil || !strings.Contains(err.Error(), "unknown staged file") {
		t.Fatal(err)
	}
	s.Extra = nil
	if _, err := s.Stage(context.Background()); err == nil || !strings.Contains(err.Error(), "preflight") {
		t.Fatal(err)
	}
}
