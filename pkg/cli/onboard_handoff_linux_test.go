//go:build linux

package cli

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/qdynamicsco/admrl-cli/internal/onboard"
	"golang.org/x/sys/unix"
)

// The handoff glue: kexec first, BootNext when the kernel refuses the
// load, never a real kexec or restart.
func TestOnboardHandoffFallback(t *testing.T) {
	for _, forced := range []bool{false, true} {
		f := newOnboardFixture(t)
		h := f.m.Host()
		rep := onboard.Preflight(h, onboard.Options{})
		if rep.Handoff != onboard.HandoffKexec || !rep.BootNextOK {
			t.Fatalf("%s %s", rep.Handoff, rep.BootNextWhy)
		}
		var restarts []int
		var calls []string
		old := onboardNewHandoff
		onboardNewHandoff = func(h *onboard.Host, r *onboard.Report, out io.Writer) *onboard.Handoff {
			x := onboard.NewHandoff(h, r, out)
			x.Run = func(_ context.Context, name string, args ...string) error {
				calls = append(calls, name)
				if name == "mount" {
					dir := args[len(args)-1]
					_ = os.WriteFile(filepath.Join(dir, "bzImage"), []byte("MZ"), 0o600)
					_ = os.WriteFile(filepath.Join(dir, "rootfs.cpio"), []byte("0707"), 0o600)
				}
				return nil
			}
			x.KexecLoad = func(int, int, string, int) error { calls = append(calls, "kexec"); return unix.ENOSYS }
			x.Restart = func(cmd int) error { restarts = append(restarts, cmd); return nil }
			x.Sync = func() {}
			x.LookPath = func(string) (string, error) { return "", os.ErrNotExist }
			return x
		}
		t.Cleanup(func() { onboardNewHandoff = old })
		var out, errb lockedBuf
		e := &Env{stdout: &out, stderr: &errb}
		fl := &onboardFlags{}
		if forced {
			fl.handoff = onboard.HandoffKexec
		}
		r := &onboardRun{e: e, f: fl, h: h, rep: rep}
		err := r.handoff(context.Background(), &onboard.Staged{InstallerPath: "/var/lib/admrl-onboard/installer.iso", Cmdline: "rw admrl.onboard=1,0,4096,ab"})
		boot0 := filepath.Join(f.m.Root, "sys/firmware/efi/efivars", onboard.BootVarName(0))
		_, statErr := os.Stat(boot0)
		if forced {
			// Nothing can start the installer: run() deletes the capture.
			if err == nil || !strings.Contains(err.Error(), "kexec load refused") || len(restarts) != 0 || statErr == nil || r.handedOff {
				t.Fatalf("forced kexec: %v %v", err, restarts)
			}
			continue
		}
		if err != nil || !r.handedOff { // BootNext is set: the capture must stay
			t.Fatal(err, r.handedOff)
		}
		if strings.Join(calls, ",") != "mount,umount,kexec" || len(restarts) != 1 || restarts[0] != unix.LINUX_REBOOT_CMD_RESTART {
			t.Fatalf("calls %v restarts %#x", calls, restarts)
		}
		if statErr != nil || !strings.Contains(errb.String(), "falling back to a UEFI BootNext restart") ||
			!strings.Contains(out.String(), "Boot entry Boot0000") {
			t.Fatalf("no BootNext entry: %v\n%s\n%s", statErr, out.String(), errb.String())
		}
		if _, err := os.Stat(filepath.Join(f.m.Root, "boot/efi/EFI/admrl-onboard/rootfs.cpio")); err != nil {
			t.Fatal("initramfs not on the ESP")
		}
	}
}

// Ctrl-C at the prompt cancels without writing; the session records it.
func TestOnboardInterruptedAtPrompt(t *testing.T) {
	f := newOnboardFixture(t)
	h := f.m.Host()
	rep := onboard.Preflight(h, onboard.Options{})
	pr, pw := io.Pipe()
	defer pw.Close()
	var out, errb lockedBuf
	r := &onboardRun{e: &Env{stdin: pr, stdout: &out, stderr: &errb}, f: &onboardFlags{}, h: h, rep: rep}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if ok, err := r.confirm(ctx); ok || err == nil {
		t.Fatalf("confirm after cancel: %v %v", ok, err)
	}
	if err := r.interrupted(); exitCode(err) != 130 || !strings.Contains(errb.String(), "Cancelled. The machine keeps running this system.") ||
		!strings.Contains(errb.String(), "run the command again to resume") {
		t.Fatalf("%v\n%s", err, errb.String())
	}
}
