//go:build linux

package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/qdynamicsco/admrl-cli/internal/onboard"
	"github.com/qdynamicsco/admrl-cli/internal/onboard/onboardtest"
	"github.com/qdynamicsco/admrl-cli/internal/onboard/sqfstest"
)

// Jetson Orin (Tegra234) glue of `admrl onboard` (design 4.1, 14b).

const obBoardID = "acme-orin-nano-8g"

func newTegraFixture(t *testing.T) *obFixture {
	t.Helper()
	f := newOnboardFixture(t)
	f.m.MakeTegra()
	return f
}

// tegraMediaHandoff fakes the installer mount: the ISO holds a zstd rootfs
// squashfs with /etc/admiral-release carrying release (and the driver
// manifest); a squashfs mount fails as on stock JetPack. kexecs counts
// kexec loads (always refused, never real).
func tegraMediaHandoff(t *testing.T, release string, manifest ...string) *int {
	t.Helper()
	man := `{"libraries":{"libnvrm_gpu.so":"ab"}}`
	if len(manifest) > 0 {
		man = manifest[0]
	}
	rootfs := map[string]string{"etc/admiral-release": "L4T_VERSION=\"" + release + "\"\n"}
	if man != "" {
		rootfs["usr/lib/admrl/nvidia/tegra234/manifest.json"] = man
	}
	img := sqfstest.Image(t, sqfstest.Zstd(), rootfs, nil)
	kexecs := 0
	old := onboardNewHandoff
	onboardNewHandoff = func(h *onboard.Host, r *onboard.Report, out io.Writer) *onboard.Handoff {
		x := onboard.NewHandoff(h, r, out)
		x.Run = func(_ context.Context, name string, args ...string) error {
			if name != "mount" {
				return nil
			}
			if args[1] != "iso9660" {
				return errors.New("mount: wrong fs type, bad option, bad superblock")
			}
			dir := args[len(args)-1]
			files := map[string][]byte{"assets/rootfs.squashfs": img, "Image": []byte("k"), "rootfs.cpio": []byte("i")}
			for n, v := range files {
				p := filepath.Join(dir, n)
				_ = os.MkdirAll(filepath.Dir(p), 0o700)
				if err := os.WriteFile(p, v, 0o600); err != nil {
					return err
				}
			}
			return nil
		}
		x.KexecLoad = func(int, int, string, int) error { kexecs++; return os.ErrPermission }
		x.Restart = func(int) error { t.Fatal("restart"); return nil }
		x.Sync = func() {}
		return x
	}
	t.Cleanup(func() { onboardNewHandoff = old })
	return &kexecs
}

// The dry run on a Jetson: start and build carry board, arch and board_id;
// the plan names the board and the firmware's L4T.
func TestOnboardTegraDryRun(t *testing.T) {
	f := newTegraFixture(t)
	code, out, errs := f.run(t, "", "--token", obToken, "--api", f.api.srv.URL, "--board", obBoardID, "--no-capture", "--dry-run")
	if code != 0 {
		t.Fatalf("code %d\n%s\n%s", code, out, errs)
	}
	for _, want := range []string{"arm64, board nvidia-tegra234", "Requesting the installer build (nvidia-tegra234, arm64).",
		"Jetson board " + obBoardID + ", boot firmware L4T 39.2.1 (never changed)", "Dry run: nothing was written."} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if s := f.api.starts[0]; s["board"] != "nvidia-tegra234" || s["arch"] != "arm64" || s["board_id"] != obBoardID {
		t.Fatalf("start body %v", s)
	}
	if b := f.api.builds[0]; len(b) != 3 || b["board"] != "nvidia-tegra234" || b["arch"] != "arm64" || b["board_id"] != obBoardID {
		t.Fatalf("build body %v", b)
	}
}

// x86 requests are unchanged: no board_id in start or build.
func TestOnboardX86RequestsUnchanged(t *testing.T) {
	f := newOnboardFixture(t)
	if code, out, errs := f.run(t, "", "--token", obToken, "--api", f.api.srv.URL, "--no-capture", "--dry-run"); code != 0 {
		t.Fatalf("code %d\n%s\n%s", code, out, errs)
	}
	if _, ok := f.api.starts[0]["board_id"]; ok || f.api.starts[0]["arch"] != "amd64" {
		t.Fatalf("start body %v", f.api.starts[0])
	}
	if b := f.api.builds[0]; len(b) != 2 || b["board"] != "x86" || b["arch"] != "amd64" {
		t.Fatalf("build body %v", b)
	}
	// --board on x86 is refused before any request.
	f = newOnboardFixture(t)
	code, _, errs := f.run(t, "", "--token", obToken, "--api", f.api.srv.URL, "--board", obBoardID, "--dry-run")
	if code != 1 || !strings.Contains(errs, "--board applies to Jetson boards only") || len(f.api.paths) != 0 {
		t.Fatalf("code %d paths %v\n%s", code, f.api.paths, errs)
	}
}

// A Jetson without --board is refused in the preflight, before the token
// is spent.
func TestOnboardTegraNeedsBoard(t *testing.T) {
	f := newTegraFixture(t)
	code, _, errs := f.run(t, "", "--token", obToken, "--api", f.api.srv.URL, "--no-capture", "--dry-run")
	if code != 1 || !strings.Contains(errs, "--board is required on a Jetson") || len(f.api.paths) != 0 {
		t.Fatalf("code %d paths %v\n%s", code, f.api.paths, errs)
	}
	if code, _, errs := f.run(t, "", "--token", obToken, "--board", "bad id"); code != 2 || !strings.Contains(errs, `--board "bad id" is not an Admiral board id`) {
		t.Fatalf("usage: code %d\n%s", code, errs)
	}
}

// The backend's onboard_board_unavailable refusal is shown verbatim.
func TestOnboardBoardUnavailableVerbatim(t *testing.T) {
	f := newTegraFixture(t)
	const msg = `Board "acme-orin-nano-8g" is not available for onboarding; valid boards: nvidia-orin-nano-devkit, nvidia-agx-orin-devkit`
	f.api.buildRefusal = `{"success":false,"msg":"` + strings.ReplaceAll(msg, `"`, `\"`) + `","code":400,"data":{"code":"onboard_board_unavailable"}}`
	code, out, errs := f.run(t, "", "--token", obToken, "--api", f.api.srv.URL, "--board", obBoardID, "--no-capture", "--dry-run")
	if code != 1 || strings.TrimSpace(errs) != "admrl: "+msg {
		t.Fatalf("code %d\n%s\n%q", code, out, errs)
	}
	if f.api.downloads != 0 || f.api.eventStatuses() != "failed" {
		t.Fatalf("downloads %d events %s", f.api.downloads, f.api.eventStatuses())
	}
	// Any other build refusal keeps the "request the installer build" prefix.
	f = newTegraFixture(t)
	f.api.buildRefusal = `{"success":false,"msg":"builder busy","code":400,"data":{"code":"onboard_build_busy"}}`
	if code, _, errs := f.run(t, "", "--token", obToken, "--api", f.api.srv.URL, "--board", obBoardID, "--no-capture", "--dry-run"); code != 1 ||
		!strings.Contains(errs, "request the installer build: builder busy") {
		t.Fatalf("code %d\n%s", code, errs)
	}
}

// An installer built for another L4T major.minor is refused after the
// download and before the capture or any handoff; the message names both.
func TestOnboardTegraL4TMismatch(t *testing.T) {
	f := newTegraFixture(t)
	l := withCapture(t, f)
	f.api.iso = []byte(strings.Repeat("iso-bytes-", 400))
	kexecs := tegraMediaHandoff(t, "38.4.0")
	code, out, errs := f.run(t, "nvme0n1\n", "--token", obToken, "--api", f.api.srv.URL, "--board", obBoardID)
	// The backstop after the download says what was downloaded and how to
	// remove it, never that nothing was changed.
	if code != 1 || !strings.Contains(errs, "the boot firmware runs L4T 39.2.1") || !strings.Contains(errs, "built for L4T 38.4.0") ||
		!strings.Contains(errs, "was downloaded to /var/lib/admrl-onboard/installer.iso") ||
		!strings.Contains(errs, "rm /var/lib/admrl-onboard/installer.iso /var/lib/admrl-onboard/installer.iso.sha256") ||
		strings.Contains(strings.ToLower(errs), "nothing was changed") {
		t.Fatalf("code %d\n%s\n%s", code, out, errs)
	}
	if f.api.downloads == 0 || l.calls != 0 || *kexecs != 0 {
		t.Fatalf("downloads %d captures %d kexecs %d", f.api.downloads, l.calls, *kexecs)
	}
	if _, err := os.Stat(filepath.Join(f.m.Root, "boot/efi/EFI/admrl-onboard")); err == nil {
		t.Fatal("loader staged")
	}
	if left, _ := filepath.Glob(filepath.Join(f.m.Root, onboard.DefaultStageDir, onboard.BallastPrefix+"*")); len(left) != 0 {
		t.Fatalf("ballast left: %v", left)
	}
}

// A build reply naming the installer's L4T release is checked before any
// write: a mismatch refuses with no ballast, no download and no --stage
// write, and says nothing was changed (also in a dry run). A matching one
// is reported as checked in the plan; without one the dry-run plan says
// the check did not run.
func TestOnboardTegraBuildL4T(t *testing.T) {
	t.Run("mismatch in place", func(t *testing.T) {
		f := newTegraFixture(t)
		f.api.iso = []byte(strings.Repeat("iso-bytes-", 400))
		f.api.l4t = "38.4.0"
		kexecs := tegraMediaHandoff(t, "39.2.1")
		code, out, errs := f.run(t, "nvme0n1\n", "--token", obToken, "--api", f.api.srv.URL, "--board", obBoardID, "--no-capture")
		if code != 1 || !strings.Contains(errs, "the boot firmware runs L4T 39.2.1") || !strings.Contains(errs, "built for L4T 38.4.0") ||
			!strings.Contains(errs, "Nothing was changed") {
			t.Fatalf("code %d\n%s\n%s", code, out, errs)
		}
		if f.api.downloads != 0 || *kexecs != 0 || strings.Contains(out, "ERASES") { // refused before the plan
			t.Fatalf("downloads %d kexecs %d\n%s", f.api.downloads, *kexecs, out)
		}
		if _, err := os.Stat(filepath.Join(f.m.Root, onboard.DefaultStageDir)); err == nil {
			t.Fatal("stage directory written")
		}
	})
	t.Run("mismatch --stage", func(t *testing.T) {
		f := newTegraFixture(t)
		f.m.AddDisk(onboardtest.Disk{Name: "sdb", Major: 8, Minor: 16, Bytes: 256 * onboard.MiB, NoGPT: true})
		dev := filepath.Join(f.m.Root, "dev/sdb")
		before, _ := os.ReadFile(dev)
		f.api.iso = []byte(strings.Repeat("iso-bytes-", 400))
		f.api.l4t = "38.4"
		tegraMediaHandoff(t, "39.2.1")
		code, out, errs := f.run(t, "nvme0n1\n", "--token", obToken, "--api", f.api.srv.URL, "--board", obBoardID, "--no-capture", "--stage", "sdb")
		if code != 1 || !strings.Contains(errs, "built for L4T 38.4") || f.api.downloads != 0 {
			t.Fatalf("code %d downloads %d\n%s\n%s", code, f.api.downloads, out, errs)
		}
		if after, _ := os.ReadFile(dev); !bytes.Equal(before, after) {
			t.Fatal("--stage disk written")
		}
	})
	t.Run("unreadable release falls back to the media check", func(t *testing.T) {
		// A malformed server value is not a mismatch: it warns and the
		// session goes on (the token is not burned for it).
		f := newTegraFixture(t)
		f.api.l4t = "39.2.1-rc"
		code, out, errs := f.run(t, "", "--token", obToken, "--api", f.api.srv.URL, "--board", obBoardID, "--no-capture", "--dry-run")
		if code != 0 || !strings.Contains(errs, `warning: the installer build's l4t_release "39.2.1-rc" is not readable`) ||
			!strings.Contains(errs, "checked against the boot firmware (L4T 39.2.1) after the download") ||
			strings.Contains(out, "(checked)") || !strings.Contains(out, "does not give a usable L4T release") {
			t.Fatalf("code %d\n%s\n%s", code, out, errs)
		}
		if strings.Contains(f.api.eventStatuses(), "failed") {
			t.Fatalf("session failed: %s", f.api.eventStatuses())
		}
		// A real run downloads, and the media check is the one that decides.
		f = newTegraFixture(t)
		f.api.l4t = "39.2.1-rc"
		f.api.iso = []byte(strings.Repeat("iso-bytes-", 400))
		tegraMediaHandoff(t, "38.4.0")
		code, out, errs = f.run(t, "nvme0n1\n", "--token", obToken, "--api", f.api.srv.URL, "--board", obBoardID, "--no-capture")
		if code != 1 || f.api.downloads == 0 || !strings.Contains(errs, "built for L4T 38.4.0") || !strings.Contains(errs, "not readable") {
			t.Fatalf("code %d downloads %d\n%s\n%s", code, f.api.downloads, out, errs)
		}
	})
	t.Run("dry run mismatch", func(t *testing.T) {
		f := newTegraFixture(t)
		f.api.l4t = "38.4.0"
		code, out, errs := f.run(t, "", "--token", obToken, "--api", f.api.srv.URL, "--board", obBoardID, "--no-capture", "--dry-run")
		if code != 1 || !strings.Contains(errs, "built for L4T 38.4.0") || strings.Contains(out, "Dry run: nothing was written") {
			t.Fatalf("code %d\n%s\n%s", code, out, errs)
		}
	})
	t.Run("dry run match", func(t *testing.T) {
		f := newTegraFixture(t)
		f.api.l4t = "39.2.4"
		code, out, errs := f.run(t, "", "--token", obToken, "--api", f.api.srv.URL, "--board", obBoardID, "--no-capture", "--dry-run")
		if code != 0 || !strings.Contains(out, "The installer build is for L4T 39.2.4, which matches the firmware (checked)") {
			t.Fatalf("code %d\n%s\n%s", code, out, errs)
		}
	})
	t.Run("dry run without release", func(t *testing.T) {
		f := newTegraFixture(t)
		code, out, errs := f.run(t, "", "--token", obToken, "--api", f.api.srv.URL, "--board", obBoardID, "--no-capture", "--dry-run")
		if code != 0 || !strings.Contains(out, "this dry run did not") || strings.Contains(out, "(checked)") {
			t.Fatalf("code %d\n%s\n%s", code, out, errs)
		}
	})
}

// --board follows the backend's board_id rule (at most 64 of letters,
// digits, '.', '_', '-') before anything is sent.
func TestOnboardBoardIDRule(t *testing.T) {
	f := newTegraFixture(t)
	code, _, errs := f.run(t, "", "--token", obToken, "--api", f.api.srv.URL, "--board", strings.Repeat("a", 65), "--no-capture", "--dry-run")
	if code != 2 || !strings.Contains(errs, "is not an Admiral board id (1 to 64 letters, digits, '.', '_' or '-')") || len(f.api.paths) != 0 {
		t.Fatalf("code %d paths %v\n%s", code, f.api.paths, errs)
	}
	if code, out, errs := f.run(t, "", "--token", obToken, "--api", f.api.srv.URL, "--board", strings.Repeat("a", 64), "--no-capture", "--dry-run"); code != 0 {
		t.Fatalf("64 characters: code %d\n%s\n%s", code, out, errs)
	}
}

// A matching installer passes the check and the capture gets the media's
// driver libraries.
func TestOnboardTegraMediaToCapture(t *testing.T) {
	f := newTegraFixture(t)
	l := withCapture(t, f)
	f.api.iso = []byte(strings.Repeat("iso-bytes-", 400))
	tegraMediaHandoff(t, "39.2.1")
	code, out, errs := f.run(t, "nvme0n1\n", "--token", obToken, "--api", f.api.srv.URL, "--board", obBoardID)
	if !strings.Contains(out, "Installer L4T 39.2.1 matches the boot firmware (L4T 39.2.1).") {
		t.Fatalf("code %d\n%s\n%s", code, out, errs)
	}
	if l.calls == 0 || strings.Join(l.opts.TegraLibs, ",") != "libnvrm_gpu.so" {
		t.Fatalf("captures %d opts %+v\n%s\n%s", l.calls, l.opts, out, errs)
	}
	// The x86 capture options carry no Tegra libraries.
	r := &onboardRun{f: &onboardFlags{}, h: f.m.Host(), rep: &onboard.Report{}}
	if r.captureOptions().TegraLibs != nil {
		t.Fatal("x86 capture got Tegra libraries")
	}
}

// Media without the driver manifest refuses the capture before it runs
// (--no-capture is the way out).
func TestOnboardTegraNoManifestRefusesCapture(t *testing.T) {
	f := newTegraFixture(t)
	l := withCapture(t, f)
	f.api.iso = []byte(strings.Repeat("iso-bytes-", 400))
	kexecs := tegraMediaHandoff(t, "39.2.1", "")
	code, out, errs := f.run(t, "nvme0n1\n", "--token", obToken, "--api", f.api.srv.URL, "--board", obBoardID)
	if code != 1 || !strings.Contains(errs, "the installer has no NVIDIA driver manifest") || !strings.Contains(errs, "--no-capture") {
		t.Fatalf("code %d\n%s\n%s", code, out, errs)
	}
	if l.calls != 0 || *kexecs != 0 {
		t.Fatalf("captures %d kexecs %d", l.calls, *kexecs)
	}
}

// An installer root filesystem the CLI cannot read stops the run before
// the capture and the handoff, and says what failed and that nothing else
// was written.
func TestOnboardTegraUnreadableMedia(t *testing.T) {
	f := newTegraFixture(t)
	l := withCapture(t, f)
	f.api.iso = []byte(strings.Repeat("iso-bytes-", 400))
	kexecs := tegraMediaHandoff(t, "39.2.1")
	fake := onboardNewHandoff
	onboardNewHandoff = func(h *onboard.Host, r *onboard.Report, out io.Writer) *onboard.Handoff {
		x := fake(h, r, out)
		inner := x.Run
		x.Run = func(ctx context.Context, name string, args ...string) error {
			if err := inner(ctx, name, args...); err != nil || name != "mount" {
				return err
			}
			return os.WriteFile(filepath.Join(args[len(args)-1], "assets/rootfs.squashfs"), bytes.Repeat([]byte("x"), 4096), 0o600)
		}
		return x
	}
	code, out, errs := f.run(t, "nvme0n1\n", "--token", obToken, "--api", f.api.srv.URL, "--board", obBoardID)
	if code != 1 || !strings.Contains(errs, "read the installer: read the installer root filesystem assets/rootfs.squashfs: not a squashfs image") ||
		!strings.Contains(errs, "nothing else was changed") {
		t.Fatalf("code %d\n%s\n%s", code, out, errs)
	}
	if l.calls != 0 || *kexecs != 0 {
		t.Fatalf("captures %d kexecs %d", l.calls, *kexecs)
	}
}
