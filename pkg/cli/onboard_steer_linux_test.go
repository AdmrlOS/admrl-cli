//go:build linux

package cli

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/qdynamicsco/admrl-cli/internal/onboard"
	"golang.org/x/sys/unix"
)

// The in-place capture steered on a real filesystem image mounted as the
// stage directory (root and ADMRL_ONBOARD_LOOP_TEST=1, onboard-priv): the
// capture and kit land above Admiral's partitions and no ballast is left;
// a filesystem with no room above them refuses before the capture; one
// without FIEMAP warns, runs unsteered and fails before the download.
func TestOnboardWriteCaptureSteeredLoop(t *testing.T) {
	if os.Getenv("ADMRL_ONBOARD_LOOP_TEST") != "1" || os.Geteuid() != 0 {
		t.Skip("set ADMRL_ONBOARD_LOOP_TEST=1 and run as root (onboard-priv container)")
	}
	old := onboardSteerOn
	onboardSteerOn = func(string, *onboard.BlockDev) bool { return true }
	t.Cleanup(func() { onboardSteerOn = old })
	run := func(t *testing.T, mount func(dir string)) (*onboardRun, *fakeLayer, string, []onboard.StageFile, error) {
		f := newOnboardFixture(t)
		l := withCapture(t, f)
		h := f.m.Host()
		rep := onboard.Preflight(h, onboard.Options{})
		h.Statfs = func(p string) (int64, int64, int64, error) {
			var s unix.Statfs_t
			err := unix.Statfs(p, &s)
			return 0, int64(s.Bavail) * s.Bsize, int64(s.Blocks) * s.Bsize, err // #nosec G115 -- test
		}
		part := *rep.StagePart
		part.Start = 0 // the image is the whole "partition"
		rep.StagePart = &part
		dir := filepath.Join(f.m.Root, "var/lib/admrl-onboard")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		mount(dir)
		t.Cleanup(func() { _ = unix.Unmount(dir, 0) })
		var out, errb lockedBuf
		r := &onboardRun{e: &Env{stdout: &out, stderr: &errb}, f: &onboardFlags{}, h: h, rep: rep, sess: startFixtureSession(t, f), capture: true,
			captureEst: 64 * onboard.MiB, captureUnpackedEst: 128 * onboard.MiB}
		if err := r.collectKit(context.Background()); err != nil {
			t.Fatal(err)
		}
		files, err := r.writeCapture(context.Background(), onboard.BuildDownload{Size: onboard.MiB})
		if left, _ := filepath.Glob(filepath.Join(dir, onboard.BallastPrefix+"*")); len(left) != 0 {
			t.Fatalf("ballast left: %v", left)
		}
		return r, l, errb.String(), files, err
	}
	image := func(t *testing.T, size string) func(string) {
		return func(dir string) {
			img := filepath.Join(t.TempDir(), "fs.img")
			for _, c := range [][]string{{"truncate", "-s", size, img}, {"mkfs.ext4", "-q", "-F", img}, {"mount", "-o", "loop", img, dir}} {
				if out, err := exec.Command(c[0], c[1:]...).CombinedOutput(); err != nil { // #nosec G204 -- test
					t.Fatalf("%v: %v %s", c, err, out)
				}
			}
		}
	}

	t.Run("steered", func(t *testing.T) {
		r, _, _, files, err := run(t, image(t, "12G"))
		if err != nil {
			t.Fatal(err)
		}
		floor := onboard.SteerFloor(r.steerHead(), r.captureUnpackedEst)
		for _, x := range files {
			fl, err := os.Open(x.Path)
			if err != nil {
				t.Fatal(err)
			}
			fe, err := onboard.Fiemap(fl)
			_ = fl.Close()
			if err != nil || len(fe) == 0 {
				t.Fatalf("%s: %v", x.Name, err)
			}
			for _, e := range fe {
				if int64(e.Physical) < floor { // #nosec G115 -- test
					t.Fatalf("%s at byte %d, below %d", x.Name, e.Physical, floor)
				}
			}
			t.Logf("%s at byte %d, floor %d", x.Name, fe[0].Physical, floor)
		}
	})
	t.Run("no room above", func(t *testing.T) {
		_, l, _, _, err := run(t, image(t, "3G"))
		if err == nil || !strings.Contains(err.Error(), "cannot be written high enough") || l.calls != 0 {
			t.Fatalf("calls %d: %v", l.calls, err)
		}
	})
	t.Run("no FIEMAP", func(t *testing.T) {
		r, l, errs, _, err := run(t, func(dir string) {
			if err := unix.Mount("tmpfs", dir, "tmpfs", 0, "size=256m"); err != nil {
				t.Fatal(err)
			}
		})
		if err == nil || l.calls != 1 || !strings.Contains(errs, "warning: cannot steer the capture") || !strings.Contains(errs, "The capture files were deleted") {
			t.Fatalf("calls %d: %v\n%s", l.calls, err, errs)
		}
		for _, p := range r.captureFiles {
			if _, err := os.Stat(p); err == nil {
				t.Fatalf("%s left", p)
			}
		}
	})
}
