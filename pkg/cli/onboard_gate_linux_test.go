//go:build linux

package cli

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/qdynamicsco/admrl-cli/internal/onboard"
	"github.com/qdynamicsco/admrl-cli/internal/onboard/onboardtest"
)

// --stage gets the main-size gate against the target disk before anything
// is written (addendum E8).
func TestOnboardStageMainGate(t *testing.T) {
	f := newOnboardFixture(t)
	withCapture(t, f)
	f.m.AddDisk(onboardtest.Disk{Name: "sdb", Major: 8, Minor: 16, Bytes: 1 << 40, NoGPT: true})
	f.m.Total, f.m.Free = 600*onboard.GiB, 100*onboard.GiB // 500 GiB used: unpacks to more than the 477 GiB target
	code, out, errs := f.run(t, "", "--token", obToken, "--api", f.api.srv.URL, "--stage", "/dev/sdb", "--dry-run")
	if code != 1 || !strings.Contains(errs, "/dev/nvme0n1 (476.9 GiB) is too small for this capture") || !strings.Contains(errs, "--exclude") {
		t.Fatalf("code %d\n%s\n%s", code, out, errs)
	}
	f.m.Total = 300 * onboard.GiB
	if code, out, errs := f.run(t, "", "--token", obToken, "--api", f.api.srv.URL, "--stage", "/dev/sdb", "--dry-run"); code != 0 {
		t.Fatalf("200 GiB used: code %d\n%s\n%s", code, out, errs)
	}
}

// The estimate counts every walked mount, also on other disks (E9).
func TestOnboardEstimateCountsEveryMount(t *testing.T) {
	f := newOnboardFixture(t)
	withCapture(t, f)
	f.m.AddDisk(onboardtest.Disk{Name: "sdc", Major: 8, Minor: 32, Bytes: 2 << 40, Parts: []onboardtest.Part{
		{Num: 1, Start: onboard.MiB, Size: 1 << 40, Minor: 33, FSType: "xfs", Mount: "/srv/data", FSMagic: 0x58465342}}})
	f.m.AddDisk(onboardtest.Disk{Name: "sdd", Major: 8, Minor: 48, Bytes: 2 << 40, Parts: []onboardtest.Part{
		{Num: 1, Start: onboard.MiB, Size: 1 << 40, Minor: 49, FSType: "ext4", Mount: "/mnt/backup", FSMagic: 0xef53}}}) // /mnt: persistent data included
	f.m.Total = 600 * onboard.GiB
	f.m.Free = 550 * onboard.GiB // 50 GiB used on each filesystem
	code, out, errs := f.run(t, "", "--token", obToken, "--api", f.api.srv.URL, "--dry-run")
	if code != 0 || !strings.Contains(out, "Captures this system first (estimated 90.0 GiB)") {
		t.Fatalf("code %d\n%s\n%s", code, out, errs)
	}
}

// Large sparse files are refused in the preflight (dry run too), with
// --exclude or --include-sparse as the fix (E10).
func TestOnboardSparseRefusal(t *testing.T) {
	f := newOnboardFixture(t)
	l := withCapture(t, f)
	var scanned []onboard.CaptureOptions
	old := onboardScanSparse
	onboardScanSparse = func(_ context.Context, o onboard.CaptureOptions) ([]onboard.SparseFile, error) {
		scanned = append(scanned, o)
		return []onboard.SparseFile{{Path: "/srv/vm.img", Size: 100 * onboard.GiB, Data: onboard.GiB}}, nil
	}
	t.Cleanup(func() { onboardScanSparse = old })
	code, _, errs := f.run(t, "", "--token", obToken, "--api", f.api.srv.URL, "--dry-run")
	if code != 1 || !strings.Contains(errs, "/srv/vm.img: 100.0 GiB, 1.0 GiB of data") || !strings.Contains(errs, "--include-sparse") {
		t.Fatalf("code %d\n%s", code, errs)
	}
	if len(scanned) != 1 || scanned[0].Root != f.m.Root {
		t.Fatalf("scan %+v", scanned)
	}
	code, _, errs = f.run(t, "", "--token", obToken, "--api", f.api.srv.URL, "--dry-run", "--include-sparse")
	if code != 0 || len(scanned) != 1 {
		t.Fatalf("--include-sparse: code %d scans %d\n%s", code, len(scanned), errs)
	}
	onboardScanSparse = func(context.Context, onboard.CaptureOptions) ([]onboard.SparseFile, error) {
		return nil, errors.New("read /srv: permission denied")
	}
	if code, _, errs := f.run(t, "", "--token", obToken, "--api", f.api.srv.URL, "--dry-run"); code != 1 || !strings.Contains(errs, "check for sparse files: read /srv") {
		t.Fatalf("scan error: code %d\n%s", code, errs)
	}
	if l.calls != 0 {
		t.Fatal("captured on a dry run")
	}
	if code, _, errs := f.run(t, "", "--token", obToken, "--no-capture", "--include-sparse"); code != 2 || !strings.Contains(errs, "--include-sparse only applies to the capture") {
		t.Fatalf("usage: code %d\n%s", code, errs)
	}
	// The flag reaches the layer writer.
	r := &onboardRun{f: &onboardFlags{includeSparse: true}, h: f.m.Host(), rep: &onboard.Report{}}
	if !r.captureOptions().IncludeSparse {
		t.Fatal("IncludeSparse not passed on")
	}
}

// The head of main comes from the staged ISO; without a readable layout
// the larger legacy boot slot size is assumed.
func TestOnboardMainHead(t *testing.T) {
	f := newOnboardFixture(t)
	h := f.m.Host()
	rep := onboard.Preflight(h, onboard.Options{})
	var errb lockedBuf
	r := &onboardRun{e: &Env{stdout: io.Discard, stderr: &errb}, f: &onboardFlags{}, h: h, rep: rep}
	layout := ""
	failISO := false
	old := onboardNewHandoff
	onboardNewHandoff = func(h *onboard.Host, r *onboard.Report, out io.Writer) *onboard.Handoff {
		x := onboard.NewHandoff(h, r, out)
		x.Run = func(_ context.Context, name string, args ...string) error {
			if name != "mount" {
				return nil
			}
			dir := args[len(args)-1]
			switch {
			case failISO:
				return errors.New("mount: no loop device")
			case args[1] == "iso9660":
				_ = os.MkdirAll(filepath.Join(dir, "assets"), 0o700)
				return os.WriteFile(filepath.Join(dir, "assets/rootfs.squashfs"), []byte("hsqs"), 0o600)
			case layout != "":
				_ = os.MkdirAll(filepath.Join(dir, "etc/admrl"), 0o700)
				return os.WriteFile(filepath.Join(dir, "etc/admrl/partition-layout.json"), []byte(layout), 0o600)
			default: // the mount point is reused: no layout means no file
				_ = os.Remove(filepath.Join(dir, "etc/admrl/partition-layout.json"))
			}
			return nil
		}
		return x
	}
	t.Cleanup(func() { onboardNewHandoff = old })
	st := &onboard.Staged{InstallerPath: onboard.DefaultStageDir + "/installer.iso"}
	layout = `{"boot_bytes":629145600}`
	if got := r.mainHead(context.Background(), st); got != onboard.AdmiralHeadBytes {
		t.Fatalf("600 MiB layout: %d", got)
	}
	layout = `{"boot_bytes":1073741824}`
	if got := r.mainHead(context.Background(), st); got != onboard.HeadBytes(onboard.LargeBootBytes) {
		t.Fatalf("1 GiB layout: %d", got)
	}
	layout = `{"boot_bytes":2147483648}` // above 1 GiB: honoured
	if got := r.mainHead(context.Background(), st); got != onboard.HeadBytes(2*onboard.GiB) || errb.String() != "" {
		t.Fatalf("2 GiB layout: %d %q", got, errb.String())
	}
	layout = ""
	if got := r.mainHead(context.Background(), st); got != onboard.HeadBytes(onboard.LargeBootBytes) ||
		!strings.Contains(errb.String(), "warning: the installer image has no /etc/admrl/partition-layout.json; assuming 1 GiB boot slots") {
		t.Fatalf("no layout: %d %q", got, errb.String())
	}
	failISO = true
	if got := r.mainHead(context.Background(), st); got != onboard.HeadBytes(onboard.LargeBootBytes) ||
		!strings.Contains(errb.String(), "warning: cannot read the installer's partition layout") {
		t.Fatalf("mount failure: %d %q", got, errb.String())
	}
}

// In place, the capture stops before the stage filesystem drops below 5
// percent free plus what the installer and the kit still need (E9), and
// its files are removed.
func TestOnboardCaptureSpaceGuard(t *testing.T) {
	f := newOnboardFixture(t)
	l := withCapture(t, f)
	h := f.m.Host()
	rep := onboard.Preflight(h, onboard.Options{})
	var errb lockedBuf
	r := &onboardRun{e: &Env{stdout: io.Discard, stderr: &errb}, f: &onboardFlags{}, h: h, rep: rep, sess: startFixtureSession(t, f), capture: true}
	if err := r.collectKit(context.Background()); err != nil {
		t.Fatal(err)
	}
	// 200 GiB filesystem: keep 10 GiB, plus a 5 GiB installer still to
	// download, the kit and one check interval.
	f.m.Free = 15 * onboard.GiB
	_, err := r.writeCapture(context.Background(), onboard.BuildDownload{Size: 5 * onboard.GiB})
	if err == nil || !strings.Contains(err.Error(), "would drop below 5 percent free") {
		t.Fatalf("%v", err)
	}
	if _, serr := os.Stat(filepath.Join(f.m.Root, onboard.DefaultStageDir, "capture.tar")); serr == nil {
		t.Fatal("capture file left")
	}
	f.m.Free = 16 * onboard.GiB
	if err := r.collectKit(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := r.writeCapture(context.Background(), onboard.BuildDownload{Size: 5 * onboard.GiB}); err != nil || l.calls != 2 {
		t.Fatalf("enough room: %v", err)
	}

	// The guard itself: checks on the first write and every 64 MiB, keeps
	// failing once it failed, passes WriteAt and Seek through.
	fh, err := os.Create(filepath.Join(t.TempDir(), "c")) // #nosec G304 -- test temp dir
	if err != nil {
		t.Fatal(err)
	}
	defer fh.Close()
	checks, fail := 0, false
	g := &spaceGuard{f: fh, check: func() error {
		checks++
		if fail {
			return errors.New("full")
		}
		return nil
	}}
	chunk := make([]byte, 32*onboard.MiB)
	for i := 0; i < 3; i++ {
		if _, err := g.Write(chunk); err != nil {
			t.Fatal(err)
		}
	}
	if checks != 2 {
		t.Fatalf("checks %d after 96 MiB", checks)
	}
	if _, err := g.WriteAt([]byte("hdr"), 0); err != nil {
		t.Fatal(err)
	}
	if off, err := g.Seek(0, io.SeekCurrent); err != nil || off != 96*onboard.MiB {
		t.Fatalf("seek %d %v", off, err)
	}
	fail = true
	if _, err := g.Write(chunk); err != nil {
		t.Fatal("checked before the interval")
	}
	if _, err := g.Write(chunk); err == nil {
		t.Fatal("full filesystem accepted")
	}
	if _, err := g.Write([]byte("x")); err == nil {
		t.Fatal("guard recovered")
	}
	r.h = &onboard.Host{Root: f.m.Root, Statfs: func(string) (int64, int64, int64, error) { return 0, 0, 0, errors.New("statfs failed") }}
	if err := r.checkStageFree(0); err == nil || !strings.Contains(err.Error(), "check the free space") {
		t.Fatal(err)
	}
	r.h = &onboard.Host{}
	if r.checkStageFree(0) != nil {
		t.Fatal("no statfs")
	}
}
