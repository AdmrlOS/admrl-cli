//go:build linux

package cli

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/qdynamicsco/admrl-cli/internal/onboard"
	"github.com/qdynamicsco/admrl-cli/pkg/api"
)

// fakeLayer stands in for the layer writer: it writes a small archive and
// reports one adjustment and one exclusion.
type fakeLayer struct {
	calls int
	opts  onboard.CaptureOptions
	fail  error
}

func (l *fakeLayer) Write(_ context.Context, w io.Writer, kit *onboard.KitBuilder, opts onboard.CaptureOptions) (onboard.CaptureResult, error) {
	l.calls++
	l.opts = opts
	if l.fail != nil {
		return onboard.CaptureResult{}, l.fail
	}
	kit.AddAdjustment("/etc/fstab", onboard.AdjustMoved, []byte("UUID=x / ext4 defaults 0 1\n"))
	kit.AddExcluded("/srv/cache")
	n, err := io.WriteString(w, "docker-save-archive")
	return onboard.CaptureResult{ImageRef: "admrl.local/pre-admiral:line-pc-07-20261105", Systemd: true, Bytes: int64(n), UnpackedBytes: 4096,
		DiffID: "sha256:" + strings.Repeat("a", 64), Digest: "sha256:" + strings.Repeat("b", 64)}, err
}

// withCapture turns capture on in the fixture with a fake layer writer and
// fake kit tools for the standard disk.
func withCapture(t *testing.T, f *obFixture) *fakeLayer {
	t.Helper()
	f.api.capture = true
	l := &fakeLayer{}
	oldNew, oldRun, oldStop := onboard.NewLayerWriter, onboardKitRun, onboardStopUnit
	onboard.NewLayerWriter = func() onboard.LayerWriter { return l }
	onboardKitRun = func(_ context.Context, name string, args ...string) ([]byte, error) {
		switch name + " " + strings.Join(args, " ") {
		case "blkid -o export /dev/nvme0n1p1":
			return []byte("UUID=A1B2-C3D4\nTYPE=vfat\n"), nil
		case "blkid -o export /dev/nvme0n1p2":
			return []byte("UUID=9a8b7c6d-5e4f-4a3b-9c2d-1e0f9a8b7c6d\nTYPE=ext4\n"), nil
		case "dumpe2fs -h /dev/nvme0n1p2":
			return []byte("Filesystem features:      has_journal extent 64bit\nInode size:               256\nBlock size:               4096\n"), nil
		}
		return nil, fmt.Errorf("unexpected %s %v", name, args)
	}
	onboardStopUnit = func(context.Context, string) error { return nil }
	t.Cleanup(func() { onboard.NewLayerWriter, onboardKitRun, onboardStopUnit = oldNew, oldRun, oldStop })
	return l
}

func TestOnboardCaptureDryRun(t *testing.T) {
	f := newOnboardFixture(t)
	l := withCapture(t, f)
	code, out, errs := f.run(t, "", "--token", obToken, "--api", f.api.srv.URL, "--dry-run", "--exclude", "/srv/cache", "--capture-stop", "plant-gateway.service")
	if code != 0 {
		t.Fatalf("code %d\n%s\n%s", code, out, errs)
	}
	for _, want := range []string{"Captures this system first (estimated 60.0 GiB) as the pre-admiral workload", "left out: /srv/cache",
		"stops before the capture (left stopped): plant-gateway.service", "Dry run: nothing was written."} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if l.calls != 0 || f.api.downloads != 0 || len(f.api.composes) != 0 {
		t.Fatalf("dry run captured (%d) or downloaded (%d) or configured (%d)", l.calls, f.api.downloads, len(f.api.composes))
	}
	if _, err := os.Stat(filepath.Join(f.m.Root, "var/lib/admrl-onboard")); err == nil {
		t.Fatal("dry run created the stage directory")
	}
}

func TestOnboardCaptureRefusals(t *testing.T) {
	t.Run("signatures required", func(t *testing.T) {
		f := newOnboardFixture(t)
		l := withCapture(t, f)
		f.api.signatures = true
		code, _, errs := f.run(t, "", "--token", obToken, "--api", f.api.srv.URL, "--yes")
		want := `fleet "Plant A (pre-admiral)" requires signed images; the captured OS cannot run there. Use --no-capture, or a fleet without required signatures`
		if code != 1 || !strings.Contains(errs, want) || l.calls != 0 || f.api.eventStatuses() != "failed" {
			t.Fatalf("code %d events %s\n%s", code, f.api.eventStatuses(), errs)
		}
		// --no-capture onboards into that fleet.
		code, _, errs = f.run(t, "", "--token", obToken, "--api", f.api.srv.URL, "--dry-run", "--no-capture")
		if code != 0 {
			t.Fatalf("--no-capture: code %d\n%s", code, errs)
		}
	})
	t.Run("no layer writer", func(t *testing.T) {
		f := newOnboardFixture(t)
		withCapture(t, f)
		onboard.NewLayerWriter = nil
		code, _, errs := f.run(t, "", "--token", obToken, "--api", f.api.srv.URL, "--yes")
		if code != 1 || !strings.Contains(errs, "capture is not available in this build; rerun with --no-capture") || f.api.downloads != 0 {
			t.Fatalf("code %d\n%s", code, errs)
		}
		for _, p := range f.api.paths {
			if strings.HasSuffix(p, "/build") {
				t.Fatalf("build requested before the refusal: %v", f.api.paths)
			}
		}
	})
	t.Run("no space", func(t *testing.T) {
		f := newOnboardFixture(t)
		withCapture(t, f)
		f.m.Free = 50 * onboard.GiB // used 150 GiB, estimate 90 GiB
		code, _, errs := f.run(t, "", "--token", obToken, "--api", f.api.srv.URL, "--dry-run")
		if code != 1 || !strings.Contains(errs, "not enough free space on /var/lib/admrl-onboard for the capture") {
			t.Fatalf("code %d\n%s", code, errs)
		}
	})
}

func TestOnboardCaptureUsage(t *testing.T) {
	f := newOnboardFixture(t)
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--no-capture", "--tty"}, "--tty only applies to the capture"},
		{[]string{"--no-capture", "--exclude", "/srv"}, "--exclude only applies to the capture"},
		{[]string{"--exclude", "srv"}, `--exclude "srv": give a clean absolute path`},
		{[]string{"--include", "/mnt/../etc"}, `--include "/mnt/../etc"`},
		{[]string{"--capture-stop", "a b"}, "is not a systemd unit name"},
		{[]string{"--devices", "/dev/ttyUSB0,/etc/shadow"}, `"/etc/shadow" must be a device path under /dev`},
	} {
		code, _, errs := f.run(t, "", append([]string{"--token", obToken}, c.args...)...)
		if code != 2 || !strings.Contains(errs, c.want) {
			t.Errorf("%v: code %d\n%s", c.args, code, errs)
		}
	}
	if len(f.api.paths) != 0 {
		t.Fatal("API called on a usage error")
	}
}

// The capture step itself, in place: capture.tar and kit.tar under the
// stage directory, the compose, then the configuration route.
func TestOnboardWriteCaptureInPlace(t *testing.T) {
	f := newOnboardFixture(t)
	l := withCapture(t, f)
	h := f.m.Host()
	rep := onboard.Preflight(h, onboard.Options{})
	var out, errb lockedBuf
	fl := &onboardFlags{exclude: []string{"/srv/cache"}, devices: []string{"/dev/ttyUSB0"}, tty: true, captureStop: []string{"plant-gateway.service"}}
	sess := startFixtureSession(t, f)
	r := &onboardRun{e: &Env{stdout: &out, stderr: &errb}, f: fl, h: h, rep: rep, sess: sess, capture: true}
	var stopped []string
	onboardStopUnit = func(_ context.Context, u string) error { stopped = append(stopped, u); return nil }
	if err := r.collectKit(context.Background()); err != nil {
		t.Fatal(err)
	}
	files, err := r.writeCapture(context.Background(), onboard.BuildDownload{Size: onboard.MiB})
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(f.m.Root, "var/lib/admrl-onboard")
	if len(files) != 2 || files[0].Name != onboard.FileCapture || files[0].Path != filepath.Join(dir, "capture.tar") || files[1].Path != filepath.Join(dir, "kit.tar") {
		t.Fatalf("%+v", files)
	}
	if b, _ := os.ReadFile(files[0].Path); string(b) != "docker-save-archive" {
		t.Fatalf("capture %q", b)
	}
	if st, err := os.Stat(files[1].Path); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("kit mode %v %v", st, err)
	}
	if l.opts.Root != f.m.Root || l.opts.Hostname != "line-pc-07" || len(l.opts.Exclude) != 1 || strings.Join(stopped, ",") != "plant-gateway.service" {
		t.Fatalf("opts %+v stopped %v", l.opts, stopped)
	}
	kf, err := os.Open(files[1].Path)
	if err != nil {
		t.Fatal(err)
	}
	defer kf.Close()
	tr := tar.NewReader(kf)
	var names []string
	var kitJSON string
	for {
		hd, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, hd.Name)
		if hd.Name == "kit.json" {
			b, _ := io.ReadAll(tr)
			kitJSON = string(b)
		}
	}
	if strings.Join(names, ",") != "kit.json,esp.tar,originals/,originals/etc/,originals/etc/fstab" {
		t.Fatalf("kit entries %v", names)
	}
	for _, want := range []string{`"imageRef": "admrl.local/pre-admiral:line-pc-07-20261105"`, `"systemd": true`, `"original": "originals/etc/fstab"`,
		`"/srv/cache"`, `"mount": "/"`, `"esp": 1`} {
		if !strings.Contains(kitJSON, want) {
			t.Errorf("kit.json lacks %s:\n%s", want, kitJSON)
		}
	}
	compose := string(r.compose)
	for _, want := range []string{"image: admrl.local/pre-admiral:current", "systemd: true", "tty: true", "- /dev/ttyUSB0", "network_mode: host"} {
		if !strings.Contains(compose, want) {
			t.Errorf("compose lacks %q:\n%s", want, compose)
		}
	}
	if err := r.configure(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f.api.composes) != 1 || f.api.composes[0] != compose || !strings.Contains(out.String(), "pre-admiral fleet fl-pre and run configuration cfg-1") {
		t.Fatalf("%v\n%s", f.api.composes, out.String())
	}
	// A refused compose prints every error and warning with its path.
	f.api.config = func(w http.ResponseWriter, _ string) {
		w.WriteHeader(400)
		_, _ = io.WriteString(w, `{"success":false,"code":400,"msg":"compose_invalid","data":{"code":"compose_invalid","errors":[{"path":"services.pre-admiral.devices[0]","message":"device not allowed"},{"path":"x-admrl.version","message":"must be 1"}],"warnings":[{"path":"services.pre-admiral.tty","message":"pseudo-terminal"}]}}`)
	}
	err = r.configure(context.Background())
	if err == nil || !strings.Contains(err.Error(), "services.pre-admiral.devices[0]: device not allowed") || !strings.Contains(err.Error(), "x-admrl.version: must be 1") ||
		!strings.Contains(errb.String(), "warning: services.pre-admiral.tty: pseudo-terminal") {
		t.Fatalf("%v\n%s", err, errb.String())
	}
	// A failed layer write leaves no capture files behind.
	l.fail = errors.New("disk full")
	if _, err := r.writeCapture(context.Background(), onboard.BuildDownload{Size: onboard.MiB}); err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "capture.tar")); err == nil {
		t.Fatal("partial capture left")
	}
}

func startFixtureSession(t *testing.T, f *obFixture) *onboard.Session {
	t.Helper()
	c, err := api.New(f.api.srv.URL, "admrl-test")
	if err != nil {
		t.Fatal(err)
	}
	s, err := onboard.Start(context.Background(), c, obToken, onboard.HostInfo{Hostname: "line-pc-07"})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// A failure after the capture (here the installer download) deletes
// capture.tar and kit.tar, a copy of the whole system, and says so once;
// the installer stays for a rerun. An earlier session's installer.iso is
// not counted or resumed as this build's.
func TestOnboardStageFailureRemovesCapture(t *testing.T) {
	f := newOnboardFixture(t)
	l := withCapture(t, f)
	oldAttempts := onboard.DownloadAttempts
	onboard.DownloadAttempts = 1
	t.Cleanup(func() { onboard.DownloadAttempts = oldAttempts })
	dir := filepath.Join(f.m.Root, "var/lib/admrl-onboard")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	stale := strings.Repeat("b", 64)
	if err := os.WriteFile(filepath.Join(dir, onboard.InstallerName), []byte("an earlier session's installer"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, onboard.InstallerSumName), []byte(stale+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errs := f.run(t, "", "--token", obToken, "--api", f.api.srv.URL, "--yes")
	if code != 1 || l.calls != 1 || f.api.downloads != 1 || !strings.Contains(errs, "download the installer") {
		t.Fatalf("code %d calls %d downloads %d\n%s\n%s", code, l.calls, f.api.downloads, out, errs)
	}
	for _, n := range []string{"capture.tar", "kit.tar"} {
		if _, err := os.Stat(filepath.Join(dir, n)); err == nil {
			t.Errorf("%s left after the failed download", n)
		}
	}
	msg := "The capture files were deleted from /var/lib/admrl-onboard; the installer stays there for a rerun."
	if strings.Count(errs, "The capture files were deleted") != 1 || !strings.Contains(errs, msg) {
		t.Fatalf("want %q once:\n%s", msg, errs)
	}
	if !strings.HasSuffix(f.api.eventStatuses(), "failed") {
		t.Fatalf("events %s", f.api.eventStatuses())
	}
	// The stale installer was emptied and now belongs to this build.
	if st, err := os.Stat(filepath.Join(dir, onboard.InstallerName)); err != nil || st.Size() != 0 {
		t.Fatalf("installer %v %v", st, err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, onboard.InstallerSumName)); strings.TrimSpace(string(b)) != obSHA {
		t.Fatalf("sidecar %q", b)
	}
}
