//go:build linux

package cli

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/qdynamicsco/admrl-cli/internal/onboard"
	"github.com/qdynamicsco/admrl-cli/internal/onboard/onboardtest"
)

// slowLayer is a layer writer that takes a while, so the progress events
// have time to fire.
type slowLayer struct {
	fakeLayer
	wait time.Duration
}

func (l *slowLayer) Write(ctx context.Context, w io.Writer, kit *onboard.KitBuilder, opts onboard.CaptureOptions) (onboard.CaptureResult, error) {
	time.Sleep(l.wait)
	return l.fakeLayer.Write(ctx, w, kit, opts)
}

func (a *obAPI) captureBeats() (beats []map[string]any) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, e := range a.events {
		if m, _ := e["message"].(string); strings.HasPrefix(m, "capturing the running system:") {
			beats = append(beats, e)
		}
	}
	return beats
}

// While the capture runs the CLI posts a progress event every
// onboardCaptureEvery (addendum F3), on the stage filesystem and on a raw
// --stage device, and none after the capture returned.
func TestOnboardCaptureHeartbeat(t *testing.T) {
	old := onboardCaptureEvery
	onboardCaptureEvery = 15 * time.Millisecond
	t.Cleanup(func() { onboardCaptureEvery = old })
	for _, raw := range []bool{false, true} {
		f := newOnboardFixture(t)
		withCapture(t, f)
		slow := &slowLayer{wait: 150 * time.Millisecond}
		onboard.NewLayerWriter = func() onboard.LayerWriter { return slow }
		opts := onboard.Options{}
		if raw {
			f.m.AddDisk(onboardtest.Disk{Name: "sdb", Major: 8, Minor: 16, Bytes: 256 * onboard.MiB, NoGPT: true})
			opts.Stage = "sdb"
		}
		h := f.m.Host()
		rep := onboard.Preflight(h, opts)
		var errb lockedBuf
		r := &onboardRun{e: &Env{stdout: io.Discard, stderr: &errb}, f: &onboardFlags{}, h: h, rep: rep, sess: startFixtureSession(t, f), capture: true, captureEst: onboard.GiB}
		if err := r.collectKit(context.Background()); err != nil {
			t.Fatal(err)
		}
		if _, err := r.writeCapture(context.Background(), onboard.BuildDownload{Size: onboard.MiB}); err != nil {
			t.Fatalf("raw=%v: %v", raw, err)
		}
		beats := f.api.captureBeats()
		if len(beats) < 3 {
			t.Fatalf("raw=%v: %d heartbeat events in 150 ms at 15 ms", raw, len(beats))
		}
		for _, b := range beats {
			if b["status"] != onboard.EventBuilding || b["percent"] != float64(8) || b["progress"] != true || !strings.Contains(b["message"].(string), "(estimated 1.0 GiB)") {
				t.Fatalf("raw=%v: heartbeat %v", raw, b)
			}
		}
		n := len(beats)
		time.Sleep(60 * time.Millisecond)
		if got := len(f.api.captureBeats()); got != n {
			t.Fatalf("raw=%v: %d events after the capture returned", raw, got-n)
		}
	}
}

func TestCaptureBeatCounts(t *testing.T) {
	var buf bytes.Buffer
	b := &captureBeat{}
	w := &beatWriter{w: &buf, beat: b}
	if n, err := w.Write([]byte("abcd")); n != 4 || err != nil || b.written.Load() != 4 || buf.String() != "abcd" {
		t.Fatalf("%d %v %d", n, err, b.written.Load())
	}
	(*captureBeat)(nil).add(5) // the writers work without a counter
}

// --no-capture on a capture session: the server's requires_* flags are the
// pre-admiral fleet's, and the refusal names it (addendum F3).
func TestOnboardNoCaptureNamesPolicyFleet(t *testing.T) {
	f := newOnboardFixture(t)
	withCapture(t, f)
	f.api.encryption = true
	code, _, errs := f.run(t, "", "--token", obToken, "--api", f.api.srv.URL, "--no-capture", "--yes")
	for _, want := range []string{`fleet "Plant A (pre-admiral)" (the pre-admiral fleet of this capture session`, "even with --no-capture", `the profile fleet is "Plant A")`, "requires disk encryption"} {
		if code != 1 || !strings.Contains(errs, want) {
			t.Fatalf("code %d, missing %q:\n%s", code, want, errs)
		}
	}
	// With capture on the device joins that fleet: named plainly.
	code, _, errs = f.run(t, "", "--token", obToken, "--api", f.api.srv.URL, "--yes")
	if code != 1 || !strings.Contains(errs, `fleet "Plant A (pre-admiral)" requires disk encryption`) || strings.Contains(errs, "even with --no-capture") {
		t.Fatalf("capture: code %d\n%s", code, errs)
	}
}
