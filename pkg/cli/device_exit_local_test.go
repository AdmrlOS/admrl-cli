package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/qdynamicsco/admrl-core/api/deviceexit"
)

// fakeLocalExit is the device side of an exit over the LAN: on arm it
// fetches the image as the agent does (HEAD for the preflight, then the
// whole stream) and checks the SHA-256; every status moves it on one phase.
type fakeLocalExit struct {
	t     *testing.T
	mu    sync.Mutex
	arm   deviceexit.Request
	ops   []string
	got   []byte
	head  http.Header
	phase string
}

func (f *fakeLocalExit) handle(r deviceexit.Request) deviceexit.Reply {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ops = append(f.ops, r.Op)
	st := func() deviceexit.Reply {
		return deviceexit.Reply{OK: true, State: &deviceexit.State{Phase: f.phase, AutoConfirm: f.arm.AutoConfirm, SHA256: f.arm.Image.SHA256,
			URLRedacted: deviceexit.RedactURL(f.arm.Image.URL), TargetDisk: "/dev/mmcblk0", DiskBytes: 32 << 30, RequestedAt: time.Unix(1700000000, 0),
			Preflight: &deviceexit.Preflight{ImageBytes: int64(len(f.got)), ImageAcceptRanges: f.head.Get("Accept-Ranges") == "bytes"}}}
	}
	switch r.Op {
	case deviceexit.OpArm:
		if err := r.Validate(); err != nil {
			return deviceexit.Reply{Code: deviceexit.CodeInvalid, Message: err.Error()}
		}
		resp, err := http.Head(r.Image.URL)
		if err != nil || resp.StatusCode != http.StatusOK || resp.ContentLength <= 0 {
			return deviceexit.Reply{Code: deviceexit.CodeImageUnreachable}
		}
		f.head = resp.Header
		g, err := http.Get(r.Image.URL)
		if err != nil {
			return deviceexit.Reply{Code: deviceexit.CodeImageUnreachable}
		}
		f.got, _ = io.ReadAll(g.Body)
		_ = g.Body.Close()
		if sum := sha256.Sum256(f.got); hex.EncodeToString(sum[:]) != r.Image.SHA256 {
			return deviceexit.Reply{Code: deviceexit.CodeInvalid, Message: "sha256 mismatch"}
		}
		f.arm, f.phase = r, deviceexit.PhaseArmed
		return st()
	case deviceexit.OpConfirm:
		if f.phase != deviceexit.PhaseStaged {
			return deviceexit.Reply{Code: deviceexit.CodeWrongPhase, State: st().State}
		}
		f.phase = deviceexit.PhaseWriting
		return st()
	case deviceexit.OpStatus:
		if f.arm.Image == nil {
			return deviceexit.Reply{OK: true, State: &deviceexit.State{}}
		}
		switch f.phase {
		case deviceexit.PhaseArmed:
			f.phase = deviceexit.PhaseStaging
		case deviceexit.PhaseStaging:
			f.phase = deviceexit.PhaseStaged
		case deviceexit.PhaseStaged:
			if f.arm.AutoConfirm {
				f.phase = deviceexit.PhaseWriting
			}
		case deviceexit.PhaseWriting:
			f.phase = deviceexit.PhaseWritten
		}
		return st()
	}
	return deviceexit.Reply{Code: deviceexit.CodeWrongPhase}
}

func localExitWorld(t *testing.T) (*localWorld, *fakeLocalExit, string, string) {
	t.Helper()
	w := newLocalWorld(t)
	name := w.trust(t)
	f := &fakeLocalExit{t: t}
	w.mu.Lock()
	w.exit = f.handle
	w.mu.Unlock()
	img := filepath.Join(t.TempDir(), "ubuntu.img.xz")
	if err := os.WriteFile(img, []byte(strings.Repeat("image bytes ", 4096)), 0o600); err != nil {
		t.Fatal(err)
	}
	return w, f, name, img
}

// One call: the file is hashed, served to the device over the LAN, the exit
// armed with --yes and followed to written, with no account and no URL.
func TestLocalExitServesFileToWritten(t *testing.T) {
	_, f, name, img := localExitWorld(t)
	code, out, errs := exitCLI(t, "", "device", "exit", name, "--image", img, "--yes")
	if code != 0 || !strings.Contains(out, "Written. "+name+" has your image on /dev/mmcblk0 and is restarting into it.") ||
		strings.Contains(out, "organisation") {
		t.Fatalf("exit: %d\nstdout: %s\nstderr: %s", code, out, errs)
	}
	if !strings.Contains(errs, "serving ubuntu.img.xz to "+name+" from 127.0.0.1:") || !strings.Contains(errs, "over the local network") {
		t.Fatalf("stderr: %s", errs)
	}
	want, _ := os.ReadFile(img)
	f.mu.Lock()
	defer f.mu.Unlock()
	sum := sha256.Sum256(want)
	u, _ := url.Parse(f.arm.Image.URL)
	switch {
	case string(f.got) != string(want):
		t.Fatal("the device did not get the file")
	case f.arm.Image.SHA256 != hex.EncodeToString(sum[:]):
		t.Fatalf("sha256 %q", f.arm.Image.SHA256)
	case u.Scheme != "http" || u.Hostname() != "127.0.0.1" || !strings.HasSuffix(u.Path, "/ubuntu.img.xz") || len(u.Path) < 40:
		t.Fatalf("image url %q", f.arm.Image.URL)
	case !f.arm.AutoConfirm || f.head.Get("Accept-Ranges") != "bytes":
		t.Fatalf("auto %v accept-ranges %q", f.arm.AutoConfirm, f.head.Get("Accept-Ranges"))
	}
	// The server ends with the command and never served another path.
	if _, err := http.Get(f.arm.Image.URL); err == nil {
		t.Fatal("the image is still served after the command ended")
	}
}

// Without --yes the staged image waits for the typed device name, then
// the confirm goes over the LAN.
func TestLocalExitTypedNameConfirms(t *testing.T) {
	_, f, name, img := localExitWorld(t)
	code, out, errs := exitCLI(t, name+"\n", "device", "exit", name, "--image", img)
	if code != 0 || !strings.Contains(out, "Type the device name") && !strings.Contains(errs, "Type the device name") || !strings.Contains(out, "Written.") {
		t.Fatalf("exit: %d\nstdout: %s\nstderr: %s", code, out, errs)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.arm.AutoConfirm || !strings.Contains(strings.Join(f.ops, ","), deviceexit.OpConfirm) {
		t.Fatalf("ops %v auto %v", f.ops, f.arm.AutoConfirm)
	}
}

// A wrong --sha256 for the file is refused before anything reaches the device.
func TestLocalExitFileSHAChecked(t *testing.T) {
	_, f, name, img := localExitWorld(t)
	code, _, errs := exitCLI(t, "", "device", "exit", name, "--image", img, "--sha256", strings.Repeat("ab", 32), "--yes")
	if code != exitUsage || !strings.Contains(errs, "not the --sha256 given") {
		t.Fatalf("%d %s", code, errs)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.ops) != 0 {
		t.Fatalf("the device was asked %v", f.ops)
	}
}

// The device's own refusal codes read as they do from the backend, and an
// agent that predates the exit op says to update the device.
func TestLocalExitRefusalsAndOldAgent(t *testing.T) {
	w, _, name, _ := localExitWorld(t)
	code, _, errs := exitCLI(t, "", "device", "exit", name, "--confirm", "--yes")
	if code != exitConflict || !strings.Contains(errs, "not waiting for confirmation") {
		t.Fatalf("confirm: %d %s", code, errs)
	}
	code, out, _ := exitCLI(t, "", "device", "exit", name, "--status")
	if code != 0 || !strings.Contains(out, "No exit in progress on "+name) {
		t.Fatalf("status: %d %s", code, out)
	}
	w.mu.Lock()
	w.exit = nil
	w.mu.Unlock()
	code, _, errs = exitCLI(t, "", "device", "exit", name, "--status")
	if code == 0 || !strings.Contains(errs, "has no exit support; update the device") {
		t.Fatalf("old agent: %d %s", code, errs)
	}
}

// A file image is for local devices only: a cloud device fails before any
// request, and nothing touches the LAN.
func TestExitFileImageNeedsLocalDevice(t *testing.T) {
	t.Setenv("ADMRL_CONFIG_DIR", t.TempDir())
	noLAN(t)
	code, _, errs := exitCLI(t, "", "device", "exit", "edge-1", "--image", "./ubuntu.img.xz", "--yes")
	if code != exitUsage || !strings.Contains(errs, "--image FILE is for a local device") {
		t.Fatalf("%d %s", code, errs)
	}
}

// The device's State renders in the backend's snake_case shape.
func TestExitStateFromCore(t *testing.T) {
	st, raw, err := exitStateFromCore(&deviceexit.State{Phase: deviceexit.PhaseStaging, RequestID: "lx_1", URLRedacted: "http://10.0.0.2:1/t/i.xz",
		StagedBytes: 5, CompressedBytes: 10, SecureBootPKSHA256: "ab", Preflight: &deviceexit.Preflight{MemTotalBytes: 8, AbortRequiresReformat: true,
			Restore: &deviceexit.RestorePlan{OSRelease: "Ubuntu", Volumes: []deviceexit.VolumeInventory{{Set: "s", LastWrite: time.Unix(1, 0)}}}}})
	if err != nil {
		t.Fatal(err)
	}
	if st.Phase != exitStaging || st.RequestID != "lx_1" || st.URLRedacted == "" || st.StagedBytes != 5 || st.Preflight == nil ||
		st.Preflight.MemTotalBytes != 8 || !st.Preflight.AbortRequiresReformat || st.Preflight.Restore == nil ||
		st.Preflight.Restore.OSRelease != "Ubuntu" || len(st.Preflight.Restore.Volumes) != 1 || st.Preflight.Restore.Volumes[0].LastWrite == "" {
		t.Fatalf("%+v", st)
	}
	if _, ok := raw["secure_boot_pk_sha256"]; !ok {
		t.Fatalf("raw keys %v", raw)
	}
	if _, ok := raw["requested_at"]; ok {
		t.Fatal("a zero time is dropped")
	}
	idle, _, _ := exitStateFromCore(nil)
	if idle.Phase != exitIdle {
		t.Fatalf("nil state phase %q", idle.Phase)
	}
}
