//go:build linux

package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/qdynamicsco/admrl-cli/internal/onboard"
	"github.com/qdynamicsco/admrl-cli/internal/onboard/onboardtest"
)

const (
	obToken  = "aot_abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqr"
	obSecret = "aos_zyxwvutsrqponmlkjihgfedcba765432zyxwvutsrqponmlkji"
	obSess   = "6a0d8c6e-5b7f-4c41-9d0e-1a2b3c4d5e6f"
	obSHA    = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
)

// obAPI fakes the contract-5 machine routes.
type obAPI struct {
	mu         sync.Mutex
	encryption bool
	capture    bool // the session captures (default off in these fixtures)
	signatures bool // requires_image_signatures
	config     func(w http.ResponseWriter, compose string)
	composes   []string
	size       int64
	paths      []string
	events     []map[string]any
	downloads  int
	srv        *httptest.Server
	// iso, when set, is served at /iso (200) and advertised with its
	// size and sha256; else /iso answers 500.
	iso []byte
	// builds are the POST /build bodies; buildRefusal, when set, is the
	// raw JSON body of a 400 answer to it.
	builds       []map[string]string
	buildRefusal string
	// starts are the POST /v1/onboard/start bodies.
	starts []map[string]any
	// l4t, when set, is the build reply's l4t_release (arm64 builds).
	l4t string
}

func (a *obAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.paths = append(a.paths, r.Method+" "+r.URL.Path)
	reply := func(data any) {
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "msg": "ok", "code": 200, "data": data})
	}
	auth := r.Header.Get("Authorization")
	switch {
	case r.URL.Path == "/iso":
		a.downloads++
		if a.iso == nil {
			w.WriteHeader(500)
			return
		}
		http.ServeContent(w, r, "iso", time.Time{}, bytes.NewReader(a.iso))
	case r.URL.Path == "/v1/onboard/start" && auth == "Bearer "+obToken:
		var sb map[string]any
		_ = json.NewDecoder(r.Body).Decode(&sb)
		a.starts = append(a.starts, sb)
		reply(map[string]any{"session_id": obSess, "session_secret": obSecret, "profile": map[string]any{"id": "p1", "name": "Line PCs"},
			"fleet": map[string]any{"id": "f1", "name": "Plant A"}, "capture": a.capture, "requires_disk_encryption": a.encryption,
			"requires_image_signatures": a.signatures, "pre_admiral_fleet": a.preAdmiralFleet()})
	case strings.HasPrefix(r.URL.Path, "/v1/onboard/sessions/"+obSess+"/") && auth == "Bearer "+obSecret:
		switch r.Method + " " + strings.TrimPrefix(r.URL.Path, "/v1/onboard/sessions/"+obSess) {
		case "POST /build":
			var bb map[string]string
			_ = json.NewDecoder(r.Body).Decode(&bb)
			a.builds = append(a.builds, bb)
			if a.buildRefusal != "" {
				w.WriteHeader(400)
				_, _ = w.Write([]byte(a.buildRefusal))
				return
			}
			reply(map[string]any{"build_id": "b1", "status": "queued"})
		case "GET /build":
			sha, size := obSHA, a.size
			if a.iso != nil {
				sum := sha256.Sum256(a.iso)
				sha, size = hex.EncodeToString(sum[:]), int64(len(a.iso))
			}
			ready := map[string]any{"build_id": "b1", "status": "ready", "download": map[string]any{"url": a.srv.URL + "/iso", "sha256": sha, "size": size}}
			if a.l4t != "" {
				ready["l4t_release"] = a.l4t
			}
			reply(ready)
		case "POST /events":
			var ev map[string]any
			_ = json.NewDecoder(r.Body).Decode(&ev)
			a.events = append(a.events, ev)
			reply(map[string]any{"id": obSess})
		case "POST /configuration":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			a.composes = append(a.composes, body["compose"])
			if a.config != nil {
				a.config(w, body["compose"])
				return
			}
			reply(map[string]any{"configuration_id": "cfg-1", "fleet_id": "fl-pre"})
		default:
			w.WriteHeader(404)
		}
	default:
		w.WriteHeader(401)
		_, _ = w.Write([]byte(`{"code":"onboard_unauthorized"}`))
	}
}

func (a *obAPI) eventStatuses() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	var s []string
	for _, e := range a.events {
		s = append(s, e["status"].(string))
	}
	return strings.Join(s, ",")
}

type obFixture struct {
	m   *onboardtest.Machine
	api *obAPI
}

func newOnboardFixture(t *testing.T) *obFixture {
	t.Helper()
	m := onboardtest.New(t)
	m.AddDisk(onboardtest.StandardDisk())
	a := &obAPI{size: 1200 * onboard.MiB}
	a.srv = httptest.NewServer(a)
	t.Cleanup(a.srv.Close)
	oldHost, oldPoll := onboardHost, onboard.BuildPollEvery
	onboardHost = m.Host
	onboard.BuildPollEvery = time.Millisecond
	t.Cleanup(func() { onboardHost, onboard.BuildPollEvery = oldHost, oldPoll })
	t.Setenv("ADMRL_ONBOARD_TOKEN", "")
	t.Setenv("ADMRL_API_URL", "")
	t.Setenv("ADMRL_API", "")
	return &obFixture{m: m, api: a}
}

func (f *obFixture) run(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var out, errb lockedBuf
	code := run(append([]string{"onboard"}, args...), io.NopCloser(strings.NewReader(stdin)), &out, &errb)
	return code, out.String(), errb.String()
}

func TestOnboardDryRun(t *testing.T) {
	f := newOnboardFixture(t)
	t.Setenv("ADMRL_API_URL", f.api.srv.URL) // what the install script exports
	code, out, errs := f.run(t, "", "--token", obToken, "--dry-run")
	if code != 0 {
		t.Fatalf("code %d\n%s\n%s", code, out, errs)
	}
	for _, want := range []string{
		"Preflight", "Machine:      line-pc-07, Ubuntu 24.04.1 LTS, kernel 6.8.0-45-generic, amd64, board x86",
		"Target disk:  /dev/nvme0n1 ACME NVMe SSD 512GB, 476.9 GiB, serial SN0001TEST",
		"Staging:      /var/lib/admrl-onboard on /dev/nvme0n1p2 (ext4, 100.0 GiB free)",
		"Handoff:      kexec", `Onboard session ` + obSess + `: profile "Line PCs", fleet "Plant A".`,
		"build ready", "ERASES the whole disk /dev/nvme0n1", "nvme0n1p1", "EFI System Partition  mounted on /boot/efi (vfat)",
		"mounted on / (ext4)", "Downloads the installer (1.2 GiB) to /var/lib/admrl-onboard", "Afterwards line-pc-07 appears in fleet \"Plant A\"",
		"Dry run: nothing was written.",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	t.Logf("dry run output:\n%s%s", out, errs)
	if ev := f.api.eventStatuses(); ev != "building" {
		t.Fatalf("events %s", ev)
	}
	if _, err := os.Stat(filepath.Join(f.m.Root, "var/lib/admrl-onboard")); err == nil || f.api.downloads != 0 {
		t.Fatal("dry run wrote or downloaded")
	}
}

func TestOnboardRefusals(t *testing.T) {
	t.Run("disk encryption", func(t *testing.T) {
		f := newOnboardFixture(t)
		f.api.encryption = true
		code, _, errs := f.run(t, "", "--token", obToken, "--api", f.api.srv.URL, "--yes")
		if code != 1 || !strings.Contains(errs, `fleet "Plant A" requires disk encryption`) || f.api.eventStatuses() != "failed" {
			t.Fatalf("code %d events %s\n%s", code, f.api.eventStatuses(), errs)
		}
	})
	t.Run("token not accepted", func(t *testing.T) {
		f := newOnboardFixture(t)
		code, _, errs := f.run(t, "", "--token", "aot_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "--api", f.api.srv.URL)
		if code != 1 || !strings.Contains(errs, "the onboard token was not accepted") {
			t.Fatalf("code %d\n%s", code, errs)
		}
	})
	t.Run("preflight", func(t *testing.T) {
		f := newOnboardFixture(t)
		f.m.Write("/sys/firmware/efi/efivars/SecureBoot-"+onboard.EFIGlobalGUID, "\x06\x00\x00\x00\x01")
		f.m.Euid = 1000
		code, _, errs := f.run(t, "", "--token", obToken, "--api", f.api.srv.URL)
		if code != 1 || !strings.Contains(errs, "preflight refused the onboard:\n  - run as root") || !strings.Contains(errs, "Secure Boot is on") {
			t.Fatalf("code %d\n%s", code, errs)
		}
		if len(f.api.paths) != 0 {
			t.Fatalf("API called before the preflight passed: %v", f.api.paths)
		}
	})
	t.Run("memory after build", func(t *testing.T) {
		f := newOnboardFixture(t)
		f.m.Write("/proc/meminfo", "MemTotal:        1500000 kB\n")
		code, _, errs := f.run(t, "", "--token", obToken, "--api", f.api.srv.URL, "--dry-run")
		if code != 1 || !strings.Contains(errs, "not enough memory") || f.api.eventStatuses() != "building,failed" {
			t.Fatalf("code %d events %s\n%s", code, f.api.eventStatuses(), errs)
		}
	})
	t.Run("not confirmed", func(t *testing.T) {
		f := newOnboardFixture(t)
		code, out, errs := f.run(t, "nvme0n2\n", "--token", obToken, "--api", f.api.srv.URL)
		if code != 1 || !strings.Contains(errs, "Type the disk name (nvme0n1) to erase it:") || !strings.Contains(errs, "Not confirmed. Nothing was written.") {
			t.Fatalf("code %d\n%s\n%s", code, out, errs)
		}
		if f.api.downloads != 0 || f.api.eventStatuses() != "building,failed" {
			t.Fatalf("downloads %d events %s", f.api.downloads, f.api.eventStatuses())
		}
	})
}

func TestOnboardUsage(t *testing.T) {
	f := newOnboardFixture(t)
	for _, c := range []struct {
		args []string
		want string
	}{
		{nil, "an onboard token is required"},
		{[]string{"--token", "secret"}, "the onboard token is malformed"},
		{[]string{"--token", obToken, "--handoff", "pxe"}, "--handoff must be kexec or bootnext"},
		{[]string{"--token", obToken, "--disk", "sda", "--stage", "/dev/sda"}, "--stage and --disk name the same disk"},
		{[]string{"--token", obToken, "--api", "http://203.0.113.9"}, "refusing plain http"},
		{[]string{"extra"}, `unexpected argument "extra"`},
	} {
		code, _, errs := f.run(t, "", c.args...)
		if code != 2 || !strings.Contains(errs, c.want) {
			t.Errorf("%v: code %d\n%s", c.args, code, errs)
		}
	}
	if len(f.api.paths) != 0 {
		t.Fatal("API called on a usage error")
	}
}

func TestOnboardHelp(t *testing.T) {
	var out lockedBuf
	if code := run([]string{"onboard", "--help"}, emptyStdin(), &out, &lockedBuf{}); code != 0 {
		t.Fatal(code)
	}
	for _, want := range []string{"THIS ERASES THE WHOLE TARGET DISK", "--no-capture", "--handoff", "--stage", "ADMRL_ONBOARD_TOKEN"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("help lacks %q", want)
		}
	}
}

// preAdmiralFleet is the start reply's shared fleet: present with capture
// on (addendum E12), null otherwise.
func (a *obAPI) preAdmiralFleet() any {
	if !a.capture {
		return nil
	}
	return map[string]any{"id": "f1-pre", "name": "Plant A (pre-admiral)"}
}
