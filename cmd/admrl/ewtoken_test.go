package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/grant"
	"github.com/qdynamicsco/admrl-cli/internal/api"
	"github.com/qdynamicsco/admrl-cli/internal/credentials"
)

// exchangeRoute serves POST /v1/edgewire/token (numbering the tokens) and
// DELETE /v1/edgewire/token/{id} is left to the 404 route: tests record it.
func (d *docAPI) exchangeRoute(t *testing.T) *atomic.Int32 {
	var n atomic.Int32
	d.on("POST /v1/edgewire/token", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer admrl_cli_t" || r.Header.Get("X-Organization-ID") != testOrg {
			reply(w, 401, "unauthorized", nil)
			return
		}
		k := n.Add(1)
		var body struct {
			TTL int `json:"ttl_seconds"`
		}
		d.mu.Lock()
		_ = json.Unmarshal([]byte(d.reqs[len(d.reqs)-1].Body), &body)
		d.mu.Unlock()
		ttl := 3600
		if body.TTL > 0 {
			ttl = body.TTL
		}
		w.Header().Set("Cache-Control", "no-store")
		reply(w, 200, "ok", map[string]any{
			"token": fmt.Sprintf("admrl_ew_%d", k), "id": fmt.Sprintf("tok%d", k),
			"expires_at": time.Now().Add(time.Duration(ttl) * time.Second).UTC().Format(time.RFC3339),
			"subject":    map[string]any{"kind": "user", "id": "u1"},
			"scope":      map[string]any{"organisation_id": testOrg},
		})
	})
	return &n
}

// seedEW writes a cached EdgeWire token into the credentials file.
func seedEW(t *testing.T, api, token string, expires time.Time) {
	t.Helper()
	p := filepath.Join(os.Getenv("ADMRL_CONFIG_DIR"), "credentials.json")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	m["edgewire"] = []map[string]any{{"api": api, "org": testOrg, "token": token, "id": "seed", "expires_at": expires}}
	b, _ = json.Marshal(m)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func cachedEW(t *testing.T) (tokens []string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(os.Getenv("ADMRL_CONFIG_DIR"), "credentials.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m struct {
		Token    string `json:"token"`
		EdgeWire []struct {
			Token string `json:"token"`
		} `json:"edgewire"`
	}
	_ = json.Unmarshal(b, &m)
	if m.Token != "admrl_cli_t" {
		t.Errorf("CLI login lost: %q", m.Token)
	}
	for _, e := range m.EdgeWire {
		tokens = append(tokens, e.Token)
	}
	return
}

func sessionAuth(f *ewFixture, method, prefix string) []string {
	var out []string
	f.api.mu.Lock()
	defer f.api.mu.Unlock()
	for _, r := range f.api.reqs {
		if r.Method == method && strings.HasPrefix(r.Path, prefix) {
			out = append(out, r.Header.Get("Authorization"))
		}
	}
	return out
}

func stdioOnce(t *testing.T) {
	t.Helper()
	var out lockedBuf
	code, errs := runWith(t, io.NopCloser(strings.NewReader("hi")), &out, "edgewire", "stdio", "--relay", "edge-1", "web")
	if code != 0 || out.String() != "hi" {
		t.Fatalf("code=%d out=%q err=%q", code, out.String(), errs)
	}
}

func TestEdgewireExchangeAndCacheReuse(t *testing.T) {
	f := newEWFixture(t)
	stdioOnce(t)
	stdioOnce(t)
	if n := f.exchanges.Load(); n != 1 {
		t.Fatalf("%d exchanges for two runs, want 1", n)
	}
	if got := cachedEW(t); len(got) != 1 || got[0] != "admrl_ew_1" {
		t.Errorf("cache %v", got)
	}
	for _, a := range append(sessionAuth(f, "POST", "/v1/cli/edgewire/session"), sessionAuth(f, "DELETE", "/v1/cli/edgewire/session/")...) {
		if a != "Bearer admrl_ew_1" {
			t.Errorf("session route auth %q", a)
		}
	}
	if len(sessionAuth(f, "DELETE", "/v1/cli/edgewire/session/")) != 2 {
		t.Error("sessions not ended with the EdgeWire token")
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(filepath.Join(os.Getenv("ADMRL_CONFIG_DIR"), "credentials.json"))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("mode %v %v", fi, err)
		}
	}
}

func TestEdgewireUsesFreshCachedToken(t *testing.T) {
	f := newEWFixture(t)
	seedEW(t, f.api.srv.URL, "admrl_ew_seeded", time.Now().Add(time.Hour))
	stdioOnce(t)
	if f.exchanges.Load() != 0 {
		t.Error("exchanged despite a fresh cached token")
	}
	if a := sessionAuth(f, "POST", "/v1/cli/edgewire/session"); len(a) != 1 || a[0] != "Bearer admrl_ew_seeded" {
		t.Errorf("auth %v", a)
	}
}

func TestEdgewireReexchangesNearExpiry(t *testing.T) {
	f := newEWFixture(t)
	seedEW(t, f.api.srv.URL, "admrl_ew_old", time.Now().Add(4*time.Minute)) // under the 5 minute margin
	stdioOnce(t)
	if f.exchanges.Load() != 1 {
		t.Errorf("%d exchanges, want 1", f.exchanges.Load())
	}
	if got := cachedEW(t); len(got) != 1 || got[0] != "admrl_ew_1" {
		t.Errorf("cache %v", got)
	}
}

func TestEdgewireRetriesOnceOn401(t *testing.T) {
	f := newEWFixture(t)
	seedEW(t, f.api.srv.URL, "admrl_ew_stale", time.Now().Add(time.Hour)) // revoked server-side
	stdioOnce(t)
	if f.exchanges.Load() != 1 {
		t.Errorf("%d exchanges, want 1", f.exchanges.Load())
	}
	auth := sessionAuth(f, "POST", "/v1/cli/edgewire/session")
	if len(auth) != 2 || auth[0] != "Bearer admrl_ew_stale" || auth[1] != "Bearer admrl_ew_1" {
		t.Errorf("auth %v", auth)
	}
	if got := cachedEW(t); len(got) != 1 || got[0] != "admrl_ew_1" {
		t.Errorf("cache %v", got)
	}

	// A token that keeps failing is retried once only.
	f.api.on("POST /v1/edgewire/token", func(w http.ResponseWriter, r *http.Request) {
		reply(w, 200, "ok", map[string]any{"token": "admrl_ew_stale", "id": "x", "expires_at": time.Now().Add(time.Hour)})
	})
	seedEW(t, f.api.srv.URL, "admrl_ew_stale", time.Now().Add(time.Hour))
	before := len(f.api.requests("POST", "/v1/cli/edgewire/session"))
	if code, _ := runWith(t, emptyStdin(), io.Discard, "edgewire", "stdio", "--no-login", "edge-1", "web"); code == 0 {
		t.Error("expected failure")
	}
	if n := len(f.api.requests("POST", "/v1/cli/edgewire/session")) - before; n != 2 {
		t.Errorf("%d session attempts, want 2", n)
	}
}

func TestSSHProxyExchangesLazilyForEdgeWire(t *testing.T) {
	f := newEWFixture(t)
	pr, pw := io.Pipe()
	var out lockedBuf
	done := make(chan int, 1)
	go func() { code, _ := runWith(t, pr, &out, "ssh-proxy", "--relay", testDevice); done <- code }()
	_, _ = pw.Write([]byte("SSH-2.0-test"))
	for i := 0; i < 750 && out.String() != "SSH-2.0-test"; i++ {
		time.Sleep(20 * time.Millisecond)
	}
	pw.Close()
	if code := <-done; code != 0 {
		t.Fatalf("code %d", code)
	}
	// The session itself used the CLI token; only the DELETE needed an EdgeWire one.
	if a := sessionAuth(f, "POST", "/v1/cli/ssh/session"); len(a) != 1 || a[0] != "Bearer admrl_cli_t" {
		t.Errorf("ssh session auth %v", a)
	}
	if a := sessionAuth(f, "DELETE", "/v1/cli/edgewire/session/"); len(a) != 1 || a[0] != "Bearer admrl_ew_1" {
		t.Errorf("end auth %v", a)
	}
	if f.exchanges.Load() != 1 {
		t.Errorf("%d exchanges", f.exchanges.Load())
	}
}

func TestEdgewireTokenCommand(t *testing.T) {
	f := newEWFixture(t)
	f.api.devicesByName()
	var out lockedBuf
	code, errs := runWith(t, emptyStdin(), &out, "edgewire", "token", "--ttl", "30m", "--device", "edge-1", "--target", "web", "--target", "ssh")
	if code != 0 || out.String() != "admrl_ew_1\n" {
		t.Fatalf("code=%d out=%q err=%q", code, out.String(), errs)
	}
	if !strings.Contains(errs, "shown once") || !strings.Contains(errs, "tok1") {
		t.Errorf("stderr %q", errs)
	}
	r := f.api.one("POST", "/v1/edgewire/token")
	var body map[string]any
	_ = json.Unmarshal([]byte(r.Body), &body)
	devs, _ := body["devices"].([]any)
	tg, _ := body["targets"].([]any)
	if body["ttl_seconds"] != float64(1800) || len(devs) != 1 || devs[0] != testDevice || len(tg) != 2 {
		t.Errorf("body %s", r.Body)
	}
	if got := cachedEW(t); len(got) != 0 {
		t.Errorf("a printed token was cached: %v", got)
	}

	// revoke: the id goes to DELETE and a cached copy is forgotten.
	seedEW(t, f.api.srv.URL, "admrl_ew_seeded", time.Now().Add(time.Hour))
	f.api.on("DELETE /v1/edgewire/token/seed", func(w http.ResponseWriter, r *http.Request) { reply(w, 200, "ok", nil) })
	var rout lockedBuf
	if code, errs := runWith(t, emptyStdin(), &rout, "edgewire", "token", "revoke", "seed"); code != 0 || rout.String() != "" {
		t.Fatalf("revoke code=%d out=%q err=%q", code, rout.String(), errs)
	}
	if h := f.api.one("DELETE", "/v1/edgewire/token/seed").Header; h.Get("Authorization") != "Bearer admrl_cli_t" || h.Get("X-Organization-ID") != testOrg {
		t.Errorf("revoke headers %v", h)
	}
	if got := cachedEW(t); len(got) != 0 {
		t.Errorf("revoked token still cached: %v", got)
	}
	for _, args := range [][]string{{"edgewire", "token", "revoke"}, {"edgewire", "token", "extra"}, {"edgewire", "token", "--ttl", "48h"}} {
		if code, _ := runWith(t, emptyStdin(), io.Discard, args...); code != 2 {
			t.Errorf("%v: code %d", args, code)
		}
	}
}

// newSrc is an ewSource on a fake API with a saved CLI login.
func newSrc(t *testing.T, d *docAPI) *ewSource {
	t.Helper()
	store, err := credentials.DefaultStore()
	if err != nil {
		t.Fatal(err)
	}
	c, err := api.New(d.srv.URL, "ua")
	if err != nil {
		t.Fatal(err)
	}
	c.Token, c.OrgID = "admrl_cli_t", testOrg
	e := &env{store: store, now: time.Now, stderr: io.Discard, stdout: io.Discard}
	return e.ewSource(c)
}

// Renewal (a goroutine) and End (at exit) share the client; the token it
// carries must not be a data race.
func TestEwSourceConcurrentUseIsRaceFree(t *testing.T) {
	ewForced.Store(0)
	d := newDocAPI(t)
	d.exchangeRoute(t)
	d.on("POST /v1/cli/edgewire/session/ew_1/renew", func(w http.ResponseWriter, r *http.Request) {
		reply(w, 200, "ok", map[string]any{"signed_grant": map[string]any{"kid": "k"}})
	})
	d.on("DELETE /v1/cli/edgewire/session/ew_1", func(w http.ResponseWriter, r *http.Request) { reply(w, 200, "ok", nil) })
	s := newSrc(t, d)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, _ = s.Renew(context.Background(), "ew_1", grant.SignedGrant{KID: "k"}, "UN")
		}()
		go func() { defer wg.Done(); _ = s.End(context.Background(), "ew_1") }()
	}
	wg.Wait()
	if got := cachedEW(t); len(got) != 1 {
		t.Errorf("cache %v", got)
	}
}

// A backend that rejects every EdgeWire token must not make the process
// mint tokens without bound.
func TestEwSourceCapsForcedExchanges(t *testing.T) {
	ewForced.Store(0)
	t.Cleanup(func() { ewForced.Store(0) })
	d := newDocAPI(t)
	n := d.exchangeRoute(t)
	d.on("DELETE /v1/cli/edgewire/session/ew_1", func(w http.ResponseWriter, r *http.Request) {
		reply(w, 401, "no", map[string]string{"error": "edgewire_token_required"})
	})
	s := newSrc(t, d)
	var last error
	for i := 0; i < ewMaxForced+1; i++ {
		last = s.End(context.Background(), "ew_1")
	}
	if last == nil || !strings.Contains(last.Error(), "giving up") {
		t.Fatalf("last err = %v", last)
	}
	// 1 initial exchange (then cached) + one forced exchange per allowed retry.
	if got := n.Load(); got != 1+ewMaxForced {
		t.Errorf("%d exchanges, want %d", got, 1+ewMaxForced)
	}
}

// Renewal and End for a session act in the session's organisation, not the
// default the CLI happens to have saved.
func TestEwSourceUsesSessionOrg(t *testing.T) {
	ewForced.Store(0)
	d := newDocAPI(t)
	const other = "99999999-9999-4999-8999-999999999999"
	var orgs []string
	var mu sync.Mutex
	d.on("POST /v1/edgewire/token", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		orgs = append(orgs, r.Header.Get("X-Organization-ID"))
		mu.Unlock()
		reply(w, 200, "ok", map[string]any{"token": "admrl_ew_o", "id": "i", "expires_at": time.Now().Add(time.Hour)})
	})
	d.on("DELETE /v1/cli/edgewire/session/ew_1", func(w http.ResponseWriter, r *http.Request) { reply(w, 200, "ok", nil) })
	s := newSrc(t, d)
	if err := s.End(api.WithOrg(context.Background(), other), "ew_1"); err != nil {
		t.Fatal(err)
	}
	if err := s.End(context.Background(), "ew_1"); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(orgs) != 2 || orgs[0] != other || orgs[1] != testOrg {
		t.Errorf("exchange orgs %v, want [%s %s]", orgs, other, testOrg)
	}
}

func TestEdgewireFailsClosedWithoutIssuerKeys(t *testing.T) {
	newEWFixture(t)
	p := filepath.Join(t.TempDir(), "empty-trust.json")
	if err := os.WriteFile(p, []byte(`[]`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ADMRL_EDGEWIRE_TRUST", p) // an empty override must not fall back to production roots
	var out lockedBuf
	code, errs := runWith(t, io.NopCloser(strings.NewReader("x")), &out, "edgewire", "stdio", "--relay", "edge-1", "web")
	if code == 0 || !strings.Contains(errs, "EdgeWire issuer keys are not embedded in this build") || out.String() != "" {
		t.Fatalf("code=%d out=%q err=%q", code, out.String(), errs)
	}
}

func TestExecRefusesResponseWithoutGrant(t *testing.T) {
	d := newDocAPI(t)
	d.devicesByName()
	d.on("POST /v1/cli/workload/exec/session", func(w http.ResponseWriter, r *http.Request) {
		reply(w, 200, "ok", map[string]any{
			"nats_jwt": "eyJ0eX...kifQ.e30.c2ln", "session_id": "s", "device_id": testDevice, "nats_urls": []string{"nats://127.0.0.1:1"}, "mode": "workload",
		})
	})
	code, errs := runWith(t, emptyStdin(), io.Discard, "exec", testDevice, "--relay", "--", "ls")
	if code == 0 || !strings.Contains(errs, "EdgeWire grant") {
		t.Fatalf("code=%d err=%q", code, errs)
	}
}
