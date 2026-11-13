package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func reply(w http.ResponseWriter, code int, msg string, data any) {
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{"success": code < 300, "msg": msg, "data": data})
}

// fakeAPI approves the login on the second poll.
func fakeAPI(t *testing.T) (*httptest.Server, *atomic.Int32) {
	var polls, revoked atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		switch r.URL.Path {
		case "/v1/cli/auth/device":
			reply(w, 200, "ok", map[string]any{"device_code": "dc", "user_code": "BCDF-GHJK", "verification_uri": "https://p", "expires_in": 30, "interval": 1})
		case "/v1/cli/auth/token":
			if polls.Add(1) < 2 {
				reply(w, 400, "authorization_pending", map[string]string{"error": "authorization_pending"})
				return
			}
			reply(w, 200, "ok", map[string]any{"access_token": "admrl_cli_t", "user_id": "u1", "expires_at": time.Now().Add(24 * time.Hour)})
		case "/v1/cli/whoami":
			if auth != "Bearer admrl_cli_t" || revoked.Load() > 0 {
				reply(w, 401, "not signed in", nil)
				return
			}
			reply(w, 200, "ok", map[string]any{"user_id": "u1", "expires_at": time.Now().Add(24 * time.Hour)})
		case "/v1/cli/auth/logout":
			revoked.Add(1)
			reply(w, 200, "ok", nil)
		case "/v1/cli/workload/exec/session":
			reply(w, 403, "you do not have workload_exec access to this device", nil)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &revoked
}

func cli(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(args, io.NopCloser(strings.NewReader("")), &out, &errb)
	return code, out.String(), errb.String()
}

func TestLoginWhoamiExecLogout(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ADMRL_CONFIG_DIR", dir)
	srv, revoked := fakeAPI(t)
	t.Setenv("ADMRL_API", srv.URL)

	if code, _, e := cli(t, "whoami"); code != 1 || !strings.Contains(e, "admrl login") {
		t.Fatalf("whoami before login: %d %s", code, e)
	}
	code, _, e := cli(t, "login")
	if code != 0 || !strings.Contains(e, "BCDF-GHJK") || !strings.Contains(e, "Signed in") {
		t.Fatalf("login: %d %s", code, e)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "credentials.json"))
	if !strings.Contains(string(b), "admrl_cli_t") || !strings.Contains(string(b), srv.URL) {
		t.Fatalf("stored: %s", b)
	}
	if code, out, e := cli(t, "whoami"); code != 0 || !strings.Contains(out, "user:    u1") {
		t.Fatalf("whoami: %d %s %s", code, out, e)
	}
	if code, _, e := cli(t, "exec", "6a0d8c6e-5b7f-4c41-9d0e-1a2b3c4d5e6f", "--", "true"); code != 1 || !strings.Contains(e, "workload_exec access") {
		t.Fatalf("exec denied: %d %s", code, e)
	}
	// Logged in to one API, asked for another.
	if code, _, e := cli(t, "exec", "--api", "https://other.example", "6a0d8c6e-5b7f-4c41-9d0e-1a2b3c4d5e6f", "--", "true"); code != 1 || !strings.Contains(e, "signed in to") {
		t.Fatalf("api mismatch: %d %s", code, e)
	}
	if code, _, _ := cli(t, "logout"); code != 0 || revoked.Load() != 1 {
		t.Fatal("logout did not revoke server-side")
	}
	if _, err := os.Stat(filepath.Join(dir, "credentials.json")); !os.IsNotExist(err) {
		t.Fatal("logout left the token on disk")
	}
}

func TestRevokedElsewhereClearsLogin(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ADMRL_CONFIG_DIR", dir)
	srv, revoked := fakeAPI(t)
	t.Setenv("ADMRL_API", srv.URL)
	if code, _, e := cli(t, "login"); code != 0 {
		t.Fatal(e)
	}
	revoked.Add(1) // e.g. "sign out all CLIs" in the portal
	if code, _, e := cli(t, "whoami"); code != 1 || !strings.Contains(e, "no longer valid") {
		t.Fatalf("%d %s", code, e)
	}
	if _, err := os.Stat(filepath.Join(dir, "credentials.json")); !os.IsNotExist(err) {
		t.Fatal("dead token kept")
	}
}

func TestExpiredLoginIsNotSent(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ADMRL_CONFIG_DIR", dir)
	_ = os.WriteFile(filepath.Join(dir, "credentials.json"),
		[]byte(`{"api":"https://api.admrl.co","token":"admrl_cli_old","expires_at":"2020-01-01T00:00:00Z"}`), 0o600)
	if code, _, e := cli(t, "exec", "6a0d8c6e-5b7f-4c41-9d0e-1a2b3c4d5e6f", "--", "true"); code != 1 || !strings.Contains(e, "expired") {
		t.Fatalf("%d %s", code, e)
	}
}

func TestUsage(t *testing.T) {
	// A bare `admrl` prints the root help on stdout and succeeds.
	if code, out, e := cli(t); code != 0 || !strings.Contains(out, "Getting help:") || e != "" {
		t.Fatalf("no args: %d %q", code, e)
	}
	if code, _, _ := cli(t, "--help"); code != 0 {
		t.Fatal("help")
	}
	if code, _, _ := cli(t, "frobnicate"); code != 2 {
		t.Fatal("unknown command")
	}
	if code, out, _ := cli(t, "version"); code != 0 || !strings.HasPrefix(out, "admrl ") {
		t.Fatal("version")
	}
	t.Setenv("ADMRL_CONFIG_DIR", t.TempDir())
	if code, _, e := cli(t, "shell"); code != 2 || !strings.Contains(e, "admrl shell: missing <device>") {
		t.Errorf("missing device: %d %q", code, e)
	}
	if code, _, e := cli(t, "login", "--api", "http://api.admrl.co"); code != 1 || !strings.Contains(e, "plain http") {
		t.Fatalf("plaintext API: %d %s", code, e)
	}
}

// Bug 38: commands that do not use the login work without a config dir.
func TestNoConfigDirOnlyNeededForLogin(t *testing.T) {
	for _, k := range []string{"ADMRL_CONFIG_DIR", "HOME", "XDG_CONFIG_HOME", "AppData"} {
		t.Setenv(k, "")
	}
	if _, err := os.UserConfigDir(); err == nil {
		t.Skip("this platform finds a config dir without HOME")
	}
	if code, out, e := cli(t, "version"); code != 0 || !strings.HasPrefix(out, "admrl ") {
		t.Fatalf("version: %d %q %q", code, out, e)
	}
	if code, out, e := cli(t, "completion", "zsh"); code != 0 || !strings.Contains(out, "#compdef admrl") {
		t.Fatalf("completion: %d %q", code, e)
	}
	if code, _, e := cli(t, "whoami"); code != 1 || !strings.Contains(e, "config dir") {
		t.Fatalf("whoami without a config dir: %d %q", code, e)
	}
}
