package cli

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	// Never open a browser or start a sign-in from a developer's terminal
	// unless a test asks for it.
	isInteractive = func() bool { return false }
	openBrowser = func(string) {}
	os.Exit(m.Run())
}

func interactive(t *testing.T) *[]string {
	t.Helper()
	var mu sync.Mutex
	var opened []string
	isInteractive = func() bool { return true }
	openBrowser = func(u string) { mu.Lock(); opened = append(opened, u); mu.Unlock() }
	t.Cleanup(func() {
		isInteractive = func() bool { return false }
		openBrowser = func(string) {}
	})
	return &opened
}

type loginAPI struct {
	srv       *httptest.Server
	starts    atomic.Int32
	sessions  atomic.Int32
	goodToken atomic.Value // string: the token the session route accepts
	// rejectAll makes the session route answer 401 whatever the token.
	rejectAll atomic.Bool
}

// newLoginAPI approves a login on the first poll. The session route answers
// 401 for a token other than goodToken and 403 (a terminal, visible error)
// for the good one.
func newLoginAPI(t *testing.T) *loginAPI {
	a := &loginAPI{}
	a.goodToken.Store("admrl_cli_new")
	a.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/cli/auth/device":
			a.starts.Add(1)
			reply(w, 200, "ok", map[string]any{"device_code": "dc", "user_code": "BCDF-GHJK", "verification_uri": "https://p/activate", "expires_in": 30, "interval": 1})
		case "/v1/cli/auth/token":
			reply(w, 200, "ok", map[string]any{"access_token": "admrl_cli_new", "user_id": "u1", "expires_at": time.Now().Add(24 * time.Hour)})
		case "/v1/cli/workload/exec/session":
			a.sessions.Add(1)
			if a.rejectAll.Load() || r.Header.Get("Authorization") != "Bearer "+a.goodToken.Load().(string) {
				reply(w, 401, "no", nil)
				return
			}
			reply(w, 403, "you do not have workload_exec access to this device", nil)
		case "/v1/cli/whoami":
			reply(w, 200, "ok", map[string]any{"user_id": "u1", "expires_at": time.Now().Add(24 * time.Hour)})
		}
	}))
	t.Cleanup(a.srv.Close)
	return a
}

type noRead struct{ t *testing.T }

func (n noRead) Read([]byte) (int, error) {
	n.t.Error("stdin read during sign-in")
	return 0, io.EOF
}
func (n noRead) Close() error { return nil }

// runSession runs `exec [args] <dev> -- true`, which signs in inline and
// then asks for a session; it must never read stdin (no -i).
func runSession(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(append(append([]string{"exec"}, args...), dev, "--", "true"), noRead{t}, &out, &errb)
	return code, out.String(), errb.String()
}

func writeCreds(t *testing.T, dir, api, token string, exp time.Time) {
	t.Helper()
	b := `{"api":"` + api + `","token":"` + token + `","expires_at":"` + exp.Format(time.RFC3339) + `","org":"org1"}`
	if err := os.WriteFile(filepath.Join(dir, "credentials.json"), []byte(b), 0o600); err != nil {
		t.Fatal(err)
	}
}

func stored(t *testing.T, dir string) string {
	b, _ := os.ReadFile(filepath.Join(dir, "credentials.json"))
	return string(b)
}

const dev = "6a0d8c6e-5b7f-4c41-9d0e-1a2b3c4d5e6f"

func TestAutoLoginSignedOut(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ADMRL_CONFIG_DIR", dir)
	a := newLoginAPI(t)
	t.Setenv("ADMRL_API", a.srv.URL)
	opened := interactive(t)

	code, out, e := runSession(t)
	if code != 1 || !strings.Contains(e, "workload_exec access") { // got past login, reached the session call
		t.Fatalf("%d %s", code, e)
	}
	if out != "" {
		t.Fatalf("stdout must stay clean, got %q", out)
	}
	if !strings.Contains(e, "BCDF-GHJK") || !strings.Contains(e, "https://p/activate") || !strings.Contains(e, "signed in until") {
		t.Fatalf("prompt not on stderr: %s", e)
	}
	if len(*opened) != 1 || !strings.Contains((*opened)[0], "https://p/activate") {
		t.Fatalf("browser: %v", *opened)
	}
	if !strings.Contains(stored(t, dir), "admrl_cli_new") {
		t.Fatal("login not saved")
	}
}

func TestAutoLoginExpiredKeepsOrg(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ADMRL_CONFIG_DIR", dir)
	a := newLoginAPI(t)
	t.Setenv("ADMRL_API", a.srv.URL)
	writeCreds(t, dir, a.srv.URL, "admrl_cli_old", time.Now().Add(-time.Hour))
	interactive(t)

	code, out, e := runSession(t)
	if code != 1 || !strings.Contains(e, "workload_exec access") || out != "" || !strings.Contains(e, "has expired") {
		t.Fatalf("%d %q %s", code, out, e)
	}
	if s := stored(t, dir); !strings.Contains(s, "admrl_cli_new") || !strings.Contains(s, `"org": "org1"`) {
		t.Fatalf("stored: %s", s)
	}
}

func TestAutoLoginDifferentAPI(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ADMRL_CONFIG_DIR", dir)
	a := newLoginAPI(t)
	writeCreds(t, dir, "https://elsewhere.example", "admrl_cli_old", time.Now().Add(time.Hour))
	interactive(t)

	code, _, e := runSession(t, "--api", a.srv.URL)
	if code != 1 || !strings.Contains(e, "workload_exec access") || !strings.Contains(e, "replaces that login") {
		t.Fatalf("%d %s", code, e)
	}
	if s := stored(t, dir); !strings.Contains(s, a.srv.URL) || strings.Contains(s, `"org"`) {
		t.Fatalf("stored: %s", s)
	}
}

func TestNoTTYKeepsOriginalErrors(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ADMRL_CONFIG_DIR", dir)
	a := newLoginAPI(t)
	t.Setenv("ADMRL_API", a.srv.URL)

	if code, _, e := runSession(t); code != 1 || !strings.Contains(e, "not signed in: run `admrl login`") {
		t.Fatalf("%d %s", code, e)
	}
	writeCreds(t, dir, a.srv.URL, "admrl_cli_old", time.Now().Add(-time.Hour))
	if code, _, e := runSession(t); code != 1 || !strings.Contains(e, "has expired") {
		t.Fatalf("%d %s", code, e)
	}
	writeCreds(t, dir, a.srv.URL, "admrl_cli_old", time.Now().Add(time.Hour))
	if code, _, e := runSession(t); code != 1 || !strings.Contains(e, "no longer valid") {
		t.Fatalf("%d %s", code, e)
	}
	if a.starts.Load() != 0 {
		t.Fatal("a sign-in started without a terminal")
	}
}

func TestNoLoginFlagAndEnv(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ADMRL_CONFIG_DIR", dir)
	a := newLoginAPI(t)
	t.Setenv("ADMRL_API", a.srv.URL)
	interactive(t)

	if code, _, e := runSession(t, "--no-login"); code != 1 || !strings.Contains(e, "not signed in") {
		t.Fatalf("flag: %d %s", code, e)
	}
	t.Setenv("ADMRL_NO_AUTO_LOGIN", "1")
	if code, _, e := runSession(t); code != 1 || !strings.Contains(e, "not signed in") {
		t.Fatalf("env: %d %s", code, e)
	}
	// Other commands honour both too.
	if code, _, e := cli(t, "get", "devices", "--no-login", "--org", "o"); code != 1 || !strings.Contains(e, "not signed in") {
		t.Fatalf("get flag: %d %s", code, e)
	}
	if a.starts.Load() != 0 {
		t.Fatal("sign-in started although disabled")
	}
}

func TestRevoked401ReloginsOnceAndRetries(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ADMRL_CONFIG_DIR", dir)
	a := newLoginAPI(t)
	t.Setenv("ADMRL_API", a.srv.URL)
	writeCreds(t, dir, a.srv.URL, "admrl_cli_revoked", time.Now().Add(time.Hour))
	interactive(t)

	code, out, e := runSession(t)
	if code != 1 || !strings.Contains(e, "workload_exec access") || out != "" {
		t.Fatalf("%d %q %s", code, out, e)
	}
	if a.starts.Load() != 1 || a.sessions.Load() != 2 {
		t.Fatalf("logins=%d session calls=%d", a.starts.Load(), a.sessions.Load())
	}
}

func TestSecond401Surfaces(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ADMRL_CONFIG_DIR", dir)
	a := newLoginAPI(t)
	a.rejectAll.Store(true)
	t.Setenv("ADMRL_API", a.srv.URL)
	writeCreds(t, dir, a.srv.URL, "admrl_cli_revoked", time.Now().Add(time.Hour))
	interactive(t)

	code, out, e := runSession(t)
	if code != 1 || !strings.Contains(e, "no longer valid") || out != "" {
		t.Fatalf("%d %q %s", code, out, e)
	}
	if a.starts.Load() != 1 || a.sessions.Load() != 2 {
		t.Fatalf("expected exactly one re-login and one retry: logins=%d calls=%d", a.starts.Load(), a.sessions.Load())
	}
}

func TestConcurrentSessionsShareOneLogin(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ADMRL_CONFIG_DIR", dir)
	a := newLoginAPI(t)
	t.Setenv("ADMRL_API", a.srv.URL)
	interactive(t)

	var wg sync.WaitGroup
	var bad atomic.Int32
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var out, errb bytes.Buffer
			code := run([]string{"exec", dev, "--", "true"}, io.NopCloser(strings.NewReader("")), &out, &errb)
			if code != 1 || !strings.Contains(errb.String(), "workload_exec access") || out.Len() != 0 {
				bad.Add(1)
			}
		}()
	}
	wg.Wait()
	if bad.Load() != 0 {
		t.Fatalf("%d sessions failed", bad.Load())
	}
	if n := a.starts.Load(); n != 1 {
		t.Fatalf("%d sign-ins ran, want 1", n)
	}
}
