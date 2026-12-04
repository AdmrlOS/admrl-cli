package cli

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/rescue"
	"github.com/qdynamicsco/admrl-cli/internal/execclient/exectest"
	"github.com/qdynamicsco/admrl-cli/internal/execproto"
	"github.com/qdynamicsco/admrl-cli/pkg/api"
	"github.com/qdynamicsco/admrl-cli/pkg/ewtrust"
	"github.com/qdynamicsco/admrl-cli/pkg/rescuelan"
	"github.com/qdynamicsco/admrl-cli/pkg/rescuelan/rescuelantest"
)

// lanWorld is a rescue LAN device for testDevice of testOrg whose exec
// streams run the exec protocol (the agent's serveExec shape: one exec per
// stream), plus a rescue LAN store already holding a credential.
type lanWorld struct {
	*rescuelantest.World
	store *rescuelan.Store
	mu    sync.Mutex
	execs []execproto.StartRequest
}

// newLANWorld must run after the fake API exists (it reads ADMRL_API and
// ADMRL_CONFIG_DIR). It adds the world's roots to the trust file.
func newLANWorld(t *testing.T, apiURL string, extraTrust []map[string]string) *lanWorld {
	t.Helper()
	return newLANWorldOf(t, rescuelantest.New(t, testOrg, testDevice, testFleet), apiURL, extraTrust)
}

// newLANWorldOf is newLANWorld around world.
func newLANWorldOf(t *testing.T, world *rescuelantest.World, apiURL string, extraTrust []map[string]string) *lanWorld {
	t.Helper()
	w := &lanWorld{World: world}
	entries := append(w.RootEntries(), extraTrust...)
	b, _ := json.Marshal(entries)
	tp := filepath.Join(t.TempDir(), "trust.json")
	if err := os.WriteFile(tp, b, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ADMRL_EDGEWIRE_TRUST", tp)
	dir, _ := rescuelan.DefaultDir("")
	w.store = &rescuelan.Store{Dir: dir, API: apiURL}
	w.SetHandle(func(s *rescue.Session, _ rescue.LANSessionInfo) {
		for {
			c, err := s.AcceptStream(context.Background())
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				exectest.Serve(func(st execproto.StartRequest, rw io.ReadWriter) {
					w.mu.Lock()
					w.execs = append(w.execs, st)
					w.mu.Unlock()
					exectest.Started(rw, false)
					_ = execproto.Write(rw, execproto.TypeStdout, []byte("lan:"+strings.Join(st.Cmd, " ")+"\n"))
					exectest.Exit(rw, 7, 0)
				})(c)
			}()
		}
	})
	return w
}

// seed stores a credential for app on testDevice, as an earlier online
// session would have.
func (w *lanWorld) seed(t *testing.T, c *api.Client, apps ...string) string {
	t.Helper()
	ch, err := ewtrust.LoadTrust()
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/cli/rescue/lan/credentials", w.IssueHandler(nil))
	srv := newHTTPServer(t, mux)
	ic := *c
	ic.BaseURL = srv
	id, err := w.store.Issue(context.Background(), &ic, testOrg, api.RescueLANRequest{Devices: []string{testDevice}, Apps: apps}, ch)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func newHTTPServer(t *testing.T, h http.Handler) string {
	t.Helper()
	s := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second}
	l, err := netListen()
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = s.Serve(l) }()
	t.Cleanup(func() { _ = s.Close() })
	return "http://" + l.Addr().String()
}

// downAPI points ADMRL_API and the saved login at an address where nothing
// listens: every API call fails with connection refused.
func downAPI(t *testing.T) string {
	t.Helper()
	l, err := netListen()
	if err != nil {
		t.Fatal(err)
	}
	u := "http://" + l.Addr().String()
	_ = l.Close()
	dir := t.TempDir()
	t.Setenv("ADMRL_CONFIG_DIR", dir)
	t.Setenv("ADMRL_API", u)
	t.Setenv("ADMRL_ORG", "")
	t.Setenv("NO_COLOR", "1")
	b, _ := json.Marshal(map[string]any{"api": u, "token": "admrl_cli_t", "user_id": "u1", "expires_at": time.Now().Add(time.Hour), "org": testOrg})
	if err := os.WriteFile(filepath.Join(dir, "credentials.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	return u
}

func netListen() (net.Listener, error) { return net.Listen("tcp", "127.0.0.1:0") }

// runIn runs the customer program with empty stdin.
func runIn(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb lockedBuf
	code := run(args, emptyStdin(), &out, &errb)
	return code, out.String(), errb.String()
}

func apiClient(t *testing.T, base string) *api.Client {
	c, err := api.New(base, "test")
	if err != nil {
		t.Fatal(err)
	}
	c.Token = "admrl_cli_t"
	return c
}

// End to end: with the API down, `admrl exec <uuid>` runs over the local
// network against the platform's real rescue LAN server, through the same
// exec client as an online session (stdout and exit code pass through).
func TestExecOfflineOverLAN(t *testing.T) {
	base := downAPI(t)
	w := newLANWorld(t, base, nil)
	w.seed(t, apiClient(t, base), rescue.ApplicationWorkloadExec)

	for _, dev := range []string{testDevice, testDevice + ".admrl"} {
		code, out, errOut := runIn(t, "exec", dev, "--lan-addr", w.Addr(), "--", "uname", "-a")
		if code != 7 || out != "lan:uname -a\n" {
			t.Fatalf("%s: exit %d stdout %q stderr %q", dev, code, out, errOut)
		}
	}
	w.mu.Lock()
	n := len(w.execs)
	w.mu.Unlock()
	if n != 2 {
		t.Fatalf("device ran %d execs", n)
	}
	// The working address was stored: the next run needs no --lan-addr.
	if code, out, errOut := runIn(t, "exec", testDevice, "--", "true"); code != 7 || out != "lan:true\n" {
		t.Fatalf("last address: %d %q %q", code, out, errOut)
	}
	// --lan never: the API error, no LAN.
	if code, _, errOut := runIn(t, "exec", testDevice, "--lan", "never", "--", "true"); code == 7 || !strings.Contains(errOut, "cannot reach") {
		t.Fatalf("never: %d %q", code, errOut)
	}
	// A name never seen online cannot be resolved offline.
	if code, _, errOut := runIn(t, "exec", "edge-1", "--", "true"); code == 7 || !strings.Contains(errOut, "cannot reach") {
		t.Fatalf("name: %d %q", code, errOut)
	}
	if code, _, errOut := runIn(t, "exec", "edge-1", "--lan", "only", "--", "true"); code == 7 || !strings.Contains(errOut, "not a device UUID or a device name used online before") {
		t.Fatalf("name only: %d %q", code, errOut)
	}
	// No credential for files: cp cannot go offline.
	if code, _, errOut := runIn(t, "exec", testDevice, "--lan", "only", "--service", "db", "--", "true"); code != 7 {
		t.Fatalf("service: %d %q", code, errOut) // the credential carries no service list: any service
	}
	// Flag validation.
	if code, _, errOut := runIn(t, "exec", testDevice, "--lan", "sometimes"); code != 2 || !strings.Contains(errOut, "--lan") {
		t.Fatalf("bad mode: %d %q", code, errOut)
	}
	if code, _, errOut := runIn(t, "exec", testDevice, "--lan", "never", "--lan-addr", "1.2.3.4", "--", "x"); code != 2 {
		t.Fatalf("addr with never: %d %q", code, errOut)
	}
}

// --lan only makes no API call at all; a 403 from a reachable API is a
// verdict and never falls back to the LAN, even with a credential stored.
func TestLANOnlyAndVerdicts(t *testing.T) {
	d := newDocAPI(t)
	w := newLANWorld(t, d.srv.URL, nil)
	w.seed(t, apiClient(t, d.srv.URL), rescue.ApplicationWorkloadExec)
	d.json("POST /v1/cli/workload/exec/session", 403, map[string]any{"code": 403, "msg": "you do not have workload_exec access", "data": map[string]any{"error_code": "forbidden"}})

	code, out, errOut := runIn(t, "exec", testDevice, "--lan", "only", "--lan-addr", w.Addr(), "--", "id")
	if code != 7 || out != "lan:id\n" {
		t.Fatalf("only: %d %q %q", code, out, errOut)
	}
	d.mu.Lock()
	calls := len(d.reqs)
	d.mu.Unlock()
	if calls != 0 {
		t.Fatalf("--lan only made %d API calls", calls)
	}
	code, _, errOut = runIn(t, "exec", testDevice, "--lan-addr", w.Addr(), "--", "id")
	if code == 7 || !strings.Contains(errOut, "workload_exec access") {
		t.Fatalf("403 fell back: %d %q", code, errOut)
	}
	if w.Sessions.Load() != 1 {
		t.Fatalf("LAN sessions %d", w.Sessions.Load())
	}
	// Edge 502 page (no envelope): unreachable, so the LAN is used.
	d.on("POST /v1/cli/workload/exec/session", func(rw http.ResponseWriter, r *http.Request) {
		rw.WriteHeader(502)
		_, _ = io.WriteString(rw, "<html>bad gateway</html>")
	})
	if code, out, errOut := runIn(t, "exec", testDevice, "--", "id"); code != 7 || out != "lan:id\n" {
		t.Fatalf("502: %d %q %q", code, out, errOut)
	}
	// The backend cannot reach the device (409 device_unreachable): the
	// control plane cannot open a session, so the LAN is used.
	d.json("POST /v1/cli/workload/exec/session", 409, map[string]any{"code": 409, "msg": "the device did not answer", "data": map[string]any{"error_code": "device_unreachable"}})
	if code, out, errOut := runIn(t, "exec", testDevice, "--", "id"); code != 7 || out != "lan:id\n" {
		t.Fatalf("device_unreachable: %d %q %q", code, out, errOut)
	}
	// 503 with the backend's envelope: a verdict.
	d.json("POST /v1/cli/workload/exec/session", 503, map[string]any{"code": 503, "msg": "sessions unavailable"})
	if code, _, errOut := runIn(t, "exec", testDevice, "--", "id"); code == 7 || !strings.Contains(errOut, "sessions unavailable") {
		t.Fatalf("503 envelope fell back: %d %q", code, errOut)
	}
}

// The API that does not answer within the budget counts as unreachable.
func TestSilentAPIFallsBack(t *testing.T) {
	old := rescuelan.FirstResponseBudget
	rescuelan.FirstResponseBudget = 300 * time.Millisecond
	t.Cleanup(func() { rescuelan.FirstResponseBudget = old })
	d := newDocAPI(t)
	w := newLANWorld(t, d.srv.URL, nil)
	w.seed(t, apiClient(t, d.srv.URL), rescue.ApplicationWorkloadExec)
	hang := func(rw http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(10 * time.Second):
		}
	}
	d.on("GET /v1/ping", hang)
	d.on("POST /v1/cli/workload/exec/session", hang)
	start := time.Now()
	code, out, errOut := runIn(t, "exec", testDevice, "--lan-addr", w.Addr(), "--", "id")
	if code != 7 || out != "lan:id\n" {
		t.Fatalf("%d %q %q", code, out, errOut)
	}
	if el := time.Since(start); el > 8*time.Second {
		t.Fatalf("took %s", el)
	}
}

// Online exec with rescue_lan_available issues a credential in the
// background for exactly (device, workload-exec), does not change the
// command's output or exit code, and does it at most hourly.
func TestExecAutoIssue(t *testing.T) {
	f := newEWFixture(t)
	w := newLANWorld(t, f.api.srv.URL, f.trustEntries(t))
	f.api.on("POST /v1/cli/rescue/lan/credentials", w.IssueHandler(nil))
	f.rescueLAN.Store(true)
	w.IssueDelay = 200 * time.Millisecond

	code, out, errOut := runIn(t, "exec", testDevice, "--relay", "--", "ls")
	if code != 3 || out != "out\n" {
		t.Fatalf("online: %d %q %q", code, out, errOut)
	}
	if n := w.Issued.Load(); n != 1 {
		t.Fatalf("issued %d", n)
	}
	w.mu.Lock()
	body := w.LastIssue
	w.mu.Unlock()
	if devs, _ := body["devices"].([]any); len(devs) != 1 || devs[0] != testDevice {
		t.Fatalf("issue body %v", body)
	}
	if apps, _ := body["apps"].([]any); len(apps) != 1 || apps[0] != rescue.ApplicationWorkloadExec {
		t.Fatalf("issue body %v", body)
	}
	if r := f.api.requests("POST", "/v1/cli/rescue/lan/credentials"); len(r) != 1 || r[0].Header.Get("X-Organization-ID") != testOrg {
		t.Fatalf("issue headers %+v", r)
	}
	ch, _ := ewtrust.LoadTrust()
	if w.store.Find(rescuelan.Want{Org: testOrg, Device: testDevice, App: rescue.ApplicationWorkloadExec}, ch, time.Now()) == nil {
		t.Fatal("credential not stored")
	}
	if code, _, _ := runIn(t, "exec", testDevice, "--relay", "--", "ls"); code != 3 {
		t.Fatal(code)
	}
	if n := w.Issued.Load(); n != 1 {
		t.Fatalf("issued again: %d", n)
	}
	// A failing issue never changes the command's result.
	_ = os.RemoveAll(w.store.Dir)
	w.IssueStatus = 500
	if code, out, errOut := runIn(t, "exec", testDevice, "--relay", "--", "ls"); code != 3 || out != "out\n" || strings.Contains(errOut, "rescue") {
		t.Fatalf("failing issue: %d %q %q", code, out, errOut)
	}
	// --lan never: no issue.
	_ = os.RemoveAll(w.store.Dir)
	before := w.Issued.Load()
	if code, _, _ := runIn(t, "exec", testDevice, "--relay", "--lan", "never", "--", "ls"); code != 3 || w.Issued.Load() != before {
		t.Fatal("issued with --lan never")
	}
	// Without rescue_lan_available: no issue.
	f.rescueLAN.Store(false)
	if code, _, _ := runIn(t, "exec", testDevice, "--relay", "--", "ls"); code != 3 || w.Issued.Load() != before {
		t.Fatal("issued without rescue_lan_available")
	}
}

// A slow issue does not hold the online command's result: the command
// finishes, waiting at most lanExitGrace for the background issue.
func TestAutoIssueDoesNotDelay(t *testing.T) {
	f := newEWFixture(t)
	w := newLANWorld(t, f.api.srv.URL, f.trustEntries(t))
	f.api.on("POST /v1/cli/rescue/lan/credentials", w.IssueHandler(nil))
	f.rescueLAN.Store(true)
	old := lanExitGrace
	lanExitGrace = 100 * time.Millisecond
	t.Cleanup(func() { lanExitGrace = old })
	w.IssueDelay = 3 * time.Second
	start := time.Now()
	code, out, _ := runIn(t, "exec", testDevice, "--relay", "--", "ls")
	if code != 3 || out != "out\n" {
		t.Fatalf("%d %q", code, out)
	}
	if el := time.Since(start); el > 2500*time.Millisecond {
		t.Fatalf("the slow issue delayed the command: %s", el)
	}
}

// rescue lan issue / list / revoke against the contract's routes.
func TestRescueLANCommands(t *testing.T) {
	d := newDocAPI(t)
	d.devicesByName()
	w := newLANWorld(t, d.srv.URL, nil)
	d.on("POST /v1/cli/rescue/lan/credentials", w.IssueHandler(nil))
	code, _, errOut := runIn(t, "rescue", "lan", "issue", "--device", "edge-1", "--app", "exec", "--app", "files", "--ttl", "72h")
	if code != 0 || !strings.Contains(errOut, "Stored rescue LAN credential rl_") {
		t.Fatalf("issue: %d %q", code, errOut)
	}
	body := bodyJSON(t, d.one("POST", "/v1/cli/rescue/lan/credentials").Body)
	if body["ttl_seconds"] != float64(72*3600) || len(body["apps"].([]any)) != 2 || body["devices"].([]any)[0] != testDevice {
		t.Fatalf("body %v", body)
	}
	if hp, _ := body["holder_pub"].(map[string]any); hp["ed25519"] == "" || hp["mldsa65"] == "" {
		t.Fatalf("holder_pub %v", body)
	}
	assertCommon(t, d.one("POST", "/v1/cli/rescue/lan/credentials"))
	stored := w.store.Load(testOrg, false)
	if len(stored) != 1 {
		t.Fatalf("stored %d", len(stored))
	}
	id := stored[0].ID
	d.json("GET /v1/cli/rescue/lan/credentials", 200, map[string]any{"code": 200, "data": []map[string]any{
		{"id": id, "expires_at": stored[0].ExpiresAt, "organisation_id": testOrg, "devices": []string{testDevice}, "apps": []string{"workload-exec", "workload-files"}},
		{"id": "rl_00000000000000000000", "expires_at": time.Now().Add(time.Hour), "organisation_id": testOrg, "fleets": []string{testFleet}, "apps": []string{"workload-exec"}},
	}})
	code, out, errOut := runIn(t, "rescue", "lan", "list")
	if code != 0 || !strings.Contains(out, id) || !strings.Contains(out, "fleet:"+testFleet) || !strings.Contains(out, "workload-exec,workload-files") || !strings.Contains(out, "yes") {
		t.Fatalf("list: %d %q %q", code, out, errOut)
	}
	if code, out, _ := runIn(t, "rescue", "lan", "list", "--local"); code != 0 || !strings.Contains(out, id) || strings.Contains(out, "rl_0000") {
		t.Fatalf("list --local: %d %q", code, out)
	}
	d.json("DELETE /v1/cli/rescue/lan/credentials/"+id, 200, map[string]any{"code": 200})
	if code, _, errOut := runIn(t, "rescue", "lan", "revoke", id); code != 0 || !strings.Contains(errOut, "Revoked") {
		t.Fatalf("revoke: %d %q", code, errOut)
	}
	if len(w.store.Load(testOrg, false)) != 0 {
		t.Fatal("revoked credential still stored")
	}
	for _, args := range [][]string{
		{"rescue", "lan", "issue", "--app", "exec"},
		{"rescue", "lan", "issue", "--device", "edge-1"},
		{"rescue", "lan", "issue", "--device", "edge-1", "--app", "exec", "--ttl", "200h"},
		{"rescue", "lan", "revoke", "nope"},
	} {
		if code, _, errOut := runIn(t, args...); code != 2 {
			t.Errorf("%v: %d %q", args, code, errOut)
		}
	}
	d.json("POST /v1/cli/rescue/lan/credentials", 409, map[string]any{"code": 409, "msg": "no device certificate", "data": map[string]any{"error_code": "no_device_certificate"}})
	if code, _, errOut := runIn(t, "rescue", "lan", "issue", "--device", testDevice, "--app", "exec"); code != 1 || !strings.Contains(errOut, "no LAN certificate yet") {
		t.Errorf("409: %d %q", code, errOut)
	}
	if code, out, _ := runIn(t, "rescue", "lan", "--help"); code != 0 || !strings.Contains(out, "issue") || !strings.Contains(out, "revoke") {
		t.Errorf("help: %q", out)
	}
	if code, out, _ := runIn(t, "exec", "--help"); code != 0 || !strings.Contains(out, "--lan-addr") || !strings.Contains(out, "Offline:") {
		t.Errorf("exec help: %q", out)
	}
}

// cp offline: the files session goes to the device over the LAN with the
// workload-files application; without a files credential it says so.
func TestCpOfflineOverLAN(t *testing.T) {
	base := downAPI(t)
	devEnv(t)
	t.Setenv("ADMRL_API", base)
	b, _ := json.Marshal(map[string]any{"api": base, "token": "admrl_cli_t", "user_id": "u1", "expires_at": time.Now().Add(time.Hour), "org": testOrg})
	if err := os.WriteFile(filepath.Join(os.Getenv("ADMRL_CONFIG_DIR"), "credentials.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	w := newLANWorld(t, base, nil)
	src := filepath.Join(t.TempDir(), "fix.conf")
	_ = os.WriteFile(src, []byte("x"), 0o600)
	w.seed(t, apiClient(t, base), rescue.ApplicationWorkloadExec)
	// auto without a covering credential: the API error as before.
	if code, _, errOut := runIn(t, "cp", src, testDevice+":data"); code == 0 || !strings.Contains(errOut, "cannot reach") {
		t.Fatalf("no files credential: %d %q", code, errOut)
	}
	if code, _, errOut := runIn(t, "cp", src, testDevice+":data", "--lan", "only"); code == 0 || !strings.Contains(errOut, "for workload-files") {
		t.Fatalf("no files credential, only: %d %q", code, errOut)
	}
	w.seed(t, apiClient(t, base), rescue.ApplicationWorkloadFiles)
	apps := make(chan string, 4)
	w.SetHandle(func(s *rescue.Session, info rescue.LANSessionInfo) {
		apps <- info.App
		_ = s.Close()
	})
	_, _, _ = runIn(t, "cp", src, testDevice+":data", "--lan-addr", w.Addr())
	select {
	case app := <-apps:
		if app != rescue.ApplicationWorkloadFiles {
			t.Fatalf("app %q", app)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cp did not reach the device over the LAN")
	}
}
