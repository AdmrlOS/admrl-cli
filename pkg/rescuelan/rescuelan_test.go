package rescuelan_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/identity"
	"github.com/AdmrlOS/admiral-edgewire-platform/rescue"
	"github.com/qdynamicsco/admrl-cli/pkg/api"
	"github.com/qdynamicsco/admrl-cli/pkg/ewtrust"
	"github.com/qdynamicsco/admrl-cli/pkg/rescuelan"
	"github.com/qdynamicsco/admrl-cli/pkg/rescuelan/rescuelantest"
)

const (
	org   = "0b9f1c2e-1111-4222-8333-944455556666"
	org2  = "0b9f1c2e-2222-4222-8333-944455556666"
	dev   = "6a0d8c6e-5b7f-4c41-9d0e-1a2b3c4d5e6f"
	other = "6a0d8c6e-5b7f-4c41-9d0e-1a2b3c4d5e70"
	fleet = "f1ee7000-0000-4000-8000-000000000001"
)

type fixture struct {
	w     *rescuelantest.World
	store *rescuelan.Store
	ch    *rescue.Chain
	srv   *httptest.Server
	c     *api.Client
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	w := rescuelantest.New(t, org, dev, fleet)
	tp := filepath.Join(t.TempDir(), "trust.json")
	if err := os.WriteFile(tp, w.TrustJSON(), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ADMRL_EDGEWIRE_TRUST", tp)
	ch, err := ewtrust.LoadTrust()
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/cli/rescue/lan/credentials", w.IssueHandler(nil))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	c, _ := api.New(srv.URL, "test")
	c.Token = "admrl_cli_t"
	return &fixture{w: w, store: &rescuelan.Store{Dir: filepath.Join(t.TempDir(), "lan"), API: srv.URL}, ch: ch, srv: srv, c: c}
}

func (f *fixture) issue(t *testing.T, r api.RescueLANRequest) string {
	t.Helper()
	id, err := f.store.Issue(context.Background(), f.c, org, r, f.ch)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// Issue stores the credential with its certificates; files are 0600 in
// 0700 directories, the holder key is saved once and reused, and Load reads
// back what was stored.
func TestStoreRoundTripAndPermissions(t *testing.T) {
	f := newFixture(t)
	id := f.issue(t, api.RescueLANRequest{Devices: []string{dev}, Apps: []string{rescue.ApplicationWorkloadExec}})
	id2 := f.issue(t, api.RescueLANRequest{Devices: []string{dev}, Apps: []string{rescue.ApplicationWorkloadFiles}})
	if id == id2 {
		t.Fatal("same id twice")
	}
	got := f.store.Load(org, false)
	if len(got) != 2 {
		t.Fatalf("stored %d", len(got))
	}
	e := got[0]
	if e.Org != org || len(e.DeviceCerts) != 1 || len(e.IssuerCerts) != 1 || e.IssuerCert == nil || e.ExpiresAt.Before(time.Now().Add(23*time.Hour)) {
		t.Fatalf("entry %+v", e)
	}
	u, _ := url.Parse(f.srv.URL)
	dir := filepath.Join(f.store.Dir, "rescue", strings.ReplaceAll(u.Host, ":", "_"), org)
	if runtime.GOOS != "windows" {
		for _, p := range []string{f.store.Dir, filepath.Join(f.store.Dir, "rescue", strings.ReplaceAll(u.Host, ":", "_")), dir} {
			if st, err := os.Stat(p); err != nil || st.Mode().Perm() != 0o700 {
				t.Errorf("%s: %v %v", p, st.Mode(), err)
			}
		}
		for _, p := range []string{filepath.Join(dir, id+".json"), filepath.Join(f.store.Dir, "holder.key")} {
			if st, err := os.Stat(p); err != nil || st.Mode().Perm() != 0o600 {
				t.Errorf("%s: %v %v", p, st, err)
			}
		}
		// A group-writable file is not trusted.
		_ = os.Chmod(filepath.Join(dir, id+".json"), 0o620)
		if n := len(f.store.Load(org, false)); n != 1 {
			t.Errorf("group-writable file loaded: %d", n)
		}
		_ = os.Chmod(filepath.Join(dir, id+".json"), 0o600)
	}
	// No temp files are left behind.
	ents, _ := os.ReadDir(dir)
	for _, de := range ents {
		if strings.Contains(de.Name(), ".tmp") {
			t.Errorf("left %s", de.Name())
		}
	}
	// Both credentials are bound to the same holder key.
	k, err := f.store.Holder()
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range f.store.Load(org, false) {
		c, err := rescue.VerifyLANCredential(f.ch, e.Credential, e.IssuerCert, time.Now())
		if err != nil || !c.HolderPub.Equal(k.Public()) {
			t.Fatalf("%s: %v", e.ID, err)
		}
	}
	if !f.store.Remove(id) || f.store.Remove(id) || len(f.store.Load(org, false)) != 1 {
		t.Fatal("remove")
	}
	// Names seen online.
	if err := f.store.RememberName(org, "edge-1", dev); err != nil {
		t.Fatal(err)
	}
	if got, ok := f.store.LookupName("", true, "edge-1"); !ok || got != dev {
		t.Fatalf("lookup %q %v", got, ok)
	}
	if _, ok := f.store.LookupName(org2, false, "edge-1"); ok {
		t.Fatal("name found in another organisation")
	}
}

// Find picks a stored credential only for its device, application,
// service, organisation and holder key, and never an expired one.
func TestFindSelection(t *testing.T) {
	f := newFixture(t)
	f.issue(t, api.RescueLANRequest{Devices: []string{dev}, Apps: []string{rescue.ApplicationWorkloadExec}})
	f.issue(t, api.RescueLANRequest{Devices: []string{dev}, Apps: []string{rescue.ApplicationWorkloadDev}, Services: []string{"web"}})
	now := time.Now()
	cases := []struct {
		w    rescuelan.Want
		want bool
	}{
		{rescuelan.Want{Org: org, Device: dev, App: rescue.ApplicationWorkloadExec}, true},
		{rescuelan.Want{Org: org, Device: strings.ToUpper(dev), App: rescue.ApplicationWorkloadExec}, true},
		{rescuelan.Want{Org: org, Device: dev, App: rescue.ApplicationWorkloadExec, Service: "db"}, true}, // any service
		{rescuelan.Want{AnyOrg: true, Device: dev, App: rescue.ApplicationWorkloadExec}, true},
		{rescuelan.Want{Org: org2, Device: dev, App: rescue.ApplicationWorkloadExec}, false}, // other organisation
		{rescuelan.Want{Org: org, Device: other, App: rescue.ApplicationWorkloadExec}, false},
		{rescuelan.Want{Org: org, Device: dev, App: rescue.ApplicationWorkloadFiles}, false},
		{rescuelan.Want{Org: org, Device: dev, App: rescue.ApplicationWorkloadDev, Service: "web"}, true},
		{rescuelan.Want{Org: org, Device: dev, App: rescue.ApplicationWorkloadDev, Service: "db"}, false},
		{rescuelan.Want{Org: org, Device: dev, App: rescue.ApplicationWorkloadDev}, false}, // restricted to named services
		{rescuelan.Want{Org: org, Device: "edge-1", App: rescue.ApplicationWorkloadExec}, false},
	}
	for _, c := range cases {
		if got := f.store.Find(c.w, f.ch, now) != nil; got != c.want {
			t.Errorf("%+v: found=%v", c.w, got)
		}
	}
	w := rescuelan.Want{Org: org, Device: dev, App: rescue.ApplicationWorkloadExec}
	if f.store.Find(w, f.ch, now.Add(25*time.Hour)) != nil {
		t.Error("expired credential selected")
	}
	// Fleet scope covers a device whose stored certificate names the fleet.
	f.issue(t, api.RescueLANRequest{Fleets: []string{fleet}, Apps: []string{rescue.ApplicationWorkloadFiles}})
	if f.store.Find(rescuelan.Want{Org: org, Device: dev, App: rescue.ApplicationWorkloadFiles}, f.ch, now) == nil {
		t.Error("fleet credential not selected")
	}
	// Another holder key on this machine makes the stored credentials useless.
	k, _ := identity.Generate()
	if err := os.Remove(filepath.Join(f.store.Dir, "holder.key")); err != nil {
		t.Fatal(err)
	}
	if err := k.Save(f.store.Dir, "holder.key"); err != nil {
		t.Fatal(err)
	}
	if f.store.Find(w, f.ch, now) != nil {
		t.Error("credential of another holder selected")
	}
	// A rescue chain without the world's root verifies nothing.
	other, _ := identity.Generate()
	ed, ml := other.Public().B64()
	ch2, err := ewtrust.ParseTrust([]byte(fmt.Sprintf(`[{"kid":%q,"scope":"rescue","role":"root","ed25519":%q,"mldsa65":%q}]`, kidOf(other), ed, ml)))
	if err != nil {
		t.Fatal(err)
	}
	if f.store.Find(w, ch2, now) != nil {
		t.Error("credential selected under foreign trust")
	}
}

func kidOf(k *identity.Keypair) string { return rescue.KID(k.Public()) }

// The decision rule: transport failures, the budget and edge 502/503/504
// pages are unreachable; any answer of the backend is a verdict.
func TestUnreachable(t *testing.T) {
	yes := []error{
		rescuelan.ErrNoResponse, context.DeadlineExceeded,
		&url.Error{Op: "Post", URL: "https://x", Err: &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}},
		&url.Error{Op: "Post", URL: "https://x", Err: &net.DNSError{Err: "no such host", Name: "x", IsNotFound: true}},
		&url.Error{Op: "Post", URL: "https://x", Err: io.ErrUnexpectedEOF},
		syscall.ENETUNREACH,
		&api.Error{Status: 502, NoEnvelope: true}, &api.Error{Status: 504, NoEnvelope: true},
	}
	for _, e := range yes {
		if !rescuelan.Unreachable(e) {
			t.Errorf("%v: not unreachable", e)
		}
	}
	no := []error{nil, errors.New("x"), &api.Error{Status: 401}, &api.Error{Status: 403}, &api.Error{Status: 404},
		&api.Error{Status: 409, Code: "device_unreachable"}, &api.Error{Status: 503}, &api.Error{Status: 500, NoEnvelope: true}}
	for _, e := range no {
		if rescuelan.Unreachable(e) {
			t.Errorf("%v: unreachable", e)
		}
	}
	for _, c := range []struct {
		err  error
		want bool
	}{
		{&api.Error{Status: 409, Code: "device_unreachable"}, true},
		{&api.Error{Status: 504, Code: "device_unreachable"}, true},
		{&api.Error{Status: 409, Code: "ssh_disabled"}, false},
		{&api.Error{Status: 403, Code: "device_unreachable"}, false},
		{&api.Error{Status: 504, NoEnvelope: true}, false},
		{nil, false},
	} {
		if got := rescuelan.DeviceUnreachable(c.err); got != c.want {
			t.Errorf("DeviceUnreachable(%v) = %v", c.err, got)
		}
	}
}

// Probe: silence past the budget and a dead port are unreachable; any
// answer of the backend, even a 403 or a 503 with an envelope, is not.
func TestProbe(t *testing.T) {
	old := rescuelan.FirstResponseBudget
	rescuelan.FirstResponseBudget = 200 * time.Millisecond
	t.Cleanup(func() { rescuelan.FirstResponseBudget = old })
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
		}
	}))
	defer slow.Close()
	if err := rescuelan.Probe(context.Background(), nil, slow.URL); !rescuelan.Unreachable(err) {
		t.Errorf("slow: %v", err)
	}
	dead := httptest.NewServer(http.NotFoundHandler())
	dead.Close()
	if err := rescuelan.Probe(context.Background(), nil, dead.URL); !rescuelan.Unreachable(err) {
		t.Errorf("dead: %v", err)
	}
	for _, c := range []struct {
		status int
		body   string
		want   bool
	}{{403, `{"code":403}`, false}, {503, `{"code":503,"msg":"x"}`, false}, {502, `<html>bad gateway</html>`, true}, {200, `{}`, false}} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(c.status)
			_, _ = io.WriteString(w, c.body)
		}))
		if err := rescuelan.Probe(context.Background(), nil, s.URL); rescuelan.Unreachable(err) != c.want {
			t.Errorf("%d %s: %v", c.status, c.body, err)
		}
		s.Close()
	}
}

// Automatic issue: runs in the background, at most once per hour per
// (device, application, service) including failures, and not while a
// stored credential has more than half its life left.
func TestAutoIssueRateLimit(t *testing.T) {
	f := newFixture(t)
	f.w.IssueDelay = 300 * time.Millisecond
	a := rescuelan.AutoIssue{Client: f.c, Org: org, Device: dev, App: rescue.ApplicationWorkloadExec, Chain: f.ch}
	start := time.Now()
	p := f.store.Start(a)
	if time.Since(start) > 100*time.Millisecond {
		t.Fatalf("Start blocked for %s", time.Since(start))
	}
	if p == nil {
		t.Fatal("no issue started")
	}
	if f.store.Start(a) != nil {
		t.Fatal("second issue while the first runs")
	}
	p.Wait(5 * time.Second)
	if n := f.w.Issued.Load(); n != 1 {
		t.Fatalf("issued %d", n)
	}
	if f.store.Find(rescuelan.Want{Org: org, Device: dev, App: rescue.ApplicationWorkloadExec}, f.ch, time.Now()) == nil {
		t.Fatal("not stored")
	}
	if f.store.Start(a) != nil {
		t.Fatal("issued again within the hour")
	}
	// Another application is another key.
	b := a
	b.App = rescue.ApplicationWorkloadFiles
	f.w.IssueStatus = 403
	p = f.store.Start(b)
	p.Wait(5 * time.Second)
	if n := f.w.Issued.Load(); n != 2 {
		t.Fatalf("issued %d", n)
	}
	// A refusal also counts: no retry within the hour.
	if f.store.Start(b) != nil {
		t.Fatal("retried a refusal within the hour")
	}
	// After the hour (simulated), a fresh credential is not re-issued.
	old := rescuelan.IssueEvery
	rescuelan.IssueEvery = time.Millisecond
	t.Cleanup(func() { rescuelan.IssueEvery = old })
	time.Sleep(5 * time.Millisecond)
	if f.store.Start(a) != nil {
		t.Fatal("re-issued while the stored credential is fresh")
	}
}

// An automatic issue refused because the fleet enforces customer-held
// control (409 control_enforced) calls Enforced; any other refusal does not.
func TestAutoIssueControlEnforced(t *testing.T) {
	f := newFixture(t)
	var n atomic.Int32
	f.w.IssueStatus, f.w.IssueCode = 409, "control_enforced"
	a := rescuelan.AutoIssue{Client: f.c, Org: org, Device: dev, App: rescue.ApplicationWorkloadExec, Chain: f.ch, Enforced: func() { n.Add(1) }}
	f.store.Start(a).Wait(5 * time.Second)
	if n.Load() != 1 {
		t.Fatalf("enforced called %d times", n.Load())
	}
	f.w.IssueStatus, f.w.IssueCode = 403, ""
	b := a
	b.App = rescue.ApplicationWorkloadFiles
	f.store.Start(b).Wait(5 * time.Second)
	if n.Load() != 1 {
		t.Fatal("enforced called for another refusal")
	}
}

// Dial reaches the real platform LAN server with a stored credential,
// remembers the working address, and maps refusals to one line.
func TestDialAndRevocation(t *testing.T) {
	f := newFixture(t)
	id := f.issue(t, api.RescueLANRequest{Devices: []string{dev}, Apps: []string{rescue.ApplicationWorkloadExec}})
	std, err := ewtrust.StandardChain()
	if err != nil {
		t.Fatal(err)
	}
	w := rescuelan.Want{Org: org, Device: dev, App: rescue.ApplicationWorkloadExec}
	c := f.store.Find(w, f.ch, time.Now())
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	s, err := f.store.Dial(ctx, c, w, rescuelan.DialOptions{Addr: f.w.Addr(), DeviceTrust: std})
	if err != nil {
		t.Fatal(err)
	}
	st, err := s.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = st.Write([]byte("ping"))
	b := make([]byte, 4)
	if _, err := io.ReadFull(st, b); err != nil || string(b) != "ping" {
		t.Fatalf("%q %v", b, err)
	}
	_ = s.Close()
	if e := f.store.Load(org, false)[0]; e.Addrs[dev] != f.w.Addr() {
		t.Fatalf("address not remembered: %v", e.Addrs)
	}
	f.w.Revoke(id)
	c = f.store.Find(w, f.ch, time.Now())
	_, err = f.store.Dial(ctx, c, w, rescuelan.DialOptions{DeviceTrust: std})
	if err == nil || !strings.Contains(rescuelan.DialError(err), "revoked") {
		t.Fatalf("revoked: %v (%s)", err, rescuelan.DialError(err))
	}
}

func TestParseModeAndDir(t *testing.T) {
	for _, s := range []string{"", "auto", "never", "only"} {
		if _, err := rescuelan.ParseMode(s); err != nil {
			t.Error(s, err)
		}
	}
	if _, err := rescuelan.ParseMode("sometimes"); err == nil {
		t.Error("bad mode accepted")
	}
	t.Setenv("ADMRL_LAN_DIR", "/x/lan")
	if d, _ := rescuelan.DefaultDir("/c"); d != "/x/lan" {
		t.Error(d)
	}
	t.Setenv("ADMRL_LAN_DIR", "")
	t.Setenv("ADMRL_CONFIG_DIR", "/y")
	if d, _ := rescuelan.DefaultDir("/c"); d != filepath.Join("/y", "lan") {
		t.Error(d)
	}
	t.Setenv("ADMRL_CONFIG_DIR", "")
	if d, _ := rescuelan.DefaultDir("/c"); d != filepath.Join("/c", "lan") {
		t.Error(d)
	}
}
