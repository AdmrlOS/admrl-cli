package edgewire

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/forward"
	"github.com/AdmrlOS/edgewire/grant"
	"github.com/AdmrlOS/edgewire/identity"
	"github.com/AdmrlOS/edgewire/path"
	"github.com/AdmrlOS/edgewire/server"
	"github.com/AdmrlOS/edgewire/signal"
	"github.com/qdynamicsco/admrl-cli/internal/api"
)

const (
	org = "11111111-1111-4111-8111-111111111111"
	dev = "22222222-2222-4222-8222-222222222222"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// rig is a loopback device (library server) behind an in-memory signaler.
type rig struct {
	cred  *api.SSHSession
	opts  Options
	log   *syncBuf
	trust *grant.TrustStore
	issue *grant.Issuer
	clock *atomic.Int64 // unix seconds offset, for renewal
	// authed is closed when the device finished authenticating a client.
	authed chan struct{}
}

// newRig echoes on a configured "web" service. mod edits the grant before signing.
func newRig(t *testing.T, mod func(*grant.Grant)) *rig {
	return newRigVersion(t, mod, false)
}

func newRigVersion(t *testing.T, mod func(*grant.Grant), legacy bool) *rig {
	t.Helper()
	ck, dk := must(identity.Generate()), must(identity.Generate())
	iss := grant.NewIssuer(must(identity.Generate()))
	trust := grant.NewTrustStore()

	now := time.Now()
	g := &grant.Grant{
		V: grant.VersionApplication, Application: grant.ApplicationWorkloadForward, SID: must(grant.NewSID("ew")), Org: org, Dev: dev, Principal: "user:alice", Scope: grant.ScopeStandard,
		ClientPub: ck.Public(), DevicePub: dk.Public(), Targets: []string{"web"}, Paths: grant.Paths{NATS: true},
		ICEServers: []grant.ICEServer{}, Preset: grant.PresetDefault, Limits: grant.Limits{Streams: 16},
		NBF: now.Add(-time.Minute).Unix(), EXP: now.Add(14 * time.Minute).Unix(),
	}
	if mod != nil {
		mod(g)
	}
	if err := trust.Add(iss.KID, g.Scope, iss.Key.Public()); err != nil {
		t.Fatal(err)
	}
	application := g.Application
	policy := grant.CompatibilityPolicy{}
	if legacy {
		policy.LegacyRescueApplication = application
		g.V, g.Application = 1, ""
	}
	sg := signFixture(t, iss, g)

	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { echo.Close() })
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); c.Close() }()
		}
	}()

	cs, ds := signal.NewMemPair()
	answer := make(chan signal.ICEInfo, 1)
	authed := make(chan struct{})
	go func() {
		s, err := server.Accept(context.Background(), sg, ds,
			forward.Targets{g.Targets[0]: {ID: g.Targets[0], Kind: forward.KindTCP, Address: echo.Addr().String()}},
			server.Options{Trust: trust, Key: dk, Application: application, Compatibility: policy, IncludeLoopback: true, Answer: func(i signal.ICEInfo) error { answer <- i; return nil }})
		if err == nil {
			close(authed)
			t.Cleanup(func() { s.Close(0, "") })
		}
	}()
	ice := <-answer
	lb := &syncBuf{}
	return &rig{
		cred:  &api.SSHSession{SessionID: g.SID, DeviceID: dev, SignedGrant: &sg, DeviceICE: &ice},
		opts:  Options{Key: ck, Trust: trust, Device: dev, Scope: g.Scope, Application: application, Compatibility: policy, Signaler: cs, IncludeLoopback: true, Log: log.New(lb, "", 0), Debug: true},
		log:   lb,
		trust: trust, authed: authed,
		issue: iss,
	}
}

// breakICE points the client at an ICE agent that does not exist, so the
// session can only come up on the NATS path (no race with a fast loopback).
func (r *rig) breakICE() {
	r.cred.DeviceICE = &signal.ICEInfo{Ufrag: "nobody", Pwd: "nobodynobodynobodynobody", Candidates: []string{}}
	r.opts.ICETimeout = 50 * time.Millisecond
}

func roundTrip(t *testing.T, c *Conn, target string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	st, err := c.OpenStream(ctx, target)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	_ = st.SetReadDeadline(time.Now().Add(15 * time.Second))
	if _, err := io.ReadFull(st, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo %q %v", buf, err)
	}
}

func TestDialDirectAndStream(t *testing.T) {
	r := newRig(t, nil)
	c, err := Dial(context.Background(), nil, r.cred, r.opts)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Stop()
	if k := c.Path().Kind; k != path.Direct {
		t.Fatalf("path %v", k)
	}
	roundTrip(t, c, "web")
	if !strings.Contains(r.log.String(), "direct path") {
		t.Errorf("log %q", r.log.String())
	}
	if _, err := c.OpenStream(context.Background(), "nope"); err == nil {
		t.Error("ungranted target opened")
	}
}

func TestRelayOnlyUsesNATSPath(t *testing.T) {
	r := newRig(t, nil)
	r.opts.RelayOnly = true
	r.breakICE()
	c, err := Dial(context.Background(), nil, r.cred, r.opts)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Stop()
	if k := c.Path().Kind; k != path.NATS {
		t.Fatalf("path %v", k)
	}
	roundTrip(t, c, "web")
	if !strings.Contains(r.log.String(), "relaying through the mesh") {
		t.Errorf("log %q", r.log.String())
	}
}

func TestDirectOnlyRefusesRelay(t *testing.T) {
	r := newRig(t, nil)
	r.opts.DirectOnly = true
	r.breakICE()
	_, err := Dial(context.Background(), nil, r.cred, r.opts)
	if !errors.Is(err, ErrNoDirectPath) {
		t.Fatalf("err = %v", err)
	}
}

func TestNoPathWithoutNATSGrant(t *testing.T) {
	r := newRig(t, func(g *grant.Grant) { g.Paths = grant.Paths{} })
	r.opts.RelayOnly = true
	_, err := Dial(context.Background(), nil, r.cred, r.opts)
	if err == nil || !strings.Contains(err.Error(), "relay-only") {
		t.Fatalf("err = %v", err)
	}
}

func TestDialRejectsBadSessions(t *testing.T) {
	if _, err := Dial(context.Background(), nil, &api.SSHSession{}, Options{}); err == nil {
		t.Error("session without a grant accepted")
	}
	r := newRig(t, nil)
	r.opts.Key = must(identity.Generate())
	if _, err := Dial(context.Background(), nil, r.cred, r.opts); err == nil {
		t.Error("foreign key accepted")
	}
	r = newRig(t, nil)
	bad := *r.cred.SignedGrant
	bad.Grant = []byte("junk")
	r.cred.SignedGrant = &bad
	if _, err := Dial(context.Background(), nil, r.cred, r.opts); err == nil || !strings.Contains(err.Error(), "unacceptable grant") {
		t.Errorf("err = %v", err)
	}
}

func TestRenewAt(t *testing.T) {
	g := &grant.Grant{NBF: 1000, EXP: 1900}
	if got := renewAt(g).Unix(); got != 1600 {
		t.Errorf("renewAt = %d", got)
	}
}

func TestRenewsAtTwoThirds(t *testing.T) {
	// A 6 s grant renews after 4 s; the nbf is back-dated 2 s so ~2 s remain.
	r := newRig(t, func(g *grant.Grant) {
		now := time.Now()
		g.NBF, g.EXP = now.Add(-2*time.Second).Unix(), now.Add(4*time.Second).Unix()
	})
	// the device checks the renewal against the same issuer
	renewed := make(chan string, 4)
	r.opts.Renew = func(_ context.Context, sid string, _ grant.SignedGrant, _ string) (grant.SignedGrant, error) {
		renewed <- sid
		g, _ := r.cred.SignedGrant.Decode()
		n := *g
		n.NBF, n.EXP = g.NBF, time.Now().Add(14*time.Minute).Unix()
		return r.issue.Sign(&n)
	}
	r.opts.Debug = true
	c, err := Dial(context.Background(), nil, r.cred, r.opts)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Stop()
	select {
	case sid := <-renewed:
		if sid != r.cred.SessionID {
			t.Errorf("renewed %q", sid)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no renewal")
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Until(time.Unix(c.Grant().EXP, 0)) < time.Minute {
		if time.Now().After(deadline) {
			t.Fatalf("grant not extended; log: %s", r.log.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
	roundTrip(t, c, "web")
}

func TestRenewFailureIsLoggedAndRetried(t *testing.T) {
	old := renewRetry
	renewRetry = 50 * time.Millisecond
	defer func() { renewRetry = old }()
	r := newRig(t, func(g *grant.Grant) {
		now := time.Now()
		g.NBF, g.EXP = now.Add(-10*time.Minute).Unix(), now.Add(time.Minute).Unix() // two thirds is long past
	})
	var calls atomic.Int32
	r.opts.Renew = func(context.Context, string, grant.SignedGrant, string) (grant.SignedGrant, error) {
		calls.Add(1)
		return grant.SignedGrant{}, errors.New("boom")
	}
	c, err := Dial(context.Background(), nil, r.cred, r.opts)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Stop()
	deadline := time.Now().Add(5 * time.Second)
	for calls.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if calls.Load() < 2 || !strings.Contains(r.log.String(), "could not renew the session: boom") {
		t.Fatalf("calls=%d log=%q", calls.Load(), r.log.String())
	}
}

func TestQuietHidesRoutineNotices(t *testing.T) {
	var b syncBuf
	o := Options{Log: log.New(&b, "", 0), Quiet: true}
	o.infof("routine")
	o.Debug = true
	o.infof("shown")
	if b.String() != "shown\n" {
		t.Errorf("log %q", b.String())
	}
}

// The relay must be refused before the client authenticates over it: the
// device never sees a completed handshake.
func TestDirectOnlyRefusesBeforeAuth(t *testing.T) {
	r := newRig(t, nil)
	r.opts.DirectOnly = true
	r.breakICE() // ICE never connects; the library would fall back to NATS
	_, err := Dial(context.Background(), nil, r.cred, r.opts)
	if !errors.Is(err, ErrNoDirectPath) {
		t.Fatalf("err = %v", err)
	}
	select {
	case <-r.authed:
		t.Fatal("the client authenticated to the device over the relay")
	case <-time.After(600 * time.Millisecond):
	}
}

func TestDirectOnlyStillConnectsDirect(t *testing.T) {
	r := newRig(t, nil)
	r.opts.DirectOnly = true
	c, err := Dial(context.Background(), nil, r.cred, r.opts)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Stop()
	roundTrip(t, c, "web")
}

func TestGrantChecks(t *testing.T) {
	dial := func(r *rig) error {
		c, err := Dial(context.Background(), nil, r.cred, r.opts)
		if err == nil {
			c.Stop()
		}
		return err
	}
	t.Run("wrong device", func(t *testing.T) {
		r := newRig(t, nil)
		r.opts.Device = "33333333-3333-4333-8333-333333333333"
		if err := dial(r); err == nil || !strings.Contains(err.Error(), "grant is for device") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("wrong scope", func(t *testing.T) {
		r := newRig(t, nil)
		r.opts.Scope = grant.ScopeRescue
		if err := dial(r); err == nil || !strings.Contains(err.Error(), "grant scope") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("wrong session", func(t *testing.T) {
		r := newRig(t, nil)
		r.cred.SessionID = "ew_other"
		if err := dial(r); err == nil || !strings.Contains(err.Error(), "grant is for session") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("untrusted issuer", func(t *testing.T) {
		r := newRig(t, nil)
		r.opts.Trust = grant.NewTrustStore()
		if err := dial(r); err == nil || !errors.Is(err, grant.ErrUnknown) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("no expected device", func(t *testing.T) {
		r := newRig(t, nil)
		r.opts.Device = ""
		if err := dial(r); err == nil {
			t.Fatal("a grant was accepted without an expected device")
		}
	})
	t.Run("matching", func(t *testing.T) {
		if err := dial(newRig(t, nil)); err != nil {
			t.Fatal(err)
		}
	})
}

func TestDialFailsClosedWithoutTrust(t *testing.T) {
	p := filepath.Join(t.TempDir(), "empty-trust.json")
	if err := os.WriteFile(p, []byte(`[]`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(trustEnv, p)
	r := newRig(t, nil)
	r.opts.Trust = nil
	_, err := Dial(context.Background(), nil, r.cred, r.opts)
	if !errors.Is(err, ErrNoTrust) || err.Error() != "EdgeWire issuer keys are not embedded in this build" {
		t.Fatalf("err = %v", err)
	}
}

func TestDialUsesTrustFileOverride(t *testing.T) {
	r := newRig(t, nil)
	ed, ml := r.issue.Key.Public().B64()
	entries := []map[string]string{{"kid": r.issue.KID, "scope": grant.ScopeStandard, "ed25519": ed, "mldsa65": ml}}
	b, _ := json.Marshal(entries)
	p := filepath.Join(t.TempDir(), "trust.json")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(trustEnv, p)
	r.opts.Trust = nil
	c, err := Dial(context.Background(), nil, r.cred, r.opts)
	if err != nil {
		t.Fatal(err)
	}
	c.Stop()
}

func TestParseTrust(t *testing.T) {
	if _, err := ParseTrust([]byte(`[]`)); !errors.Is(err, ErrNoTrust) {
		t.Errorf("empty list: %v", err)
	}
	if _, err := ParseTrust([]byte(`nope`)); err == nil {
		t.Error("garbage accepted")
	}
	k := must(identity.Generate())
	ed, ml := k.Public().B64()
	good := fmt.Sprintf(`[{"kid":%q,"scope":"standard","ed25519":%q,"mldsa65":%q}]`, grant.KID(k.Public()), ed, ml)
	if _, err := ParseTrust([]byte(good)); err != nil {
		t.Errorf("good list: %v", err)
	}
	for name, bad := range map[string]string{
		"kid not derived from key": fmt.Sprintf(`[{"kid":"x","scope":"standard","ed25519":%q,"mldsa65":%q}]`, ed, ml),
		"bad scope":                fmt.Sprintf(`[{"kid":%q,"scope":"root","ed25519":%q,"mldsa65":%q}]`, grant.KID(k.Public()), ed, ml),
		"bad key":                  fmt.Sprintf(`[{"kid":%q,"scope":"standard","ed25519":"AA==","mldsa65":%q}]`, grant.KID(k.Public()), ml),
	} {
		if _, err := ParseTrust([]byte(bad)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestEmbeddedProductionTrust(t *testing.T) {
	t.Setenv(trustEnv, "")
	if _, err := LoadTrust(); err != nil {
		t.Fatalf("normal builds must load embedded issuer trust without an override: %v", err)
	}
	var entries []map[string]string
	if err := json.Unmarshal(trustJSON, &entries); err != nil {
		t.Fatal(err)
	}
	approved := map[string]string{
		"caf357dec4f8ad36": grant.ScopeStandard,
		"b839f7eea346fa81": grant.ScopeRescue,
	}
	seen := make(map[string]bool)
	for _, entry := range entries {
		if len(entry) != 4 {
			t.Fatal("embedded trust must contain only public kid/scope/ed25519/mldsa65 fields")
		}
		for _, field := range []string{"kid", "scope", "ed25519", "mldsa65"} {
			if entry[field] == "" {
				t.Fatalf("missing public trust field %s", field)
			}
		}
		if seen[entry["kid"]] {
			t.Fatal("duplicate embedded issuer KID")
		}
		seen[entry["kid"]] = true
		pub, err := identity.ParseB64(entry["ed25519"], entry["mldsa65"])
		if err != nil || grant.KID(pub) != entry["kid"] {
			t.Fatalf("invalid embedded public root: %v", err)
		}
		if scope, ok := approved[entry["kid"]]; ok {
			if scope != entry["scope"] {
				t.Fatalf("approved root has wrong scope: %s", entry["kid"])
			}
			delete(approved, entry["kid"])
		}
	}
	if len(approved) != 0 {
		t.Fatalf("approved standard/rescue production roots missing: %v", approved)
	}
}

func TestRenewSendsNATSPubAndChecksGrant(t *testing.T) {
	r := newRig(t, nil)
	r.opts.NATSPub = "UNATSKEY"
	var got atomic.Value
	other := *r.cred.SignedGrant // validly signed, but then the check on sid fails below
	r.opts.Renew = func(_ context.Context, sid string, _ grant.SignedGrant, natsPub string) (grant.SignedGrant, error) {
		got.Store(natsPub)
		return other, nil
	}
	c, err := Dial(context.Background(), nil, r.cred, r.opts)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Stop()
	c.renew(context.Background(), r.cred.SessionID)
	if got.Load() != "UNATSKEY" {
		t.Errorf("nats_pub = %v", got.Load())
	}
	// A renewal for a different device is refused and logged.
	c.opts.Device = "33333333-3333-4333-8333-333333333333"
	c.renew(context.Background(), r.cred.SessionID)
	if !strings.Contains(r.log.String(), "grant is for device") {
		t.Errorf("log %q", r.log.String())
	}
}
