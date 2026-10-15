package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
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
	"github.com/AdmrlOS/edgewire/server"
	"github.com/AdmrlOS/edgewire/session"
	"github.com/AdmrlOS/edgewire/signal"
	"github.com/nats-io/nats.go"
	"github.com/qdynamicsco/admrl-cli/internal/execclient/exectest"
	"github.com/qdynamicsco/admrl-cli/internal/execproto"
)

// ewFixture is a fake API whose session endpoints act as the backend does:
// they mint a grant for the request's client_pub, have a loopback device
// (the library's server) accept it over NATS, and return the reply.
type ewFixture struct {
	api       *docAPI
	requests  chan map[string]any
	exchanges *atomic.Int32

	// Exec device behaviour and deliberately wrong grants, set per test.
	mu           sync.Mutex
	execScript   func(execproto.StartRequest, io.ReadWriter)
	forceTargets []string // grant these targets instead of the requested ones
	forceMode    string   // report this mode instead of the granted target's
	legacyRescue bool     // model the deployed v1 rescue issuer
}

// setExecScript sets what the fake device does on an exec/debug stream.
func (f *ewFixture) setExecScript(sc func(execproto.StartRequest, io.ReadWriter)) {
	f.mu.Lock()
	f.execScript = sc
	f.mu.Unlock()
}

func newEWFixture(t *testing.T) *ewFixture {
	t.Helper()
	d := newDocAPI(t)
	d.devicesByName()
	url := startNATS(t)
	nc, err := nats.Connect(url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nc.Close)

	// Device-side targets: tcp echo for ssh/web, an exec script for exec.
	echo := listen(t, func(c net.Conn) { _, _ = io.Copy(c, c) })
	f := &ewFixture{api: d, requests: make(chan map[string]any, 8)}
	execL := listen(t, func(c net.Conn) {
		exectest.Serve(func(st execproto.StartRequest, rw io.ReadWriter) {
			f.mu.Lock()
			sc := f.execScript
			f.mu.Unlock()
			if sc == nil {
				exectest.Started(rw, false)
				_ = execproto.Write(rw, execproto.TypeStdout, []byte("out\n"))
				exectest.Exit(rw, 3, 0)
				return
			}
			sc(st, rw)
		})(c)
	})
	targets := forward.Targets{}
	for id, addr := range map[string]string{"ssh": echo, "web": echo, "exec": execL, "debug": execL} {
		targets[id] = forward.Target{ID: id, Kind: forward.KindTCP, Address: addr}
	}

	// One issuer per scope, as in production; the CLI trusts them through
	// ADMRL_EDGEWIRE_TRUST (test issuers replace the embedded production roots).
	issuers := map[string]*grant.Issuer{}
	trust := grant.NewTrustStore()
	var keyFile []map[string]string
	for _, scope := range []string{grant.ScopeStandard, grant.ScopeRescue} {
		iss := grant.NewIssuer(mustv(identity.Generate()))
		if err := trust.Add(iss.KID, scope, iss.Key.Public()); err != nil {
			t.Fatal(err)
		}
		ed, ml := iss.Key.Public().B64()
		keyFile = append(keyFile, map[string]string{"kid": iss.KID, "scope": scope, "ed25519": ed, "mldsa65": ml})
		issuers[scope] = iss
	}
	kb, _ := json.Marshal(keyFile)
	kp := filepath.Join(t.TempDir(), "trust.json")
	if err := os.WriteFile(kp, kb, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ADMRL_EDGEWIRE_TRUST", kp)
	devKey := mustv(identity.Generate())
	session := func(scope, kind string) http.HandlerFunc {
		isExec := kind == "exec"
		return func(w http.ResponseWriter, r *http.Request) {
			type clientPubJSON struct {
				Ed25519 string `json:"ed25519"`
				MLDSA65 string `json:"mldsa65"`
			}
			// docAPI has already drained r.Body; its record is the last request.
			d.mu.Lock()
			raw := []byte(d.reqs[len(d.reqs)-1].Body)
			d.mu.Unlock()
			var body struct {
				Targets   []string       `json:"targets"`
				ClientPub *clientPubJSON `json:"client_pub"`
			}
			switch kind {
			case "ssh", "exec":
				// The backend's cliSSHRequest/cliExecRequest, decoded strictly
				// (decodeCLIBody): any extra field, such as targets, is a 400.
				var strict struct {
					DeviceID  string         `json:"device_id"`
					PubKey    string         `json:"pub_key"`
					Debug     bool           `json:"debug"`
					ClientPub *clientPubJSON `json:"client_pub"`
					NATSPub   string         `json:"nats_pub"`
				}
				dec := json.NewDecoder(bytes.NewReader(raw))
				dec.DisallowUnknownFields()
				if err := dec.Decode(&strict); err != nil {
					reply(w, 400, "invalid request body", nil)
					return
				}
				if kind == "ssh" && (strict.Debug || bytes.Contains(raw, []byte(`"debug"`))) {
					reply(w, 400, "invalid request body", nil)
					return
				}
				if strict.PubKey == "" || strict.DeviceID == "" {
					reply(w, 400, "device_id must be a device UUID, pub_key a valid session public key", nil)
					return
				}
				body.ClientPub = strict.ClientPub
				body.Targets = []string{"ssh"}
				if kind == "exec" {
					body.Targets = []string{"exec"}
					if strict.Debug {
						body.Targets = []string{"debug"}
					}
				}
			default:
				_ = json.Unmarshal(raw, &body)
			}
			var all map[string]any
			_ = json.Unmarshal(raw, &all)
			select {
			case f.requests <- all:
			default:
			}
			if body.ClientPub == nil {
				reply(w, 400, "client_pub required", nil)
				return
			}
			cpub, err := identity.ParseB64(body.ClientPub.Ed25519, body.ClientPub.MLDSA65)
			if err != nil {
				reply(w, 400, err.Error(), nil)
				return
			}
			granted := body.Targets
			f.mu.Lock()
			if f.forceTargets != nil {
				granted = f.forceTargets
			}
			mode := f.forceMode
			legacy := f.legacyRescue
			f.mu.Unlock()
			if mode == "" && len(granted) == 1 && granted[0] == "debug" {
				mode = "debug"
			} else if mode == "" {
				mode = "workload"
			}
			now := time.Now()
			preset := grant.PresetDefault
			if scope == grant.ScopeRescue {
				preset = grant.PresetRescue
			}
			g := &grant.Grant{
				V: grant.VersionApplication, Application: grant.ApplicationWorkloadForward, SID: mustv(grant.NewSID("ew")), Org: testOrg, Dev: testDevice, Principal: "user:u1", Scope: scope,
				ClientPub: cpub, DevicePub: devKey.Public(), Targets: granted, Paths: grant.Paths{NATS: true},
				ICEServers: []grant.ICEServer{}, Preset: preset, Limits: grant.Limits{Streams: 16},
				NBF: now.Add(-time.Minute).Unix(), EXP: now.Add(10 * time.Minute).Unix(),
			}
			if scope == grant.ScopeRescue {
				app, prefix := grant.ApplicationAdminSSH, "ssh"
				if len(granted) == 1 && granted[0] == "exec" {
					app, prefix = grant.ApplicationWorkloadExec, "wx"
				} else if len(granted) == 1 && granted[0] == "debug" {
					app, prefix = grant.ApplicationAdminDebug, "wd"
				}
				g.Application, g.SID = app, mustv(grant.NewSID(prefix))
			}
			sg := mustv(issuers[scope].Sign(g))
			policy := grant.CompatibilityPolicy{}
			if legacy && scope == grant.ScopeRescue {
				policy.LegacyRescueApplication = g.Application
				g.V, g.Application = 1, ""
				raw := mustv(grant.Marshal(g))
				signature := mustv(issuers[scope].Key.Sign(append([]byte(grant.Domain), raw...)))
				sg = grant.SignedGrant{KID: issuers[scope].KID, Grant: raw, SigEd: signature.Ed25519, SigMLDSA: signature.MLDSA65}
			}
			sig, err := signal.NewNATS(nc, signal.SideDevice, g.Dev, g.SID)
			if err != nil {
				t.Error(err)
				return
			}
			answer := make(chan signal.ICEInfo, 1)
			go func() {
				s, err := server.Accept(context.Background(), sg, sig, targets, server.Options{Trust: trust, Key: devKey, Compatibility: policy, IncludeLoopback: true,
					Answer: func(i signal.ICEInfo) error { answer <- i; return nil }})
				if err == nil {
					t.Cleanup(func() { s.Close(0, "") })
					_ = forward.Serve(context.Background(), s, targets)
				}
			}()
			select {
			case ice := <-answer:
				resp := map[string]any{
					"session_id": g.SID, "device_id": g.Dev, "device_name": "edge-1", "signed_grant": sg, "device_ice": ice,
					"nats_urls": []string{url}, "nats_jwt": "eyJ0eX...kifQ.e30.c2ln", "inbox_prefix": "_INBOX." + g.SID,
					"expires_at": time.Unix(g.EXP, 0),
				}
				if isExec {
					resp["mode"] = mode
				}
				reply(w, 200, "ok", resp)
			case <-time.After(10 * time.Second):
				reply(w, 504, "device_unreachable", nil)
			}
		}
	}
	// The EdgeWire routes accept only an EdgeWire token, as the backend does.
	needEW := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if a := r.Header.Get("Authorization"); !strings.HasPrefix(a, "Bearer admrl_ew_") || a == "Bearer admrl_ew_stale" {
				reply(w, 401, "edgewire_token_required", map[string]string{"error": "edgewire_token_required"})
				return
			}
			h(w, r)
		}
	}
	d.on("POST /v1/cli/ssh/session", session(grant.ScopeRescue, "ssh"))
	d.on("POST /v1/cli/workload/exec/session", session(grant.ScopeRescue, "exec"))
	d.on("POST /v1/cli/edgewire/session", needEW(session(grant.ScopeStandard, "ew")))
	f.exchanges = d.exchangeRoute(t)
	return f
}

func mustv[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func listen(t *testing.T, serve func(net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); serve(c) }()
		}
	}()
	return ln.Addr().String()
}

// ended reports whether a DELETE /v1/cli/edgewire/session/<sid> arrived.
func (f *ewFixture) ended(t *testing.T) bool {
	t.Helper()
	f.api.mu.Lock()
	defer f.api.mu.Unlock()
	for _, r := range f.api.reqs {
		if r.Method == "DELETE" && strings.HasPrefix(r.Path, "/v1/cli/edgewire/session/ew_") {
			return true
		}
	}
	return false
}

func (f *ewFixture) body(t *testing.T) map[string]any {
	t.Helper()
	select {
	case b := <-f.requests:
		return b
	case <-time.After(5 * time.Second):
		t.Fatal("no session request")
		return nil
	}
}

func TestEdgewireStdio(t *testing.T) {
	f := newEWFixture(t)
	var out lockedBuf
	code, errs := runWith(t, io.NopCloser(strings.NewReader("hello")), &out, "edgewire", "stdio", "--relay", "edge-1", "web")
	if code != 0 || out.String() != "hello" {
		t.Fatalf("code=%d out=%q err=%q", code, out.String(), errs)
	}
	b := f.body(t)
	if ts, _ := b["targets"].([]any); len(ts) != 1 || ts[0] != "web" || b["nats_pub"] == "" || b["client_pub"] == nil || b["device_id"] != testDevice {
		t.Errorf("request %v", b)
	}
	if !f.ended(t) {
		t.Error("the session was not ended server-side")
	}
}

func TestEdgewireForward(t *testing.T) {
	f := newEWFixture(t)
	pl, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := pl.Addr().String()
	pl.Close()

	e := &env{stdin: emptyStdin(), stdout: io.Discard, stderr: &lockedBuf{}, now: time.Now}
	if err := e.needStore(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	e.ctx = ctx
	done := make(chan error, 1)
	go func() { done <- e.edgewireCmd(ctx, []string{"forward", "--relay", "edge-1", "web", addr}) }()

	var c net.Conn
	var err error
	for i := 0; i < 200; i++ {
		if c, err = net.Dial("tcp", addr); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.Write([]byte("proxy"))
	buf := make([]byte, 5)
	_ = c.SetReadDeadline(time.Now().Add(15 * time.Second))
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "proxy" {
		t.Fatalf("%q %v", buf, err)
	}
	c.Close()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("forward did not stop")
	}
	_ = f.body(t)
	if !strings.Contains(e.stderr.(*lockedBuf).String(), "forwarding") {
		t.Errorf("stderr %q", e.stderr.(*lockedBuf).String())
	}
}

func TestParsePriority(t *testing.T) {
	for in, want := range map[string]session.Priority{
		"": session.Normal, "normal": session.Normal, "low": session.Low,
		"HIGH": session.High, "critical": session.Critical,
	} {
		if got, err := parsePriority(in); err != nil || got != want {
			t.Errorf("%q: %v %v", in, got, err)
		}
	}
	if _, err := parsePriority("urgent"); err == nil {
		t.Error("invalid priority accepted")
	}
}

type prioRec struct {
	session.Session
	opts []session.StreamOption
}

func (r *prioRec) OpenStream(_ context.Context, _ string, opts ...session.StreamOption) (net.Conn, error) {
	r.opts = opts
	return nil, io.EOF
}

func TestPrioSessionAppliesPriority(t *testing.T) {
	r := &prioRec{}
	_, _ = prioSession{r, session.High}.OpenStream(context.Background(), "web")
	if len(r.opts) != 1 || r.opts[0] != session.StreamOption(session.WithPriority(session.High)) {
		t.Fatalf("opts %v", r.opts)
	}
}

func TestEdgewirePriorityFlag(t *testing.T) {
	newEWFixture(t)
	for _, mode := range []string{"stdio", "forward"} {
		args := []string{"edgewire", mode, "--priority", "urgent", "edge-1", "web"}
		if mode == "forward" {
			args = append(args, "127.0.0.1:0")
		}
		if code, errs := runWith(t, emptyStdin(), io.Discard, args...); code != 2 || !strings.Contains(errs, "--priority") {
			t.Errorf("%s: code=%d err=%q", mode, code, errs)
		}
	}
	var out lockedBuf
	if code, errs := runWith(t, io.NopCloser(strings.NewReader("hi")), &out, "edgewire", "stdio", "--relay", "--priority", "high", "edge-1", "web"); code != 0 || out.String() != "hi" {
		t.Fatalf("code=%d out=%q err=%q", code, out.String(), errs)
	}
}

func TestEdgewireUsageAndAPIErrors(t *testing.T) {
	f := newEWFixture(t)
	for _, args := range [][]string{
		{"edgewire"}, {"edgewire", "bogus"}, {"edgewire", "stdio", "edge-1"}, {"edgewire", "forward", "edge-1", "web"},
		{"edgewire", "stdio", "--relay", "--direct", "edge-1", "web"},
	} {
		if code, _ := runWith(t, emptyStdin(), io.Discard, args...); code != 2 {
			t.Errorf("%v: code %d", args, code)
		}
	}
	f.api.on("POST /v1/cli/edgewire/session", func(w http.ResponseWriter, r *http.Request) {
		reply(w, 403, "edgewire_not_entitled", nil)
	})
	code, errs := runWith(t, emptyStdin(), io.Discard, "edgewire", "stdio", "edge-1", "web")
	if code != 1 || !strings.Contains(errs, "edgewire_not_entitled") {
		t.Errorf("code=%d err=%q", code, errs)
	}
}

func TestSSHProxyOverEdgeWire(t *testing.T) {
	f := newEWFixture(t)
	pr, pw := io.Pipe()
	var out lockedBuf
	done := make(chan int, 1)
	go func() { code, errs := runWith(t, pr, &out, "ssh-proxy", "--relay", testDevice); _ = errs; done <- code }()
	go func() { _, _ = pw.Write([]byte("SSH-2.0-test")) }()
	deadline := time.Now().Add(15 * time.Second)
	for out.String() != "SSH-2.0-test" && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if out.String() != "SSH-2.0-test" {
		t.Fatalf("out=%q", out.String())
	}
	pw.Close()
	if code := <-done; code != 0 {
		t.Errorf("code %d", code)
	}
	b := f.body(t)
	if _, has := b["targets"]; has || b["pub_key"] == "" || b["pub_key"] == nil || b["nats_pub"] != nil || b["client_pub"] == nil {
		t.Errorf("request %v", b)
	}
}

func TestExecOverEdgeWire(t *testing.T) {
	for _, debug := range []bool{false, true} {
		f := newEWFixture(t)
		args := []string{"exec", "edge-1", "--relay", "--", "ls"}
		if debug {
			args = []string{"exec", "edge-1", "--relay", "--debug", "--", "ls"}
		}
		var out lockedBuf
		code, errs := runWith(t, emptyStdin(), &out, args...)
		if code != 3 || out.String() != "out\n" {
			t.Fatalf("debug=%v code=%d out=%q err=%q", debug, code, out.String(), errs)
		}
		b := f.body(t)
		if _, has := b["targets"]; has || b["pub_key"] == nil || b["nats_pub"] != nil || b["debug"] != debug || b["client_pub"] == nil {
			t.Errorf("request %v", b)
		}
	}
}
