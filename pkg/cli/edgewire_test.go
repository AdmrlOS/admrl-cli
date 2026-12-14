package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/device"
	"github.com/AdmrlOS/admiral-edgewire-platform/grant"
	"github.com/AdmrlOS/admiral-edgewire-platform/identity"
	"github.com/AdmrlOS/admiral-edgewire-platform/issuer"
	"github.com/AdmrlOS/admiral-edgewire-platform/rescue"
	"github.com/AdmrlOS/admiral-edgewire-platform/signal"
	ewcert "github.com/AdmrlOS/admiral-edgewire-platform/trust"
	"github.com/AdmrlOS/edgewire"
	"github.com/nats-io/nats.go"
	"github.com/qdynamicsco/admrl-cli/internal/execclient/exectest"
	"github.com/qdynamicsco/admrl-cli/internal/execproto"
)

// ewFixture is a fake API whose session endpoints act as the backend does:
// they mint a grant for the request's client_pub, have a loopback device
// (the library's server) accept it over NATS, and return the reply.
type ewFixture struct {
	api           *docAPI
	requests      chan map[string]any
	exchanges     *atomic.Int32
	host          *device.Server
	renewals      atomic.Int32
	shortCustomer bool

	// Exec device behaviour and deliberately wrong grants, set per test.
	mu         sync.Mutex
	execScript func(execproto.StartRequest, io.ReadWriter)
	forceApp   string // grant this rescue application instead of workload-exec
	forceMode  string // report this mode instead of "workload"
	service    string // the service the exec session response resolves
	// rescueCertForCustomer sends a rescue-root certificate with customer grants.
	rescueCertForCustomer bool
	// replyClose makes the web target answer once and close (an HTTP/1.0 server).
	replyClose atomic.Bool
	// webDown: nothing listens on the web target (the device's dial fails).
	webDown atomic.Bool
	// rescueLAN sets rescue_lan_available in session open responses.
	rescueLAN atomic.Bool
	// roots are the trust file entries the fixture installed.
	roots []map[string]string
	// need, when set, is the grant version both session routes require
	// instead of the one the keys call for (a device newer than this build).
	need atomic.Int32
	// customerV and rescueV are the versions of the last grants minted.
	customerV, rescueV atomic.Int32
	// heldAnswers answer the next session open requests (exec and EdgeWire)
	// in order, before the fixture does; heldBodies are every open body.
	heldAnswers []func(http.ResponseWriter)
	heldBodies  []map[string]any
}

// heldStep records an open request and answers it from heldAnswers (true);
// otherwise it returns the body without pending_id for the fixture's
// strict decoders, as a resumed open is otherwise the same request.
func (f *ewFixture) heldStep(w http.ResponseWriter, raw string) (string, bool) {
	var m map[string]any
	_ = json.Unmarshal([]byte(raw), &m)
	f.mu.Lock()
	f.heldBodies = append(f.heldBodies, m)
	var ans func(http.ResponseWriter)
	if len(f.heldAnswers) > 0 {
		ans, f.heldAnswers = f.heldAnswers[0], f.heldAnswers[1:]
	}
	f.mu.Unlock()
	if ans != nil {
		ans(w)
		return raw, true
	}
	if _, ok := m["pending_id"]; ok {
		m = maps.Clone(m)
		delete(m, "pending_id")
		b, _ := json.Marshal(m)
		raw = string(b)
	}
	return raw, false
}

// hold queues answers for the next session open requests.
func (f *ewFixture) hold(answers ...func(http.ResponseWriter)) {
	f.mu.Lock()
	f.heldAnswers = append(f.heldAnswers, answers...)
	f.mu.Unlock()
}

// bodies are the session open bodies so far.
func (f *ewFixture) bodies() []map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.heldBodies)
}

// listed is the backend's version check (grantVersions/Issuer.Open): need
// must be in versions, absent meaning [def].
func listed(versions []uint64, need, def int) bool {
	if len(versions) == 0 {
		return need == def
	}
	return slices.Contains(versions, uint64(need)) // #nosec G115 -- test grant versions are small
}

// replyUpgrade is the backend's 409 client_upgrade_required.
func replyUpgrade(w http.ResponseWriter) {
	reply(w, 409, "this device needs a newer client: update the CLI or SDK", map[string]any{"error_code": "client_upgrade_required"})
}

// trustEntries are the fixture's trust file entries (to merge with others).
func (f *ewFixture) trustEntries(*testing.T) []map[string]string { return f.roots }

// setExecScript sets what the fake device does on an exec stream.
func (f *ewFixture) setExecScript(sc func(execproto.StartRequest, io.ReadWriter)) {
	f.mu.Lock()
	f.execScript = sc
	f.mu.Unlock()
}

func newEWFixture(t *testing.T) *ewFixture { return newEWFixtureKey(t, nil) }

// newEWFixtureKey is newEWFixture with the device key devKey (nil: a new
// ML-DSA-65 key).
func newEWFixtureKey(t *testing.T, devKey *identity.Keypair) *ewFixture {
	t.Helper()
	d := newDocAPI(t)
	d.devicesByName()
	url := startNATS(t)
	nc, err := nats.Connect(url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nc.Close)

	// Device-side targets: tcp echo for web, an exec script for exec.
	f := &ewFixture{api: d, requests: make(chan map[string]any, 8)}
	echo := listen(t, func(c net.Conn) {
		if f.replyClose.Load() { // HTTP/1.0 style: read the request, answer, close
			b := make([]byte, 64)
			n, _ := c.Read(b)
			_, _ = c.Write(append([]byte("re:"), b[:n]...))
			return
		}
		_, _ = io.Copy(c, c)
	})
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

	// One issuer per scope, as in production. The CLI holds only a root per
	// scope (through ADMRL_EDGEWIRE_TRUST, replacing the embedded file), so
	// every session works only if the issuer_cert sent with the grant is
	// verified first: the SDK does that for customer sessions, ewtrust for
	// rescue ones.
	issuers := map[string]*grant.Issuer{}
	trust := grant.NewTrustStore()
	rescueTrust := rescue.NewTrustStore()
	rescueIssuer := rescue.NewIssuer(mustv(identity.Generate()))
	stdRoot, rescueRoot := mustv(identity.Generate()), mustv(identity.Generate())
	certFor := func(root *identity.Keypair, scope string, pub identity.PublicKey) ewcert.SignedObject {
		now := time.Now()
		return mustv(ewcert.SignCert(root, ewcert.IssuerCert{V: 1, KID: grant.KID(pub), Scope: scope, Pub: pub, Serial: 1, NBF: now.Add(-time.Hour).Unix(), EXP: now.Add(24 * time.Hour).Unix()}))
	}
	var keyFile []map[string]string
	for scope, root := range map[string]*identity.Keypair{grant.ScopeStandard: stdRoot, rescue.ScopeRescue: rescueRoot} {
		ed, ml := root.Public().B64()
		keyFile = append(keyFile, map[string]string{"kid": grant.KID(root.Public()), "scope": scope, "role": "root", "ed25519": ed, "mldsa65": ml})
	}
	iss := grant.NewIssuer(mustv(identity.Generate()))
	if err := trust.Add(iss.KID, grant.ScopeStandard, iss.Key.Public()); err != nil {
		t.Fatal(err)
	}
	issuers[grant.ScopeStandard] = iss
	stdCert := certFor(stdRoot, grant.ScopeStandard, iss.Key.Public())
	// A rescue-root certificate for the standard issuer: a customer context
	// must ignore it, leaving the grant unverifiable.
	wrongCert := certFor(rescueRoot, rescue.ScopeRescue, iss.Key.Public())
	rescueTrust.Add(rescueIssuer.KID, rescue.ScopeRescue, rescueIssuer.Key.Public())
	rescueCert := certFor(rescueRoot, rescue.ScopeRescue, rescueIssuer.Key.Public())
	customerCert := func() ewcert.SignedObject {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.rescueCertForCustomer {
			return wrongCert
		}
		return stdCert
	}
	f.roots = keyFile
	kb, _ := json.Marshal(keyFile)
	kp := filepath.Join(t.TempDir(), "trust.json")
	if err := os.WriteFile(kp, kb, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ADMRL_EDGEWIRE_TRUST", kp)
	if devKey == nil {
		devKey = mustv(identity.Generate())
	}
	session := func(kind string) http.HandlerFunc {
		isExec := kind == "exec"
		return func(w http.ResponseWriter, r *http.Request) {
			type clientPubJSON struct {
				Ed25519 string `json:"ed25519"`
				MLDSA65 string `json:"mldsa65"`
			}
			// docAPI has already drained r.Body; its record is the last request.
			d.mu.Lock()
			rs := d.reqs[len(d.reqs)-1].Body
			d.mu.Unlock()
			rs, done := f.heldStep(w, rs)
			if done {
				return
			}
			raw := []byte(rs)
			var body struct {
				Targets   []string       `json:"targets"`
				ClientPub *clientPubJSON `json:"client_pub"`
				Versions  []uint64       `json:"versions"`
			}
			switch kind {
			case "exec":
				// The backend's cliExecRequest, decoded strictly
				// (decodeCLIBody): any extra field, such as targets, is a 400.
				var strict struct {
					DeviceID  string         `json:"device_id"`
					PubKey    string         `json:"pub_key"`
					ClientPub *clientPubJSON `json:"client_pub"`
					NATSPub   string         `json:"nats_pub"`
					Service   string         `json:"service"`
					Versions  []uint64       `json:"versions,omitempty"`
				}
				dec := json.NewDecoder(bytes.NewReader(raw))
				dec.DisallowUnknownFields()
				if err := dec.Decode(&strict); err != nil {
					reply(w, 400, "invalid request body", nil)
					return
				}
				if strict.PubKey == "" || strict.DeviceID == "" {
					reply(w, 400, "device_id must be a device UUID, pub_key a valid session public key", nil)
					return
				}
				body.ClientPub, body.Versions = strict.ClientPub, strict.Versions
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
			need := rescue.GrantVersionFor(cpub, devKey.Public())
			if n := f.need.Load(); n != 0 {
				need = int(n)
			}
			if !listed(body.Versions, need, rescue.GrantVersion) {
				replyUpgrade(w)
				return
			}
			f.mu.Lock()
			app, mode, service := f.forceApp, f.forceMode, f.service
			f.mu.Unlock()
			if app == "" {
				app = rescue.ApplicationWorkloadExec
			}
			if mode == "" {
				mode = "workload"
			}
			sg, g, err := rescue.MintGrant(rescueIssuer, rescue.MintParams{Application: app, Org: testOrg, Dev: testDevice, Principal: "user:u1", ClientPub: cpub, DevicePub: devKey.Public(), NATS: true, TTL: 10 * time.Minute})
			if err != nil {
				t.Error(err)
				return
			}
			f.rescueV.Store(int32(g.V)) // #nosec G115 -- grant versions are small
			sig, err := rescue.NewNATS(nc, rescue.SideDevice, g.Dev, g.SID)
			if err != nil {
				t.Error(err)
				return
			}
			answer := make(chan rescue.ICEInfo, 1)
			go func() {
				sess, err := rescue.Accept(context.Background(), sg, sig, nil, rescue.HostOptions{Trust: rescueTrust, Key: devKey, Application: g.Application, IncludeLoopback: true, Answer: func(i rescue.ICEInfo) error { answer <- i; return nil }})
				if err != nil {
					return
				}
				defer sess.Close()
				stream, err := sess.AcceptStream(context.Background())
				if err != nil {
					return
				}
				defer stream.Close()
				addr := echo
				if isExec {
					addr = execL
				}
				remote, err := net.Dial("tcp", addr)
				if err != nil {
					return
				}
				defer remote.Close()
				go io.Copy(remote, stream)
				io.Copy(stream, remote)
				// Wait for client acknowledgement/close rather than truncating queued response bytes.
				select {
				case <-sess.Done():
				case <-time.After(5 * time.Second):
				}
			}()

			select {
			case ice := <-answer:
				resp := map[string]any{
					"session_id": g.SID, "device_id": g.Dev, "device_name": "edge-1", "signed_grant": sg, "issuer_cert": rescueCert, "device_ice": ice,
					"nats_urls": []string{url}, "nats_jwt": "eyJ0eX...kifQ.e30.c2ln", "inbox_prefix": "_INBOX." + g.SID,
					"expires_at": time.Unix(g.EXP, 0),
				}
				if isExec {
					resp["mode"] = mode
					if service != "" {
						resp["service"] = service
					}
				}
				if f.rescueLAN.Load() {
					resp["rescue_lan_available"] = true
				}
				reply(w, 200, "ok", resp)
			case <-time.After(10 * time.Second):
				reply(w, 504, "device_unreachable", nil)
			}
		}
	}
	d.on("POST /v1/cli/workload/exec/session", session("exec"))
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { udp.Close() })
	go func() {
		b := make([]byte, 65535)
		for {
			n, a, err := udp.ReadFrom(b)
			if err != nil {
				return
			}
			udp.WriteTo(b[:n], a)
		}
	}()
	host, err := device.Serve(context.Background(), device.Config{DeviceID: testDevice, Key: devKey, Trust: trust, Signal: device.NATS{Conn: nc}, IncludeLoopback: true, Resolve: func(context.Context, device.ResolveRequest) (device.Binding, error) {
		return &cliBinding{tcp: echo, udp: udp.LocalAddr().String(), down: &f.webDown}, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { host.Close() })
	f.host = host
	d.on("POST /v1/edgewire/sessions", func(w http.ResponseWriter, r *http.Request) {
		d.mu.Lock()
		raw := d.reqs[len(d.reqs)-1].Body
		d.mu.Unlock()
		raw, done := f.heldStep(w, raw)
		if done {
			return
		}
		var req struct {
			Device  string   `json:"device_id"`
			Targets []string `json:"targets"`
			NATS    string   `json:"nats_pub"`
			Pub     struct {
				Ed string `json:"ed25519"`
				ML string `json:"mldsa65"`
			} `json:"client_pub"`
			Liveness  string          `json:"liveness"`
			ClientICE *signal.ICEInfo `json:"client_ice,omitempty"`
			Versions  []uint64        `json:"versions,omitempty"`
		}
		dec := json.NewDecoder(strings.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			t.Error(err)
			reply(w, 400, "bad body", nil)
			return
		}
		if !validFixtureClientICE(req.ClientICE) {
			reply(w, 400, "invalid client_ice", nil)
			return
		}
		pub, err := identity.ParseB64(req.Pub.Ed, req.Pub.ML)
		if err != nil {
			t.Error(err)
			return
		}
		need := grant.VersionFor(pub, devKey.Public())
		if n := f.need.Load(); n != 0 {
			need = int(n)
		}
		if !listed(req.Versions, need, grant.Version) {
			replyUpgrade(w)
			return
		}
		now, ttl := time.Now(), time.Minute
		f.mu.Lock()
		short := f.shortCustomer
		f.mu.Unlock()
		if short {
			now, ttl = now.Add(-6*time.Second), 9*time.Second
		}
		sg, g, err := issuer.MintGrant(issuers[grant.ScopeStandard], issuer.MintParams{Now: now, Org: testOrg, Dev: testDevice, Principal: "user:u1", ClientPub: pub, DevicePub: devKey.Public(), Targets: req.Targets, TTL: ttl})
		if err != nil {
			t.Error(err)
			return
		}
		f.customerV.Store(int32(g.V)) // #nosec G115 -- grant versions are small
		d.on("POST /v1/edgewire/sessions/"+g.SID+"/renew", func(w http.ResponseWriter, r *http.Request) {
			if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer admrl_ew_") || r.Header.Get("X-Organization-ID") != testOrg {
				t.Error("customer renewal auth/org")
			}
			d.mu.Lock()
			raw := d.reqs[len(d.reqs)-1].Body
			d.mu.Unlock()
			var body struct {
				Signed grant.SignedGrant `json:"signed_grant"`
				NATS   string            `json:"nats_pub"`
			}
			dec := json.NewDecoder(strings.NewReader(raw))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&body); err != nil {
				t.Error(err)
				reply(w, 400, "bad body", nil)
				return
			}
			old, err := trust.Verify(body.Signed)
			if err != nil {
				t.Error(err)
				reply(w, 403, "bad grant", nil)
				return
			}
			next, ng, err := issuer.Renew(issuers[grant.ScopeStandard], issuer.Reissue{Old: old, HighestRev: old.Rev, SID: old.SID, Principal: old.Principal, Now: time.Now(), TTL: time.Minute})
			if err != nil {
				t.Error(err)
				reply(w, 500, "renew", nil)
				return
			}
			f.renewals.Add(1)
			reply(w, 200, "ok", map[string]any{"signed_grant": next, "issuer_cert": customerCert(), "nats_jwt": "renewed-customer-jwt", "expires_at": ng.EXP})
		})
		rawGrant, _ := grant.Marshal(sg)
		opened := host.Open(r.Context(), rawGrant)
		if !opened.OK {
			t.Errorf("open: %+v", opened)
			reply(w, 500, "open failed", nil)
			return
		}
		select {
		case f.requests <- map[string]any{"targets": req.Targets}:
		default:
		}
		reply(w, 200, "ok", map[string]any{"session_id": g.SID, "signed_grant": sg, "issuer_cert": customerCert(), "device_ice": opened.ICE, "services": []signal.Service{{Name: req.Targets[0], Protocol: func() string {
			if req.Targets[0] == "udp" {
				return "udp"
			}
			return "tcp"
		}()}}, "nats_urls": []string{url}, "nats_jwt": "jwt", "inbox_prefix": "_INBOX." + g.SID})
	})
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
	code, errs := runWith(t, io.NopCloser(strings.NewReader("hello")), &out, "edgewire", "stdio", "edge-1", "web")
	if code != 0 || out.String() != "hello" {
		t.Fatalf("code=%d out=%q err=%q", code, out.String(), errs)
	}
	b := f.body(t)
	if ts, _ := b["targets"].([]string); len(ts) != 1 || ts[0] != "web" {
		t.Errorf("request %v", b)
	}

}

// A certificate from a rescue root gives a customer session no trust: the
// SDK ignores it and the grant's key is unknown.
func TestEdgewireIgnoresRescueCertificate(t *testing.T) {
	f := newEWFixture(t)
	f.mu.Lock()
	f.rescueCertForCustomer = true
	f.mu.Unlock()
	var out lockedBuf
	code, errs := runWith(t, io.NopCloser(strings.NewReader("x")), &out, "edgewire", "stdio", "edge-1", "web")
	if code == 0 || !strings.Contains(errs, "auth_failed") || out.String() != "" {
		t.Fatalf("code=%d out=%q err=%q", code, out.String(), errs)
	}
}

func TestEdgewireForward(t *testing.T) {
	f := newEWFixture(t)
	pl, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := pl.Addr().String()
	pl.Close()

	e := &Env{stdin: emptyStdin(), stdout: io.Discard, stderr: &lockedBuf{}, now: time.Now}
	if err := e.needStore(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	e.ctx = ctx
	done := make(chan error, 1)
	go func() { done <- e.edgewireCmd(ctx, []string{"forward", "edge-1", "web", addr}) }()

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

// Nothing listening on the device-side target fails that stream only: the
// forward listens, reports each failed connection with the target, and
// forwards once the target is up; it ends only on Ctrl-C.
func TestEdgewireForwardTargetDown(t *testing.T) {
	f := newEWFixture(t)
	f.webDown.Store(true)
	pl, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := pl.Addr().String()
	pl.Close()

	errs := &lockedBuf{}
	e := &Env{stdin: emptyStdin(), stdout: io.Discard, stderr: errs, now: time.Now}
	if err := e.needStore(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e.ctx = ctx
	done := make(chan error, 1)
	go func() { done <- e.edgewireCmd(ctx, []string{"forward", "edge-1", "web", addr}) }()

	dial := func() net.Conn {
		t.Helper()
		for range 200 {
			select {
			case err := <-done:
				t.Fatalf("forward ended before any local connection: %v\nstderr: %s", err, errs.String())
			default:
			}
			if c, err := net.Dial("tcp", addr); err == nil {
				return c
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("forward never listened\nstderr: %s", errs.String())
		return nil
	}
	c := dial()
	_ = c.SetReadDeadline(time.Now().Add(15 * time.Second))
	if n, err := c.Read(make([]byte, 1)); n != 0 || err == nil {
		t.Fatalf("a stream to a target with nothing listening carried data: %d %v", n, err)
	}
	c.Close()
	if s := errs.String(); strings.Count(s, "nothing is listening on web on the device") < 2 || !strings.Contains(s, "forwarding anyway") {
		t.Errorf("want the start and the connection to name the target and that nothing listens; stderr:\n%s", s)
	}

	f.webDown.Store(false)
	c = dial()
	_, _ = c.Write([]byte("proxy"))
	buf := make([]byte, 5)
	_ = c.SetReadDeadline(time.Now().Add(15 * time.Second))
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "proxy" {
		t.Fatalf("after the target came up: %q %v\nstderr: %s", buf, err, errs.String())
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
}

func TestParsePriority(t *testing.T) {
	for in, want := range map[string]edgewire.Priority{
		"": edgewire.Normal, "normal": edgewire.Normal, "low": edgewire.Low,
		"HIGH": edgewire.High,
	} {
		if got, err := parsePriority(in); err != nil || got != want {
			t.Errorf("%q: %v %v", in, got, err)
		}
	}
	if _, err := parsePriority("urgent"); err == nil {
		t.Error("invalid priority accepted")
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
	if code, errs := runWith(t, io.NopCloser(strings.NewReader("hi")), &out, "edgewire", "stdio", "--priority", "high", "edge-1", "web"); code != 0 || out.String() != "hi" {
		t.Fatalf("code=%d out=%q err=%q", code, out.String(), errs)
	}
}

func TestEdgewireUsageAndAPIErrors(t *testing.T) {
	f := newEWFixture(t)
	for _, args := range [][]string{
		{"edgewire", "bogus"}, {"edgewire", "stdio", "edge-1"}, {"edgewire", "forward", "edge-1", "web"},
		{"edgewire", "stdio", "--relay", "--direct", "edge-1", "web"},
	} {
		if code, _ := runWith(t, emptyStdin(), io.Discard, args...); code != 2 {
			t.Errorf("%v: code %d", args, code)
		}
	}
	f.api.on("POST /v1/edgewire/sessions", func(w http.ResponseWriter, r *http.Request) {
		reply(w, 403, "edgewire_not_entitled", nil)
	})
	code, errs := runWith(t, emptyStdin(), io.Discard, "edgewire", "stdio", "edge-1", "web")
	if code != 1 || !strings.Contains(errs, "not_authorised") {
		t.Errorf("code=%d err=%q", code, errs)
	}
}

func TestExecOverEdgeWire(t *testing.T) {
	f := newEWFixture(t)
	var out lockedBuf
	code, errs := runWith(t, emptyStdin(), &out, "exec", "edge-1", "--relay", "--", "ls")
	if code != 3 || out.String() != "out\n" {
		t.Fatalf("code=%d out=%q err=%q", code, out.String(), errs)
	}
	b := f.body(t)
	if _, has := b["targets"]; has || b["pub_key"] == nil || b["nats_pub"] != nil || b["debug"] != nil || b["client_pub"] == nil {
		t.Errorf("request %v", b)
	}
}

type cliBinding struct {
	tcp, udp string
	down     *atomic.Bool
}

func (b *cliBinding) Services() []device.Service {
	return []device.Service{{Name: "web", Protocol: "tcp"}, {Name: "udp", Protocol: "udp"}}
}
func (b *cliBinding) Dial(ctx context.Context, name string) (net.Conn, error) {
	if name == "udp" {
		return (&net.Dialer{}).DialContext(ctx, "udp", b.udp)
	}
	if b.down != nil && b.down.Load() {
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
	}
	return (&net.Dialer{}).DialContext(ctx, "tcp", b.tcp)
}
func (b *cliBinding) Done() <-chan struct{} { return nil }
func (b *cliBinding) Close()                {}

// --org must win over the saved login's organisation when the device is given
// by UUID (that path skipped the docClient org resolution).
func TestEdgewireOrgFlagWinsForUUIDDevice(t *testing.T) {
	f := newEWFixture(t)
	path := filepath.Join(os.Getenv("ADMRL_CONFIG_DIR"), "credentials.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var creds map[string]any
	if err := json.Unmarshal(raw, &creds); err != nil {
		t.Fatal(err)
	}
	creds["org"] = "00000000-0000-4000-8000-000000000000"
	b, _ := json.Marshal(creds)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	var out lockedBuf
	code, errs := runWith(t, io.NopCloser(strings.NewReader("hello")), &out, "edgewire", "stdio", "--org", testOrg, testDevice, "web")
	if code != 0 || out.String() != "hello" {
		t.Fatalf("code=%d out=%q err=%q", code, out.String(), errs)
	}
	rs := f.api.requests("POST", "/v1/edgewire/sessions")
	if len(rs) == 0 || rs[0].Header.Get("X-Organization-ID") != testOrg {
		t.Fatalf("session org header: %+v", rs)
	}
}

// A target that answers and closes (an HTTP/1.0 server) ends the forward
// cleanly: the response arrives and nothing is reported as an error.
func TestEdgewireForwardTargetClosesFirst(t *testing.T) {
	f := newEWFixture(t)
	f.replyClose.Store(true)
	pl, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := pl.Addr().String()
	pl.Close()
	stderr := &lockedBuf{}
	e := &Env{stdin: emptyStdin(), stdout: io.Discard, stderr: stderr, now: time.Now}
	if err := e.needStore(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	e.ctx = ctx
	done := make(chan error, 1)
	go func() { done <- e.edgewireCmd(ctx, []string{"forward", "edge-1", "web", addr}) }()
	for i := 0; i < 3; i++ {
		var c net.Conn
		var err error
		for j := 0; j < 200; j++ {
			if c, err = net.Dial("tcp", addr); err == nil {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if err != nil {
			t.Fatal(err)
		}
		_, _ = c.Write([]byte("GET"))
		_ = c.SetReadDeadline(time.Now().Add(15 * time.Second))
		got, err := io.ReadAll(c)
		if err != nil || string(got) != "re:GET" {
			t.Fatalf("response %q %v", got, err)
		}
		c.Close()
	}
	time.Sleep(300 * time.Millisecond) // let the forward goroutines finish
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("forward did not stop")
	}
	if s := stderr.String(); strings.Contains(s, "forward:") || strings.Contains(s, "closed") {
		t.Errorf("clean close reported as an error: %q", s)
	}
}
