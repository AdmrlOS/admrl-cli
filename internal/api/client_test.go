package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/grant"
	"github.com/AdmrlOS/edgewire/identity"
)

func reply(w http.ResponseWriter, code int, msg string, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{"success": code < 300, "msg": msg, "code": code, "data": data})
}

func TestNewValidatesURL(t *testing.T) {
	for _, ok := range []string{"https://api.admrl.co", "https://api.admrl.co/", "http://localhost:8080", "http://127.0.0.1:1", "http://[::1]:8080"} {
		if _, err := New(ok, "ua"); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "api.admrl.co", "ftp://x", "http://api.admrl.co", "http://10.0.0.1", "http://[::ffff:10.0.0.1]", "http://localhost.example"} {
		if _, err := New(bad, "ua"); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestClientCalls(t *testing.T) {
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.Path+" "+r.Header.Get("Authorization")+" "+r.Header.Get("User-Agent"))
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		switch r.URL.Path {
		case "/v1/cli/auth/device":
			reply(w, 200, "ok", map[string]any{"device_code": "dc", "user_code": "BCDF-GHJK", "verification_uri": "https://p", "expires_in": 600, "interval": 5})
		case "/v1/cli/auth/token":
			if body["device_code"] == "pending" {
				reply(w, 400, "authorization_pending", map[string]string{"error": "authorization_pending"})
				return
			}
			reply(w, 200, "ok", map[string]any{"access_token": "admrl_cli_t", "expires_at": "2026-10-03T00:00:00Z", "user_id": "u1"})
		case "/v1/cli/whoami":
			if r.Header.Get("Authorization") != "Bearer admrl_cli_t" {
				reply(w, 401, "not signed in", nil)
				return
			}
			reply(w, 200, "ok", map[string]any{"user_id": "u1", "expires_at": "2026-10-03T00:00:00Z"})
		case "/v1/cli/ssh/session":
			if body["device_id"] == "forbidden" {
				reply(w, 403, "you do not have shell access to this device", nil)
				return
			}
			reply(w, 200, "ok", map[string]any{"nats_jwt": "j", "session_id": "ssh_1", "inbox_prefix": "_INBOX.ssh_1", "device_id": body["device_id"], "nats_urls": []string{"tls://hub"}})
		case "/v1/cli/auth/logout":
			reply(w, 200, "signed out", nil)
		case "/v1/cli/html":
			w.WriteHeader(502)
			_, _ = w.Write([]byte("<html>bad gateway</html>"))
		}
	}))
	defer srv.Close()
	c, err := New(srv.URL+"/", "admrl-cli/test")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	da, err := c.StartLogin(ctx, "admrl", "h", "v")
	if err != nil || da.UserCode != "BCDF-GHJK" || da.Interval != 5 {
		t.Fatalf("start: %+v %v", da, err)
	}
	_, err = c.PollToken(ctx, "pending")
	var ae *Error
	if !errors.As(err, &ae) || ae.Status != 400 || ae.Code != "authorization_pending" {
		t.Fatalf("pending: %v", err)
	}
	tok, err := c.PollToken(ctx, "dc")
	if err != nil || tok.AccessToken != "admrl_cli_t" || tok.ExpiresAt.IsZero() {
		t.Fatalf("token: %+v %v", tok, err)
	}
	if _, err := c.Whoami(ctx); !IsStatus(err, 401) {
		t.Fatalf("whoami without token: %v", err)
	}
	c.Token = tok.AccessToken
	if w, err := c.Whoami(ctx); err != nil || w.UserID != "u1" {
		t.Fatalf("whoami: %v", err)
	}
	if s, err := c.SSHSession(ctx, "dev", SessionKeys{NATS: "UKEY"}); err != nil || s.InboxPrefix != "_INBOX.ssh_1" || s.NATSURLs[0] != "tls://hub" {
		t.Fatalf("ssh: %+v %v", s, err)
	}
	if _, err := c.SSHSession(ctx, "forbidden", SessionKeys{NATS: "UKEY"}); !IsStatus(err, 403) || !strings.Contains(err.Error(), "shell access") {
		t.Fatalf("forbidden: %v", err)
	}
	if err := c.Logout(ctx); err != nil {
		t.Fatal(err)
	}
	if err := c.do(ctx, "GET", "/v1/cli/html", nil, nil); !IsStatus(err, 502) {
		t.Fatalf("non-json error: %v", err)
	}
	if !strings.HasSuffix(seen[4], "Bearer admrl_cli_t admrl-cli/test") || strings.Contains(seen[0], "Bearer") {
		t.Fatalf("headers: %q", seen)
	}
	if (&Error{Status: 418}).Error() != "API error 418" {
		t.Fatal("error text")
	}
}

func TestExecSession(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/cli/workload/exec/session" || r.Method != http.MethodPost {
			t.Errorf("%s %s", r.Method, r.URL.Path)
		}
		_ = json.NewDecoder(r.Body).Decode(&got)
		if got["device_id"] == "forbidden" {
			reply(w, 403, "you do not have workload_exec access", nil)
			return
		}
		reply(w, 200, "ok", map[string]any{"nats_jwt": "J", "session_id": "wd_0123456789abcdef0123", "inbox_prefix": "_INBOX.wd",
			"device_id": "dev", "device_name": "edge", "nats_urls": []string{"tls://hub"}, "mode": "debug"})
	}))
	defer srv.Close()
	c, _ := New(srv.URL, "ua")
	s, err := c.ExecSession(context.Background(), "dev", SessionKeys{NATS: "UKEY"}, true)
	if err != nil || s.Mode != "debug" || s.SessionID != "wd_0123456789abcdef0123" || s.InboxPrefix != "_INBOX.wd" || s.NATSURLs[0] != "tls://hub" || s.DeviceName != "edge" {
		t.Fatalf("%+v %v", s, err)
	}
	if got["pub_key"] != "UKEY" || got["nats_pub"] != nil || got["targets"] != nil || got["client_pub"] == nil || got["debug"] != true || got["device_id"] != "dev" {
		t.Errorf("body=%v", got)
	}
	if _, err := c.ExecSession(context.Background(), "forbidden", SessionKeys{NATS: "UKEY"}, false); !IsStatus(err, 403) {
		t.Errorf("err=%v", err)
	}
}

func TestEdgeWireSessionCalls(t *testing.T) {
	var gotBody, renewBody map[string]any
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.Method+" "+r.URL.Path)
		if got := r.Header.Get("Authorization"); got != "Bearer admrl_ew_x" {
			reply(w, 401, "edgewire_token_required", map[string]string{"error": "edgewire_token_required"})
			return
		}
		switch {
		case r.URL.Path == "/v1/cli/edgewire/session" && r.Method == http.MethodPost:
			_ = json.NewDecoder(r.Body).Decode(&gotBody)
			if gotBody["device_id"] == "plain" { // a backend without EdgeWire answers without a grant
				reply(w, 200, "ok", map[string]any{"nats_jwt": "J", "session_id": "s"})
				return
			}
			reply(w, 200, "ok", map[string]any{"session_id": "ew_1", "nats_jwt": "NJ",
				"signed_grant": map[string]any{"kid": "k"}, "device_ice": map[string]any{"ufrag": "u", "pwd": "p", "candidates": []string{}}})
		case strings.HasSuffix(r.URL.Path, "/renew"):
			_ = json.NewDecoder(r.Body).Decode(&renewBody)
			reply(w, 200, "ok", map[string]any{"signed_grant": map[string]any{"kid": "k2"}})
		default:
			reply(w, 200, "ok", nil)
		}
	}))
	defer srv.Close()
	c, _ := New(srv.URL, "ua")
	c.Token = "admrl_cli_t"
	if _, err := c.EdgeWireSession(context.Background(), "dev", nil, "", SessionKeys{}); err == nil {
		t.Fatal("session sent without an EdgeWire token")
	}
	c.EdgeWireToken = "admrl_ew_x"
	paths = nil
	id, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	keys := SessionKeys{NATS: "UKEY", Client: id.Public()}
	s, err := c.EdgeWireSession(context.Background(), "dev", []string{"web"}, "bulk", keys)
	if err != nil || !s.EdgeWire() || s.NATSJWT != "NJ" || s.SignedGrant.KID != "k" {
		t.Fatalf("%+v %v", s, err)
	}
	if gotBody["nats_pub"] != "UKEY" || gotBody["preset"] != "bulk" || gotBody["client_pub"] == nil || gotBody["targets"].([]any)[0] != "web" {
		t.Errorf("body %v", gotBody)
	}
	if _, err := c.EdgeWireSession(context.Background(), "plain", []string{"web"}, "", keys); err == nil {
		t.Error("a response without a grant was accepted")
	}
	sg, err := c.RenewEdgeWire(context.Background(), "ew_1", grant.SignedGrant{KID: "k", Grant: []byte("g")}, "UNATS")
	if err != nil || sg.KID != "k2" {
		t.Fatalf("%+v %v", sg, err)
	}
	if rg, _ := renewBody["signed_grant"].(map[string]any); rg["kid"] != "k" || rg["grant"] != "Zw==" || renewBody["nats_pub"] != "UNATS" || len(renewBody) != 2 {
		t.Errorf("renew body %v", renewBody)
	}
	ed, ml := id.Public().B64()
	if cp, _ := gotBody["client_pub"].(map[string]any); cp["ed25519"] != ed || cp["mldsa65"] != ml || len(cp) != 2 {
		t.Errorf("client_pub %v", gotBody["client_pub"])
	}
	if err := c.EndEdgeWire(context.Background(), "ew_1"); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(paths[len(paths)-2:], ","); got != "POST /v1/cli/edgewire/session/ew_1/renew,DELETE /v1/cli/edgewire/session/ew_1" {
		t.Errorf("paths %s", got)
	}
}

func TestEdgeWireTokenExchangeAndRevoke(t *testing.T) {
	var gotAuth, gotOrg, gotMethod, gotPath string
	var gotBody map[string]any
	exp := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth, gotOrg, gotMethod, gotPath = r.Header.Get("Authorization"), r.Header.Get("X-Organization-ID"), r.Method, r.URL.Path
		gotBody = nil
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		if r.Method == http.MethodDelete {
			reply(w, 200, "ok", nil)
			return
		}
		reply(w, 200, "ok", map[string]any{"token": "admrl_ew_abc", "id": "tok1", "expires_at": exp,
			"subject": map[string]any{"kind": "user", "id": "u1"}, "scope": map[string]any{"organisation_id": "org1"}})
	}))
	defer srv.Close()
	c, _ := New(srv.URL, "ua")
	c.Token = "admrl_cli_t"
	if _, _, _, err := c.ExchangeEdgeWireToken(context.Background(), EdgeWireScope{}); err == nil {
		t.Fatal("exchange without an organisation succeeded")
	}
	c.OrgID = "org1"
	tok, id, at, err := c.ExchangeEdgeWireToken(context.Background(), EdgeWireScope{Devices: []string{"d1"}, Targets: []string{"web"}, TTLSeconds: 600})
	if err != nil || tok != "admrl_ew_abc" || id != "tok1" || !at.Equal(exp) {
		t.Fatalf("%q %q %v %v", tok, id, at, err)
	}
	if gotAuth != "Bearer admrl_cli_t" || gotOrg != "org1" || gotMethod != "POST" || gotPath != "/v1/edgewire/token" {
		t.Errorf("%s %s %s %s", gotMethod, gotPath, gotAuth, gotOrg)
	}
	if gotBody["ttl_seconds"] != float64(600) || gotBody["devices"].([]any)[0] != "d1" || gotBody["targets"].([]any)[0] != "web" {
		t.Errorf("body %v", gotBody)
	}
	if err := c.RevokeEdgeWireToken(context.Background(), "tok1"); err != nil {
		t.Fatal(err)
	}
	if gotMethod != "DELETE" || gotPath != "/v1/edgewire/token/tok1" || gotAuth != "Bearer admrl_cli_t" || gotOrg != "org1" {
		t.Errorf("%s %s %s %s", gotMethod, gotPath, gotAuth, gotOrg)
	}
}

func TestErrorCodeFromEnvelope(t *testing.T) {
	for name, body := range map[string]string{
		"envelope error_code": `{"success":false,"msg":"m","error_code":"identity_v2_required","data":{"error":"old"}}`,
		"data error_code":     `{"success":false,"msg":"m","data":{"error_code":"identity_v2_required"}}`,
		"data error fallback": `{"success":false,"msg":"m","data":{"error":"identity_v2_required"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(403)
				_, _ = w.Write([]byte(body))
			}))
			defer srv.Close()
			c, _ := New(srv.URL, "t")
			err := c.Logout(context.Background())
			var e *Error
			if !errors.As(err, &e) || e.Code != "identity_v2_required" {
				t.Fatalf("err = %#v", err)
			}
		})
	}
}

func TestSessionOrgFromGrantWhenAbsent(t *testing.T) {
	if (&SSHSession{Org: "o1"}).OrgID() != "o1" || (&SSHSession{}).OrgID() != "" {
		t.Error("explicit org / none")
	}
	ck, dk := mustID(), mustID()
	now := time.Now()
	sid, _ := grant.NewSID("ew")
	g := &grant.Grant{
		V: grant.VersionApplication, Application: grant.ApplicationWorkloadForward, SID: sid, Org: "11111111-1111-4111-8111-111111111111", Dev: "22222222-2222-4222-8222-222222222222", Principal: "user:a", Scope: grant.ScopeStandard,
		ClientPub: ck.Public(), DevicePub: dk.Public(), Targets: []string{"web"}, Paths: grant.Paths{NATS: true},
		ICEServers: []grant.ICEServer{}, Preset: grant.PresetDefault, Limits: grant.Limits{Streams: 16},
		NBF: now.Add(-time.Minute).Unix(), EXP: now.Add(10 * time.Minute).Unix(),
	}
	sg, err := grant.NewIssuer(mustID()).Sign(g)
	if err != nil {
		t.Fatal(err)
	}
	if got := (&SSHSession{SignedGrant: &sg}).OrgID(); got != "11111111-1111-4111-8111-111111111111" {
		t.Errorf("org from grant = %q", got)
	}
}

func mustID() *identity.Keypair {
	k, err := identity.Generate()
	if err != nil {
		panic(err)
	}
	return k
}
