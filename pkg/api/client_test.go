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

	"github.com/AdmrlOS/admiral-edgewire-platform/identity"
	"github.com/AdmrlOS/admiral-edgewire-platform/rescue"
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
		case "/v1/cli/files/session":
			if r.Header.Get("Authorization") == "" {
				reply(w, 401, "not signed in", nil)
				return
			}
			reply(w, 403, "you do not have workload_exec access to this device", nil)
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
	var out map[string]any
	if err := c.Do(ctx, http.MethodGet, "/v1/cli/whoami", nil, &out); err != nil || out["user_id"] != "u1" {
		t.Fatalf("Do: %v %v", out, err)
	}
	if _, err := c.FilesSession(ctx, "dev", SessionKeys{NATS: "UKEY"}); !IsStatus(err, 403) || !strings.Contains(err.Error(), "workload_exec access") {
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
			"device_id": "dev", "device_name": "edge", "nats_urls": []string{"tls://hub"}, "mode": "workload"})
	}))
	defer srv.Close()
	c, _ := New(srv.URL, "ua")
	s, err := c.ExecSession(context.Background(), "dev", SessionKeys{NATS: "UKEY"}, "")
	if err != nil || s.Mode != "workload" || s.SessionID != "wd_0123456789abcdef0123" || s.InboxPrefix != "_INBOX.wd" || s.NATSURLs[0] != "tls://hub" || s.DeviceName != "edge" {
		t.Fatalf("%+v %v", s, err)
	}
	if got["pub_key"] != "UKEY" || got["nats_pub"] != nil || got["targets"] != nil || got["client_pub"] == nil || got["debug"] != nil || got["device_id"] != "dev" {
		t.Errorf("body=%v", got)
	}
	if _, err := c.ExecSession(context.Background(), "forbidden", SessionKeys{NATS: "UKEY"}, ""); !IsStatus(err, 403) {
		t.Errorf("err=%v", err)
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
	sg, _, err := rescue.MintGrant(rescue.NewIssuer(mustID()), rescue.MintParams{Application: rescue.ApplicationWorkloadExec, Org: "11111111-1111-4111-8111-111111111111", Dev: "22222222-2222-4222-8222-222222222222", Principal: "user:a", ClientPub: ck.Public(), DevicePub: dk.Public(), TTL: 10 * time.Minute})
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
