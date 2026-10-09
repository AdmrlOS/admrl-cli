package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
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
			reply(w, 200, "ok", map[string]any{"jwt": "j", "session_id": "ssh_1", "inbox_prefix": "_INBOX.ssh_1", "device_id": body["device_id"], "nats_urls": []string{"tls://hub"}})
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
	if s, err := c.SSHSession(ctx, "dev", "UKEY"); err != nil || s.InboxPrefix != "_INBOX.ssh_1" || s.NATSURLs[0] != "tls://hub" {
		t.Fatalf("ssh: %+v %v", s, err)
	}
	if _, err := c.SSHSession(ctx, "forbidden", "UKEY"); !IsStatus(err, 403) || !strings.Contains(err.Error(), "shell access") {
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
		reply(w, 200, "ok", map[string]any{"jwt": "J", "session_id": "wd_0123456789abcdef0123", "inbox_prefix": "_INBOX.wd",
			"device_id": "dev", "device_name": "edge", "nats_urls": []string{"tls://hub"}, "mode": "debug"})
	}))
	defer srv.Close()
	c, _ := New(srv.URL, "ua")
	s, err := c.ExecSession(context.Background(), "dev", "UKEY", true)
	if err != nil || s.Mode != "debug" || s.SessionID != "wd_0123456789abcdef0123" || s.InboxPrefix != "_INBOX.wd" || s.NATSURLs[0] != "tls://hub" || s.DeviceName != "edge" {
		t.Fatalf("%+v %v", s, err)
	}
	if got["pub_key"] != "UKEY" || got["debug"] != true || got["device_id"] != "dev" {
		t.Errorf("body=%v", got)
	}
	if _, err := c.ExecSession(context.Background(), "forbidden", "UKEY", false); !IsStatus(err, 403) {
		t.Errorf("err=%v", err)
	}
}
