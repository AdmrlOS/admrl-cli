package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nkeys"
)

// SSH UUID access is authorized by the session endpoint, not by tenant
// discovery. An unpaired device need not appear in any organisation's list.
func TestSSHProxyUUIDUsesSessionWithoutTenantLookup(t *testing.T) {
	const deviceID = "5ced79c3-27a6-49c7-88b1-827eefb2bcd5"
	for _, tc := range []struct {
		name   string
		status int
		msg    string
		want   string
	}{
		{"authorized unpaired device", 200, "ok", "the API returned no mesh address"},
		{"hidden device", 404, "device not found", "device not found"},
		{"shell denied", 403, "you do not have shell access to this device", "shell access"},
		{"fleet SSH disabled", 409, "SSH is turned off for this device's fleet", "SSH is turned off"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var paths []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				paths = append(paths, r.URL.Path)
				if r.URL.Path != "/v1/cli/ssh/session" {
					t.Errorf("unexpected discovery request: %s %s", r.Method, r.URL)
					reply(w, 404, "device not found", nil)
					return
				}
				if r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer admrl_cli_test" {
					t.Errorf("incorrect session request: %s, auth %q", r.Method, r.Header.Get("Authorization"))
				}
				if org := r.Header.Get("X-Organization-ID"); org != "" {
					t.Errorf("SSH session unexpectedly tenant-bound: %q", org)
				}
				var body map[string]any
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Error(err)
				}
				if body["device_id"] != deviceID || !nkeys.IsValidPublicUserKey(fmt.Sprint(body["pub_key"])) || body["nats_pub"] != nil || body["targets"] != nil || body["client_pub"] == nil {
					t.Errorf("invalid session body: %+v", body)
				}
				// A successful grant deliberately stops before NATS dialing;
				// this test proves lookup/authentication, not a live SSH tunnel.
				reply(w, tc.status, tc.msg, map[string]any{"device_id": deviceID})
			}))
			defer srv.Close()
			dir := t.TempDir()
			t.Setenv("ADMRL_CONFIG_DIR", dir)
			t.Setenv("ADMRL_API", srv.URL)
			t.Setenv("ADMRL_ORG", "another-organisation")
			writeCreds(t, dir, srv.URL, "admrl_cli_test", time.Now().Add(time.Hour))
			var out, errb bytes.Buffer
			code := run([]string{"ssh-proxy", "--no-login", deviceID + ".admrl"}, io.NopCloser(noRead{t}), &out, &errb)
			if code != 1 || !strings.Contains(errb.String(), tc.want) {
				t.Fatalf("code=%d stderr=%q; want %q", code, errb.String(), tc.want)
			}
			if out.Len() != 0 {
				t.Fatalf("SSH stdout polluted: %q", out.String())
			}
			if len(paths) != 1 || paths[0] != "/v1/cli/ssh/session" {
				t.Fatalf("expected only the canonical session request, got %v", paths)
			}
		})
	}
}
