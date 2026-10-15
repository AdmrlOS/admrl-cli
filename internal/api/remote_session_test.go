package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/AdmrlOS/edgewire/identity"
)

// backendClientPub and backendRemoteBody mirror the admiral backend's
// cliRescueRequest / cliSSHRequest / cliExecRequest (src/controllers/
// cli_controller.go, cli_edgewire_controller.go), decoded with
// DisallowUnknownFields exactly as decodeCLIBody does. nats_pub is an
// optional field there but the CLI must not need it: pub_key carries the key.
type backendClientPub struct {
	Ed25519 string `json:"ed25519"`
	MLDSA65 string `json:"mldsa65"`
}

type backendRemoteBody struct {
	DeviceID  string            `json:"device_id"`
	PubKey    string            `json:"pub_key"`
	Debug     bool              `json:"debug"` // exec only
	ClientPub *backendClientPub `json:"client_pub"`
	NATSPub   string            `json:"nats_pub,omitempty"`
}

func strictDecode(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

func TestRemoteSessionBodiesMatchBackendContract(t *testing.T) {
	id, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	ed, ml := id.Public().B64()
	keys := SessionKeys{NATS: "UABCDEFGHIJKLMNOPQRSTUVWXYZ234567ABCDEFGHIJKLMNOPQRSTUVW", Client: id.Public()}

	type seenReq struct {
		path string
		raw  []byte
	}
	var seen []seenReq
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		seen = append(seen, seenReq{r.URL.Path, raw})
		reply(w, 200, "ok", map[string]any{"session_id": "ssh_1", "mode": "workload"})
	}))
	defer srv.Close()
	c, err := New(srv.URL, "ua")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := c.SSHSession(ctx, "dev", keys); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ExecSession(ctx, "dev", keys, false); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ExecSession(ctx, "dev", keys, true); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 3 {
		t.Fatalf("%d requests", len(seen))
	}
	for i, tc := range []struct {
		path  string
		debug bool
		keys  []string // exact top-level JSON keys
	}{
		{"/v1/cli/ssh/session", false, []string{"client_pub", "device_id", "pub_key"}},
		{"/v1/cli/workload/exec/session", false, []string{"client_pub", "debug", "device_id", "pub_key"}},
		{"/v1/cli/workload/exec/session", true, []string{"client_pub", "debug", "device_id", "pub_key"}},
	} {
		r := seen[i]
		if r.path != tc.path {
			t.Errorf("#%d path %s", i, r.path)
		}
		var b backendRemoteBody
		if err := strictDecode(r.raw, &b); err != nil {
			t.Fatalf("#%d backend would reject %s: %v", i, r.raw, err)
		}
		if b.DeviceID != "dev" || b.PubKey != keys.NATS || b.NATSPub != "" || b.Debug != tc.debug {
			t.Errorf("#%d body %+v", i, b)
		}
		if b.ClientPub == nil || b.ClientPub.Ed25519 != ed || b.ClientPub.MLDSA65 != ml {
			t.Fatalf("#%d client_pub %+v", i, b.ClientPub)
		}
		// padded base64url, and decodes back to the same key.
		pk, err := identity.ParseB64(b.ClientPub.Ed25519, b.ClientPub.MLDSA65)
		if err != nil || !pk.Equal(id.Public()) {
			t.Errorf("#%d client_pub does not round-trip: %v", i, err)
		}
		for _, s := range []string{b.ClientPub.Ed25519, b.ClientPub.MLDSA65} {
			if _, err := base64.URLEncoding.DecodeString(s); err != nil {
				t.Errorf("#%d %q is not padded base64url: %v", i, s, err)
			}
		}
		var m map[string]json.RawMessage
		_ = json.Unmarshal(r.raw, &m)
		if len(m) != len(tc.keys) {
			t.Errorf("#%d keys = %s", i, r.raw)
		}
		for _, k := range tc.keys {
			if _, ok := m[k]; !ok {
				t.Errorf("#%d missing %q in %s", i, k, r.raw)
			}
		}
	}
}
