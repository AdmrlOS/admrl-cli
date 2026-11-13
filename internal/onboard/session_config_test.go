package onboard

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/qdynamicsco/admrl-cli/pkg/api"
)

func configSession(t *testing.T, h http.HandlerFunc) *Session {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	c, err := api.New(srv.URL, "admrl-test")
	if err != nil {
		t.Fatal(err)
	}
	return &Session{c: c, ID: testSessID, secret: testSecret}
}

func TestSessionConfiguration(t *testing.T) {
	var got map[string]string
	s := configSession(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/v1/onboard/sessions/"+testSessID+"/configuration" || r.Header.Get("Authorization") != "Bearer "+testSecret {
			envelope(w, 404, nil)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&got)
		envelope(w, 200, map[string]any{"configuration_id": "cfg-1", "fleet_id": "fl-pre"})
	})
	id, fleet, err := s.Configuration(context.Background(), []byte("name: x\n"))
	if err != nil || id != "cfg-1" || fleet != "fl-pre" || got["compose"] != "name: x\n" || len(got) != 1 {
		t.Fatalf("%q %v %v", id, err, got)
	}
	if _, _, err := s.Configuration(context.Background(), nil); err == nil {
		t.Fatal("empty compose sent")
	}
	if _, _, err := s.Configuration(context.Background(), make([]byte, maxComposeBytes+1)); err == nil {
		t.Fatal("oversized compose sent")
	}
}

func TestSessionConfigurationComposeInvalid(t *testing.T) {
	s := configSession(t, func(w http.ResponseWriter, r *http.Request) {
		envelope(w, 400, map[string]any{"code": "compose_invalid",
			"errors":   []any{map[string]any{"path": "services.pre-admiral.devices[0]", "message": "source must be under /dev"}, map[string]any{"path": "x-admrl.version", "message": "must be 1"}},
			"warnings": []any{map[string]any{"path": "services.pre-admiral.tty", "message": "a compose tty is a pseudo-terminal"}}})
	})
	_, _, err := s.Configuration(context.Background(), []byte("x: 1\n"))
	var ce *ComposeInvalidError
	if !errors.As(err, &ce) || len(ce.Errors) != 2 || len(ce.WarningLines()) != 1 {
		t.Fatalf("%v", err)
	}
	msg := err.Error()
	for _, want := range []string{"services.pre-admiral.devices[0]: source must be under /dev", "x-admrl.version: must be 1"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("%q lacks %q", msg, want)
		}
	}
	// Other errors pass through.
	s = configSession(t, func(w http.ResponseWriter, r *http.Request) {
		envelope(w, 409, map[string]any{"code": "onboard_conflict"})
	})
	if _, _, err := s.Configuration(context.Background(), []byte("x: 1\n")); !api.IsStatus(err, 409) {
		t.Fatalf("%v", err)
	}
}
