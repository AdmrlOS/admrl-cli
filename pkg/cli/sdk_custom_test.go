package cli

import (
	"errors"
	"github.com/AdmrlOS/edgewire"
	"strings"
	"testing"
	"time"
)

func TestCustomLivenessBounds(t *testing.T) {
	f := edgewireFlags{keepalive: time.Second, disconnectedMin: 2 * time.Second, disconnectedMax: 5 * time.Second, restartGrace: 300 * time.Millisecond}
	o, err := f.options()
	want := edgewire.LivenessBounds{ICEKeepaliveMs: 1000, ICEDisconnectedMinMs: 2000, ICEDisconnectedMaxMs: 5000, RestartGraceMs: 300}
	if err != nil || o.CustomLiveness != want {
		t.Fatalf("got %+v, %v", o.CustomLiveness, err)
	}
	f.disconnectedMin = 6 * time.Second
	if _, err := f.options(); err == nil {
		t.Fatal("inverted bounds accepted")
	}
	f.disconnectedMin = 2 * time.Second
	f.liveness = "economy"
	if _, err := f.options(); err == nil {
		t.Fatal("profile and custom bounds accepted")
	}
}

func TestSDKTerminalMessages(t *testing.T) {
	for _, tc := range []struct{ kind, want string }{{"revoked", "revoked"}, {"grant_expired", "expired"}, {"auth_failed", "authentication"}, {"no_path", "path"}, {"session_lost", "connection"}} {
		original := &edgewire.Error{Kind: tc.kind, Code: 4, Reason: "fixed peer reason"}
		got := sdkError(original)
		if !strings.Contains(got.Error(), tc.want) || !errors.Is(got, original) {
			t.Errorf("%s: %v", tc.kind, got)
		}
	}
}
