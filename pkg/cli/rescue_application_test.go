package cli

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AdmrlOS/admiral-edgewire-platform/rescue"

	"github.com/qdynamicsco/admrl-cli/pkg/ewtrust"
)

func TestRescueRejectsWrongApplication(t *testing.T) {
	f := newEWFixture(t)
	f.mu.Lock()
	f.forceApp = rescue.ApplicationWorkloadFiles
	f.mu.Unlock()
	code, msg := runWith(t, emptyStdin(), io.Discard, "exec", "edge-1", "--relay", "--", "ls")
	if code == 0 || !strings.Contains(msg, "different kind of session") {
		t.Fatalf("code=%d %s", code, msg)
	}
}

// A grant from an issuer the CLI's trust does not hold (the embedded
// production trust against another API) says so, instead of claiming the API
// granted a different kind of session.
func TestRescueUnknownIssuerNamesTheTrust(t *testing.T) {
	newEWFixture(t)
	prod := filepath.Join(t.TempDir(), "trust.json")
	if err := os.WriteFile(prod, mustReadFile(t, filepath.Join("..", "ewtrust", "trust.json")), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(ewtrust.TrustEnv, prod)
	code, msg := runWith(t, emptyStdin(), io.Discard, "exec", "edge-1", "--relay", "--", "ls")
	if code == 0 || strings.Contains(msg, "different kind of session") ||
		!strings.Contains(msg, "does not verify against this CLI's EdgeWire trust") || !strings.Contains(msg, ewtrust.TrustEnv) {
		t.Fatalf("code=%d %s", code, msg)
	}
}

func mustReadFile(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
