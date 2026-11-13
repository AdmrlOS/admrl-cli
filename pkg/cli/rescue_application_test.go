package cli

import (
	"io"
	"strings"
	"testing"

	"github.com/AdmrlOS/admiral-edgewire-platform/rescue"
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
