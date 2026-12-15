package cli

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/qdynamicsco/admrl-core/api/localmode"
)

// A try the device refused (agent outcome "refused") says so with the
// device's reason, prints no hardware diff and exits 1.
func TestPrintBoardDiffRefused(t *testing.T) {
	out := &bytes.Buffer{}
	e := &Env{stdout: out, stderr: &bytes.Buffer{}}
	err := e.printBoardDiff(&localmode.BoardDiff{Revision: 3, Outcome: "refused", Reason: "board try refused: artifact is built on \"a\", the device runs \"b\""})
	var silent errSilent
	if !errors.As(err, &silent) || silent.code != 1 {
		t.Fatalf("err %v", err)
	}
	got := out.String()
	if !strings.Contains(got, "revision 3: refused by the device (board try refused: artifact is built on") || strings.Contains(got, "rolled back") || strings.Contains(got, "hardware") {
		t.Fatalf("output %q", got)
	}
}
