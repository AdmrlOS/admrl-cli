package cli

import (
	"github.com/qdynamicsco/admrl-cli/internal/execclient/exectest"
	"github.com/qdynamicsco/admrl-cli/internal/execproto"
	"io"
	"testing"
)

func TestExecCompletionDirect(t *testing.T) {
	newExecFixture(t, func(_ execproto.StartRequest, rw io.ReadWriter) {
		exectest.Started(rw, false)
		_ = execproto.Write(rw, execproto.TypeStdout, []byte("uname-output\n"))
		exectest.Exit(rw, 0, 0)
	})
	var out lockedBuf
	code, errs := runWith(t, emptyStdin(), &out, "exec", testDevice, "--", "uname", "-a")
	if code != 0 || out.String() != "uname-output\n" {
		t.Fatalf("code=%d out=%q err=%q", code, out.String(), errs)
	}
}
