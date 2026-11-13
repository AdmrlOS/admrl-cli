//go:build unix

package cli

import (
	"syscall"
	"testing"
	"time"

	"github.com/spf13/cobra"
)

// Ctrl-C during an ordinary command ends it with 130 and says nothing.
func TestCtrlCExits130Silently(t *testing.T) {
	started := make(chan struct{})
	extraCommands = append(extraCommands, func(*Env) *cobra.Command {
		return &cobra.Command{Use: "hang", Short: "test", RunE: func(cmd *cobra.Command, _ []string) error {
			close(started)
			<-cmd.Context().Done()
			return cmd.Context().Err() // "context canceled" must not be printed
		}}
	})
	t.Cleanup(func() { extraCommands = nil })
	t.Setenv("ADMRL_CONFIG_DIR", t.TempDir())

	type result struct {
		code     int
		out, err string
	}
	done := make(chan result, 1)
	go func() {
		code, out, e := cli(t, "hang")
		done <- result{code, out, e}
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("command did not start")
	}
	if err := syscall.Kill(syscall.Getpid(), syscall.SIGINT); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-done:
		if r.code != 130 || r.out != "" || r.err != "" {
			t.Errorf("code %d stdout %q stderr %q", r.code, r.out, r.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("command ignored SIGINT")
	}
}
