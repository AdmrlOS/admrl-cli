package cli

import (
	"context"
	"errors"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/qdynamicsco/admrl-cli/pkg/ui"
	"github.com/spf13/cobra"
)

// shutdownSignals end the command cleanly. OpenSSH sends SIGHUP to the
// ProxyCommand when ssh exits; without it the proxy dies before it can
// publish the relay's EOF marker and the device's sshd lingers.
var shutdownSignals = []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP}

// extraCommands lets tests add commands to the tree.
var extraCommands []func(*Env) *cobra.Command

// runCfg is the whole program: it returns the exit code.
func runCfg(args []string, stdin io.ReadCloser, stdout, stderr io.Writer, cfg Config) (code int) {
	e := &Env{cfg: cfg, stdin: stdin, stdout: stdout, stderr: stderr, now: time.Now}
	e.color = scanColor(args)
	defer func() {
		if r := recover(); r != nil {
			code = e.internalError(r)
		}
	}()
	if args == nil {
		args = []string{} // cobra would read os.Args for a nil slice
	}

	if rest, ok := questionArgs(args); ok {
		return e.questionHelp(rest)
	}

	passthrough := false
	if c, _, err := e.newRoot().Find(args); err == nil {
		passthrough = c.Annotations[annPassthrough] == "1"
	}
	ctx, stop := context.WithCancel(context.Background())
	if !passthrough {
		// shell, exec and dev run handle INT/TERM/HUP themselves: they forward
		// them to the remote process rather than just ending.
		ctx, stop = signal.NotifyContext(context.Background(), shutdownSignals...)
	}
	defer stop()
	e.ctx = ctx

	cmd, err := e.executeC(ctx, args)
	if err == nil {
		return 0
	}
	switch {
	case errors.As(err, new(errSilent)):
		return exitCode(err)
	case !passthrough && ctx.Err() != nil:
		return 130 // Ctrl-C, SIGTERM or SIGHUP: not an error to explain
	case errors.Is(err, syscall.EPIPE):
		return 141 // the reader of our stdout went away (| head)
	}
	return e.report(cmd, err)
}

// questionArgs recognises `admrl <path> ?` (or -?) and returns <path>. After
// a -- the ? belongs to the remote command.
func questionArgs(args []string) ([]string, bool) {
	n := len(args)
	if n > 0 && (args[n-1] == "?" || args[n-1] == "-?") && !contains(args, "--") {
		return args[:n-1], true
	}
	return args, false
}

func contains(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}

// scanColor reads --color before cobra parses it, so errors from the parser
// itself are coloured the same way. A bad value is reported by the command.
func scanColor(args []string) ui.Mode {
	for i, a := range args {
		if a == "--" {
			break
		}
		v := ""
		switch {
		case strings.HasPrefix(a, "--color="):
			v = a[len("--color="):]
		case a == "--color" && i+1 < len(args):
			v = args[i+1]
		default:
			continue
		}
		if m, err := ui.ParseMode(v); err == nil {
			return m
		}
	}
	return ui.Auto
}

// execute runs one command line through the tree and returns the command's
// own error, unprinted.
func (e *Env) execute(ctx context.Context, args []string) error {
	_, err := e.executeC(ctx, args)
	return err
}

func (e *Env) executeC(ctx context.Context, args []string) (*cobra.Command, error) {
	root := e.newRoot()
	root.SetArgs(args)
	return root.ExecuteContextC(ctx)
}

// questionHelp serves `admrl <path> ?`: the help of the command resolved so
// far, without running or authenticating anything.
func (e *Env) questionHelp(args []string) int {
	root := e.newRoot()
	cmd, rest, err := root.Find(args)
	if err != nil {
		return e.report(root, err)
	}
	if cmd.HasSubCommands() {
		for _, a := range rest {
			if !strings.HasPrefix(a, "-") {
				return e.report(cmd, unknownCommand(cmd, a))
			}
		}
	}
	_ = cmd.Help()
	return 0
}
