package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/AdmrlOS/edgewire/grant"
	"github.com/qdynamicsco/admrl-cli/internal/api"
	"github.com/qdynamicsco/admrl-cli/internal/execclient"
	"github.com/qdynamicsco/admrl-cli/internal/execproto"
	"github.com/qdynamicsco/admrl-cli/internal/sshproxy"
	"golang.org/x/term"
)

// Terminal hooks, replaced by tests. Arguments are the env's stdin/stdout,
// which are *os.File in production.
var (
	isTerminal = func(f any) bool {
		fd, ok := fdOf(f)
		return ok && term.IsTerminal(fd)
	}
	// makeRaw puts the terminal in raw mode and returns the restore func.
	makeRaw = func(f any) (func(), error) {
		fd, ok := fdOf(f)
		if !ok {
			return nil, errors.New("not a terminal")
		}
		st, err := term.MakeRaw(fd)
		if err != nil {
			return nil, err
		}
		return func() { _ = term.Restore(fd, st) }, nil
	}
	termSize = func(f any) (rows, cols int, err error) {
		fd, ok := fdOf(f)
		if !ok {
			return 0, 0, errors.New("not a terminal")
		}
		cols, rows, err = term.GetSize(fd)
		return rows, cols, err
	}
)

func fdOf(f any) (int, bool) {
	if x, ok := f.(interface{ Fd() uintptr }); ok {
		return int(x.Fd()), true // #nosec G115 -- file descriptors fit in int
	}
	return 0, false
}

// execSignals are forwarded to a non-tty command (or end the session).
var execSignals = []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP}

// signalNumber maps a received signal to the number the protocol carries.
func signalNumber(s os.Signal) byte {
	switch s {
	case os.Interrupt:
		return execproto.SigINT
	case syscall.SIGHUP:
		return execproto.SigHUP
	case syscall.SIGTERM:
		return execproto.SigTERM
	}
	return 0
}

// execFlags are the flags shared by shell and exec.
type execFlags struct {
	df      docFlags
	debug   bool
	verbose bool
	relay   bool
	direct  bool
	natsURL string
	stdinOn bool
	ttyOn   bool
}

func (e *env) execFlagSet(name string, f *execFlags) *flag.FlagSet {
	fs := e.flags(name, &f.df)
	fs.BoolVar(&f.debug, "debug", false, "host busybox shell entered into the container's namespaces, for images without a shell (needs the shell permission)")
	fs.BoolVar(&f.verbose, "v", false, "log transport details to stderr")
	fs.BoolVar(&f.relay, "relay", false, "skip the direct path and relay through the mesh")
	fs.BoolVar(&f.direct, "direct", false, "fail rather than relay")
	fs.StringVar(&f.natsURL, "nats", "", "mesh URL override (debugging)")
	return fs
}

// shell implements `admrl shell <device>`.
func (e *env) shell(ctx context.Context, args []string) error {
	var f execFlags
	fs := e.execFlagSet("shell", &f)
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageErr("usage: admrl shell [--debug] [-v] [--relay|--direct] <device>")
	}
	return e.runExec(ctx, &f, pos[0], nil, true)
}

// execCmd implements `admrl exec <device> [-i] [-t] [--debug] [-- cmd...]`.
func (e *env) execCmd(ctx context.Context, args []string) error {
	var f execFlags
	fs := e.execFlagSet("exec", &f)
	stdin := fs.Bool("i", false, "keep stdin open and forward it")
	tty := fs.Bool("t", false, "allocate a terminal (default when stdin and stdout are terminals and no command is given)")
	var cmd []string
	for i, a := range args {
		if a == "--" {
			cmd = append([]string{}, args[i+1:]...)
			args = args[:i]
			break
		}
	}
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		if len(pos) > 1 {
			return usageErr("put the command after --: admrl exec %s [flags] -- %s", pos[0], strings.Join(pos[1:], " "))
		}
		return usageErr("usage: admrl exec [-i] [-t] [--debug] [-v] [--relay|--direct] <device> [-- command args...]")
	}
	f.stdinOn, f.ttyOn = *stdin, *tty
	return e.runExec(ctx, &f, pos[0], cmd, false)
}

// sigRouter turns process signals into either a cancel (before the session
// runs) or a handler call (while it does).
type sigRouter struct {
	ch      chan os.Signal
	handler atomic.Pointer[func(os.Signal)]
	cancel  context.CancelFunc
	stopped chan struct{}
}

func newSigRouter(cancel context.CancelFunc) *sigRouter {
	r := &sigRouter{ch: make(chan os.Signal, 4), cancel: cancel, stopped: make(chan struct{})}
	signal.Notify(r.ch, execSignals...)
	go func() {
		for {
			select {
			case s := <-r.ch:
				if h := r.handler.Load(); h != nil {
					(*h)(s)
				} else {
					r.cancel()
				}
			case <-r.stopped:
				return
			}
		}
	}()
	return r
}

func (r *sigRouter) handle(h func(os.Signal)) { r.handler.Store(&h) }

func (r *sigRouter) stop() {
	signal.Stop(r.ch)
	close(r.stopped)
}

func (e *env) runExec(ctx context.Context, f *execFlags, deviceArg string, cmd []string, isShell bool) error {
	e.noLogin = f.df.noLogin
	if d := os.Getenv("ADMRL_DEBUG"); d == "1" || d == "true" {
		f.verbose = true
	}
	if f.relay && f.direct {
		return usageErr("--relay and --direct are mutually exclusive")
	}
	if len(cmd) > 0 && isShell {
		return usageErr("admrl shell takes no command: use admrl exec <device> -- <command>")
	}
	stdinTTY, stdoutTTY := isTerminal(e.stdin), isTerminal(e.stdout)
	tty := f.ttyOn || (len(cmd) == 0 && stdinTTY && stdoutTTY)
	if f.ttyOn && !stdinTTY {
		return usageErr("-t needs a terminal on stdin (run it from a terminal, or drop -t)")
	}
	if tty && !stdinTTY {
		tty = false
	}
	keepStdin := f.stdinOn || tty || isShell

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	router := newSigRouter(cancel)
	defer router.stop()

	logger := log.New(e.stderr, "admrl: ", 0)
	mode := sshproxy.Auto
	if f.relay {
		mode = sshproxy.RelayOnly
	} else if f.direct {
		mode = sshproxy.DirectOnly
	}

	var es *api.ExecSession
	issue := func(c *api.Client) sshproxy.SessionFunc {
		return func(ctx context.Context, device string, k api.SessionKeys) (*api.SSHSession, error) {
			s, err := c.ExecSession(ctx, device, k, f.debug)
			if err != nil {
				return nil, err
			}
			es = s
			return &s.SSHSession, nil
		}
	}
	attempt := func() (*sshproxy.Session, error) {
		c, err := e.execAPIClient(ctx, &f.df, deviceArg)
		if err != nil {
			return nil, err
		}
		id, err := resolve(ctx, c, "devices", strings.TrimSuffix(deviceArg, ".admrl"))
		if err != nil {
			return nil, err
		}
		src := e.ewSource(c)
		s, err := sshproxy.OpenWith(ctx, issue(c), sshproxy.Options{
			DeviceID: id, Mode: mode, NATSURL: f.natsURL, Log: logger, Debug: f.verbose, Quiet: true,
			Name: "exec", Target: execTarget(f.debug), Renew: src.Renew, End: src.End,
		})
		if api.IsStatus(err, 401) {
			err = &reloginError{err: err, token: c.Token, base: c.BaseURL}
		}
		return s, err
	}
	s, err := attempt()
	var rl *reloginError
	if errors.As(err, &rl) && e.autoLoginOK() {
		// Revoked or expired server-side: sign in again once, retry once.
		if lerr := e.ensureLogin(ctx, rl.base, rl.token, "your login is no longer valid (expired or signed out elsewhere)"); lerr != nil {
			return lerr
		}
		s, err = attempt()
	}
	if err != nil {
		if errors.As(err, &rl) {
			err = rl.err
		}
		var apiErr *api.Error
		if errors.As(err, &apiErr) && apiErr.Status != 401 {
			return errors.New(apiErr.Message)
		}
		return e.signedOut(err)
	}
	defer s.Close()

	cred := s.Credential()
	application := grant.ApplicationWorkloadExec
	if f.debug {
		application = grant.ApplicationAdminDebug
	}
	// This preflight is not authorization: Dial verifies the signature and
	// pins the same command-selected application before opening any stream.
	g, err := cred.SignedGrant.DecodeWithPolicy(grant.CompatibilityPolicy{LegacyRescueApplication: application})
	if err != nil || len(g.Targets) != 1 || g.Targets[0] != execTarget(f.debug) {
		return errors.New("the API granted a different kind of session than requested; refusing")
	}
	if es != nil && es.Mode != "" && (es.Mode == "debug") != f.debug {
		return fmt.Errorf("the API granted mode %q, not what was requested; refusing", es.Mode)
	}
	if f.debug {
		fmt.Fprintln(e.stderr, "admrl: --debug: host-level shell entered into the workload container's namespaces")
	}

	start := execproto.StartRequest{Cmd: cmd, TTY: tty}
	var resize chan execclient.Size
	if tty {
		start.Term = os.Getenv("TERM")
		if start.Term == "" {
			start.Term = "xterm-256color"
		}
		start.Rows, start.Cols = e.terminalSize()
		resize = make(chan execclient.Size, 1)
		watchResize(ctx, e.terminalSize, resize)
	}
	var stdin io.Reader
	if keepStdin {
		stdin = e.stdin
	}
	signals := make(chan byte, 4)
	var restore func()
	var restoreOnce sync.Once
	doRestore := func() {
		restoreOnce.Do(func() {
			if restore != nil {
				restore()
			}
		})
	}
	defer doRestore() // also runs while a panic unwinds

	p := execclient.Params{
		Start: start, Stdin: stdin, Stdout: e.stdout, Stderr: e.stderr, Resize: resize, Signals: signals,
		OnStarted: func(st execproto.Started) {
			if f.verbose {
				logger.Printf("started in %s with %s (tty=%v, debug=%v)", st.Container, st.Shell, st.TTY, st.Debug)
			}
			if tty {
				r, err := makeRaw(e.stdin)
				if err != nil {
					logger.Printf("could not switch the terminal to raw mode: %v", err)
				} else {
					restore = r
				}
			}
			var seen atomic.Int32
			router.handle(func(sig os.Signal) {
				n := signalNumber(sig)
				// A second signal while the first is still being handled
				// means the session is stuck: leave locally.
				if seen.Add(1) > 1 || (tty && n != execproto.SigINT) {
					cancel()
					return
				}
				select {
				case signals <- n:
				default:
				}
			})
		},
	}
	res, err := sshproxyRun(ctx, s, p)
	doRestore()
	switch {
	case err == nil:
		if code := res.Code(); code != 0 {
			return errSilent{code: code}
		}
		return nil
	case errors.Is(err, context.Canceled) && ctx.Err() != nil:
		return errSilent{code: 130}
	}
	return &exitErr{code: execclient.ExitCode(res, err), err: err}
}

// execTarget is the EdgeWire target the device serves exec on.
func execTarget(debug bool) string {
	if debug {
		return "debug"
	}
	return "exec"
}

// sshproxyRun connects the session's stream to the exec client.
func sshproxyRun(ctx context.Context, s *sshproxy.Session, p execclient.Params) (execclient.Result, error) {
	var res execclient.Result
	var runErr error
	err := s.Run(ctx, func(stream io.ReadWriteCloser) error {
		res, runErr = execclient.Run(ctx, stream, p)
		return nil
	})
	if err != nil && runErr == nil {
		if ctx.Err() != nil {
			return res, ctx.Err()
		}
		return res, err
	}
	return res, runErr
}

// reloginError marks a 401 from the session endpoint, with the rejected
// token so a concurrent sign-in by another process is reused.
type reloginError struct {
	err         error
	token, base string
}

func (r *reloginError) Error() string { return r.err.Error() }
func (r *reloginError) Unwrap() error { return r.err }

// execAPIClient returns an authenticated client. Names need an organisation
// to look up; a UUID does not.
func (e *env) execAPIClient(ctx context.Context, df *docFlags, deviceArg string) (*api.Client, error) {
	if uuidRe.MatchString(strings.TrimSuffix(deviceArg, ".admrl")) {
		return e.authClient(ctx, df.api)
	}
	return e.docClient(df)
}

// terminalSize reads the size of the controlling terminal (stdout, else
// stdin), defaulting to 24x80.
func (e *env) terminalSize() (int, int) {
	for _, f := range []any{e.stdout, e.stdin} {
		if r, c, err := termSize(f); err == nil && r > 0 && c > 0 {
			return r, c
		}
	}
	return 24, 80
}
