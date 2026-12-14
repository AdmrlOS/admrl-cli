package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/rescue"
	"github.com/qdynamicsco/admrl-cli/internal/execclient"
	"github.com/qdynamicsco/admrl-cli/internal/execproto"
	"github.com/qdynamicsco/admrl-cli/pkg/api"
	"github.com/qdynamicsco/admrl-cli/pkg/ewtrust"
	"github.com/qdynamicsco/admrl-cli/pkg/sshproxy"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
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
	service string
	verbose bool
	relay   bool
	direct  bool
	natsURL string
	stdinOn bool
	ttyOn   bool
	noWait  bool
	lan     LANFlags
}

// bind registers the flags.
func (f *execFlags) bind(fs *pflag.FlagSet) {
	f.df.bind(fs, flagsDoc)
	fs.StringVar(&f.service, "service", "", "service of a multi-service workload to enter (required when the workload has more than one)")
	fs.BoolVarP(&f.verbose, "verbose", "v", false, "log transport details to stderr")
	fs.BoolVar(&f.relay, "relay", false, "skip the direct path and relay through the mesh")
	fs.BoolVar(&f.direct, "direct", false, "fail rather than relay")
	fs.StringVar(&f.natsURL, "nats", "", "mesh URL override (debugging)")
	_ = fs.MarkHidden("nats")
	fs.BoolVar(&f.noWait, "no-wait", false, noWaitHelp)
	f.lan.Bind(fs)
}

// bindIT adds -i and -t, shared by exec and dev run.
func bindIT(fs *pflag.FlagSet, stdin, tty *bool, ttyHelp string) {
	fs.BoolVarP(stdin, "stdin", "i", false, "keep stdin open and forward it")
	fs.BoolVarP(tty, "tty", "t", false, ttyHelp)
}

// ExecSession is a kind of session shell and exec open instead of the
// workload exec session; see Config.ExecSession.
type ExecSession struct {
	// Issue requests the session credential for deviceID (a UUID) and the
	// session's keys; service is --service ("" for none).
	Issue func(ctx context.Context, c *api.Client, deviceID, service string, k api.SessionKeys) (*api.ExecSession, error)
	// Application is the rescue application and Target the single target
	// the signed grant must carry; any other grant is refused.
	Application, Target string
	// Mode is the mode the API must report ("" accepts any).
	Mode string
	// Notice, if set, is printed to stderr as "<name>: <Notice>" once the
	// grant is verified, before the command starts.
	Notice string
	// LANTTL is the lifetime asked for the automatic rescue LAN credential
	// after an online session (0 = the API's default).
	LANTTL time.Duration
}

// workloadExec is the session shell and exec open by default.
var workloadExec = ExecSession{
	Issue: func(ctx context.Context, c *api.Client, deviceID, service string, k api.SessionKeys) (*api.ExecSession, error) {
		return c.ExecSession(ctx, deviceID, k, service)
	},
	Application: rescue.ApplicationWorkloadExec, Target: "exec", Mode: "workload",
}

// execSession is the session cmd opens: Config.ExecSession's choice, else
// the workload exec session.
func (e *Env) execSession(cmd *cobra.Command) ExecSession {
	if e.cfg.ExecSession != nil {
		if k := e.cfg.ExecSession(cmd); k != nil {
			return *k
		}
	}
	return workloadExec
}

// shell implements `admrl shell <device>`.
func (e *Env) shell(cmd *cobra.Command, f *execFlags, device string) error {
	return e.runExec(cmd.Context(), e.execSession(cmd), f, device, nil, true)
}

// execCmd implements `admrl exec <device> [-i] [-t] [-- cmd...]`.
func (e *Env) execCmd(cmd *cobra.Command, f *execFlags, device string, command []string) error {
	return e.runExec(cmd.Context(), e.execSession(cmd), f, device, command, false)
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

func (e *Env) runExec(ctx context.Context, kind ExecSession, f *execFlags, deviceArg string, cmd []string, isShell bool) error {
	e.noLogin = f.df.noLogin
	if d := os.Getenv("ADMRL_DEBUG"); d == "1" || d == "true" {
		f.verbose = true
	}
	if f.relay && f.direct {
		return usageErr("--relay and --direct are mutually exclusive")
	}
	if f.service != "" && !execproto.ValidServiceName(f.service) {
		return usageErr("--service %q: not a service name (lowercase letters, digits, - and _, starting with a letter)", f.service)
	}
	if len(cmd) > 0 && isShell {
		return usageErr("%[1]s shell takes no command: use %[1]s exec <device> -- <command>", e.name())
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

	logger := log.New(e.stderr, e.name()+": ", 0)
	mode := sshproxy.Auto
	if f.relay {
		mode = sshproxy.RelayOnly
	} else if f.direct {
		mode = sshproxy.DirectOnly
	}

	var es *api.ExecSession
	issue := func(c *api.Client) sshproxy.SessionFunc {
		return func(ctx context.Context, device string, k api.SessionKeys) (*api.SSHSession, error) {
			s, err := kind.Issue(ctx, c, device, f.service, k)
			if err != nil {
				return nil, err
			}
			es = s
			return &s.SSHSession, nil
		}
	}
	rs, err := e.openRescue(ctx, RescueOpen{
		API: f.df.api, Org: f.df.org, NoLogin: f.df.noLogin, Device: deviceArg, Application: kind.Application, Service: f.service,
		LAN: f.lan, Issue: issue, Verbose: f.verbose, IssueTTL: kind.LANTTL, NoWait: f.noWait,
		Options: sshproxy.Options{Mode: mode, NATSURL: f.natsURL, Log: logger, Debug: f.verbose, Quiet: true, Name: "exec"},
	})
	if err != nil {
		var ue *exitErr
		if errors.As(err, &ue) {
			return err
		}
		var apiErr *api.Error
		if errors.As(err, &apiErr) && apiErr.Status != 401 {
			if se := e.serviceProblem(ctx, &f.df, deviceArg, f.service, apiErr.Code, apiErr.Message); se != nil {
				return se
			}
			return errors.New(apiErr.Message)
		}
		return e.signedOut(err)
	}
	defer rs.Close()
	s := rs.Session

	if !s.LAN() {
		cred := s.Credential()
		// This preflight is not authorization: Dial *** the signature and
		// pins the same command-selected application before opening any stream.
		trust, err := ewtrust.LoadTrust()
		if err != nil {
			return err
		}
		g, err := ewtrust.VerifyRescue(trust, cred.IssuerCert, *cred.SignedGrant)
		if errors.Is(err, ewtrust.ErrAuthFailed) {
			return err
		}
		if err != nil {
			// Usually an API whose issuer this CLI's trust does not hold (a
			// non-production API with the embedded production trust).
			return fmt.Errorf("the API's session grant does not verify against this CLI's EdgeWire trust (%v); refusing. An API other than production needs its trust file in %s", err, ewtrust.TrustEnv)
		}
		if g.Application != kind.Application || len(g.Targets) != 1 || g.Targets[0] != kind.Target {
			return errors.New("the API granted a different kind of session than requested; refusing")
		}
		if es != nil && es.Mode != "" && kind.Mode != "" && es.Mode != kind.Mode {
			return fmt.Errorf("the API granted mode %q, not what was requested; refusing", es.Mode)
		}
	}
	if kind.Notice != "" {
		fmt.Fprintln(e.stderr, e.name()+": "+kind.Notice)
	}

	// The backend resolves the service (the set's only one when none is
	// named) and the device needs it: a set has no single workload to enter.
	service := f.service
	if service == "" && es != nil {
		service = es.Service
	}
	start := execproto.StartRequest{Cmd: cmd, TTY: tty, Service: service}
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
	var re *execclient.RemoteError
	if errors.As(err, &re) {
		if se := e.serviceProblem(ctx, &f.df, deviceArg, f.service, re.Code(), re.Error()); se != nil {
			return se
		}
	}
	return &exitErr{code: execclient.ExitCode(res, err), err: err}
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
func (e *Env) execAPIClient(ctx context.Context, df *docFlags, deviceArg string) (*api.Client, error) {
	if uuidRe.MatchString(strings.TrimSuffix(deviceArg, ".admrl")) {
		c, err := e.authClient(ctx, df.api)
		if err == nil {
			c.OrgID = df.org // explicit --org only; callers fall back to $ADMRL_ORG / saved via orgID
		}
		return c, err
	}
	return e.docClient(df)
}

// terminalSize reads the size of the controlling terminal (stdout, else
// stdin), defaulting to 24x80.
func (e *Env) terminalSize() (int, int) {
	for _, f := range []any{e.stdout, e.stdin} {
		if r, c, err := termSize(f); err == nil && r > 0 && c > 0 {
			return r, c
		}
	}
	return 24, 80
}
