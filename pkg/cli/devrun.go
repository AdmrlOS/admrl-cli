package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/qdynamicsco/admrl-cli/internal/devsync"
	"github.com/qdynamicsco/admrl-cli/internal/devsync/wire"
	"github.com/qdynamicsco/admrl-cli/internal/execclient"
	"github.com/qdynamicsco/admrl-cli/internal/execproto"
	"github.com/spf13/pflag"
)

// withEngine is the daemonless path: join the saved session over a
// short-lived connection, run fn, and drop the connection without ending the
// session.
func (e *Env) withEngine(ctx context.Context, f *devFlags, device string, sink func(devsync.Event), fn func(context.Context, *devsync.Engine) error) error {
	dir, err := devsync.StateDir(device)
	if err != nil {
		return err
	}
	sf, err := devsync.LoadSession(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("no developer session for %s: run `admrl dev start %s <local>:<dest>` first", device, device)
		}
		return err
	}
	t := e.newDevTransport(ctx, f, device, "dev")
	if err := t.open(ctx); err != nil {
		return err
	}
	defer t.close()
	restart := sf.Restart
	hello := wire.Hello{Session: sf.Session, Mode: wire.ModeDev, UserHint: currentUser(), TTLSeconds: sf.TTLSeconds, MaxLifeSeconds: capLife(sf.MaxLifeSecs, t.maxLife), Image: sf.Image, Service: sf.Service}
	if restart != "" {
		hello.Restart = strings.Replace(restart, "signal=", wire.RestartSignalPrefix, 1)
	}
	sfl := startFlags{ignoreFile: sf.IgnoreFile, maxFileSize: sf.MaxFileSize}
	eng := devsync.NewEngine(devsync.EngineConfig{Dir: dir, Mounts: sf.Mounts, Dial: t.dial, Hello: hello, Walk: sfl.walk(nil), Sink: sink})
	defer eng.Client.Close()
	if _, err := eng.Connect(ctx); err != nil {
		return forgetIfExpired(dir, device, err)
	}
	return forgetIfExpired(dir, device, fn(ctx, eng))
}

// forgetIfExpired removes the saved session when the device says it has
// expired, and returns an error that exits with status 4.
func forgetIfExpired(dir, device string, err error) error {
	if err == nil || devsync.ExitCode(err) != devsync.ExitExpired {
		return err
	}
	_ = devsync.RemoveSession(dir)
	return fmt.Errorf("the developer session on %s has expired and was forgotten: run `admrl dev start %s <local>:<dest>` to begin a new one: %w", device, device, err)
}

// devSync implements `admrl dev sync`.
func (e *Env) devSync(ctx context.Context, f *devFlags, device string) error {
	out := e.newDevOut(f)
	_, aerr := devsync.Ask(ctx, devsync.SocketPath(device), devsync.Request{Op: "sync"}, out.event)
	if !errors.Is(aerr, devsync.ErrNoDaemon) {
		return devExit(aerr)
	}
	return devExit(e.withEngine(ctx, f, device, out.event, func(ctx context.Context, eng *devsync.Engine) error {
		_, err := eng.SyncAll(ctx, "")
		return err
	}))
}

// devWatch implements `admrl dev watch`: events from the daemon, or a
// foreground sync loop when there is none.
func (e *Env) devWatch(ctx context.Context, f *devFlags, device string) error {
	out := e.newDevOut(f)
	werr := devsync.Watch(ctx, devsync.SocketPath(device), out.event)
	if !errors.Is(werr, devsync.ErrNoDaemon) {
		return devExit(werr)
	}
	return devExit(e.withEngine(ctx, f, device, out.event, func(ctx context.Context, eng *devsync.Engine) error {
		if _, err := eng.SyncAll(ctx, ""); err != nil {
			return err
		}
		return eng.Watch(ctx)
	}))
}

// devEnd implements `admrl dev end`.
func (e *Env) devEnd(ctx context.Context, f *devFlags, apply, noApply bool, device string) error {
	if apply && noApply {
		return usageErr("--apply and --no-apply are mutually exclusive")
	}
	applyParked := !noApply
	out := e.newDevOut(f)
	dir, err := devsync.StateDir(device)
	if err != nil {
		return err
	}
	_, aerr := devsync.Ask(ctx, devsync.SocketPath(device), devsync.Request{Op: "end", ApplyParked: applyParked}, out.event)
	switch {
	case aerr == nil: // the ended event was passed to out.event while reading the reply
	case errors.Is(aerr, devsync.ErrNoDaemon):
		err := e.withEngine(ctx, f, device, out.event, func(ctx context.Context, eng *devsync.Engine) error {
			reason, err := eng.Client.End(ctx, applyParked)
			if err == nil {
				out.event(devsync.Event{Event: "ended", Reason: reason})
			}
			return err
		})
		if err != nil {
			return devExit(err)
		}
	default:
		var re *devsync.ReplyError
		if errors.As(aerr, &re) && re.Exit == devsync.ExitExpired {
			_ = devsync.RemoveSession(dir)
		}
		return devExit(aerr)
	}
	return devExit(devsync.RemoveSession(dir))
}

// devStatus implements `admrl dev status [device]`.
func (e *Env) devStatus(ctx context.Context, f *devFlags, pos []string) error {
	var devices []string
	switch len(pos) {
	case 0:
		root, err := devsync.StateDir("x")
		if err != nil {
			return err
		}
		ents, _ := os.ReadDir(filepath.Dir(root))
		for _, d := range ents {
			if _, err := os.Stat(devsync.SessionFilePath(filepath.Join(filepath.Dir(root), d.Name()))); err == nil {
				devices = append(devices, d.Name())
			}
		}
		if len(devices) == 0 {
			fmt.Fprintln(e.stderr, "no developer sessions on this machine")
			return nil
		}
	case 1:
		devices = pos
	}
	enc := json.NewEncoder(e.stdout)
	failed := false
	for _, device := range devices {
		var st devsync.Status
		r, aerr := devsync.Ask(ctx, devsync.SocketPath(device), devsync.Request{Op: "status"}, nil)
		switch {
		case aerr == nil:
			st = *r.Status
		case errors.Is(aerr, devsync.ErrNoDaemon):
			dir, err := devsync.StateDir(device)
			if err != nil {
				return err
			}
			sf, err := devsync.LoadSession(dir)
			if err != nil {
				if os.IsNotExist(err) {
					fmt.Fprintf(e.stderr, "no developer session for %s\n", device)
					failed = true
					continue
				}
				return err
			}
			st = devsync.Status{Device: device, Session: sf.Session}
			for _, m := range sf.Mounts {
				st.Mounts = append(st.Mounts, devsync.MountStatus{Local: m.Local, Dest: m.Dest})
			}
		default:
			return devExit(aerr)
		}
		if f.json {
			_ = enc.Encode(st)
			continue
		}
		state := "no daemon (run `admrl dev start` again to resume watching)"
		if st.Daemon {
			state = "watching"
			if !st.Connected {
				state = "reconnecting"
			}
		}
		fmt.Fprintf(e.stderr, "%s: session %s, %s\n", st.Device, st.Session, state)
		if !st.Expires.IsZero() {
			fmt.Fprintf(e.stderr, "  expires %s\n", st.Expires.Local().Format(time.RFC1123))
		}
		for _, m := range st.Mounts {
			fmt.Fprintf(e.stderr, "  %s -> %s (%d files)\n", m.Local, m.Dest, m.Files)
		}
		if st.Error != "" {
			fmt.Fprintf(e.stderr, "  last error: %s\n", st.Error)
		}
	}
	if failed {
		return errSilent{code: 1}
	}
	return nil
}

// devRunFlags are the flags of `dev run` beyond the shared ones.
type devRunFlags struct {
	devFlags
	restart, noSync, stdin, tty bool
	signal, cwd                 string
	envs                        stringList
}

func (f *devRunFlags) bind(fs *pflag.FlagSet) {
	f.devFlags.bind(fs)
	fs.BoolVar(&f.restart, "restart", false, "restart the workload after syncing")
	fs.StringVar(&f.signal, "signal", "", "send this signal to the workload after syncing (e.g. HUP)")
	fs.BoolVar(&f.noSync, "no-sync", false, "run without syncing first")
	bindIT(fs, &f.stdin, &f.tty, "allocate a terminal")
	fs.StringVar(&f.cwd, "cwd", "", "working directory in the container")
	fs.Var(&f.envs, "env", "K=V environment variable (repeatable)")
}

// devRun implements `admrl dev run`.
func (e *Env) devRun(ctx context.Context, rf *devRunFlags, device string, cmd []string) error {
	f := &rf.devFlags
	var err error
	if f.relay && f.direct {
		return usageErr("--relay and --direct are mutually exclusive")
	}
	runReq := wire.Run{Cmd: cmd, Cwd: rf.cwd, Restart: rf.restart}
	if len(rf.envs) > 0 {
		runReq.Env = map[string]string{}
		for _, kv := range rf.envs {
			k, v, ok := strings.Cut(kv, "=")
			if !ok || k == "" {
				return usageErr("--env %q: want K=V", kv)
			}
			runReq.Env[k] = v
		}
	}
	syncRestart := ""
	if rf.signal != "" {
		syncRestart = wire.RestartSignal(rf.signal)
		if _, _, err := wire.ParseRestart(syncRestart); err != nil {
			return usageErr("%v", err)
		}
	}
	stdinTTY, stdoutTTY := isTerminal(e.stdin), isTerminal(e.stdout)
	useTTY := rf.tty || (len(cmd) == 0 && stdinTTY && stdoutTTY)
	if rf.tty && !stdinTTY {
		return usageErr("-t needs a terminal on stdin (run it from a terminal, or drop -t)")
	}
	useTTY = useTTY && stdinTTY
	runReq.TTY = useTTY

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	router := newSigRouter(cancel)
	defer router.stop()

	out := e.newDevOut(f)
	var resize chan execclient.Size
	if useTTY {
		runReq.Rows, runReq.Cols = e.terminalSize()
		resize = make(chan execclient.Size, 1)
		watchResize(ctx, e.terminalSize, resize)
	}
	signals := make(chan byte, 4)
	var restore func()
	defer func() {
		if restore != nil {
			restore()
		}
	}()
	// With --json stdout carries the event stream, so command output goes to stderr.
	cmdOut := e.stdout
	if f.json {
		cmdOut = e.stderr
	}
	p := execclient.Params{Stdout: cmdOut, Stderr: e.stderr, Resize: resize, Signals: signals}
	if rf.stdin || useTTY {
		p.Stdin = e.stdin
	}
	p.OnStarted = func(execproto.Started) {
		if useTTY {
			if r, err := makeRaw(e.stdin); err == nil {
				restore = r
			}
		}
		var seen atomic.Int32
		router.handle(func(s os.Signal) {
			n := signalNumber(s)
			if seen.Add(1) > 1 || (useTTY && n != execproto.SigINT) {
				cancel()
				return
			}
			select {
			case signals <- n:
			default:
			}
		})
	}

	var res execclient.Result
	sock := devsync.SocketPath(device)
	res, err = devsync.AskRun(ctx, sock, devsync.Request{Run: &runReq, NoSync: rf.noSync, Restart: syncRestart}, out.event, p)
	if errors.Is(err, devsync.ErrNoDaemon) {
		err = e.withEngine(ctx, f, device, out.event, func(ctx context.Context, eng *devsync.Engine) error {
			if !rf.noSync {
				if _, err := eng.SyncAll(ctx, syncRestart); err != nil {
					return err
				}
			}
			var rerr error
			res, rerr = eng.Client.Run(ctx, runReq, p)
			return rerr
		})
	}
	if restore != nil {
		restore()
		restore = nil
	}
	code := 0
	switch {
	case err == nil:
		code = res.Code()
	case errors.Is(err, context.Canceled) && ctx.Err() != nil:
		code = 130
	default:
		code = execclient.ExitCode(res, err)
		if c := devsync.RunExitCode(err); c != 0 {
			code = c
		}
		var re *devsync.ReplyError
		var rem *devsync.RemoteError
		if errors.As(err, &re) || errors.As(err, &rem) {
			if c := devsync.ExitCode(err); c == devsync.ExitBusy || c == devsync.ExitExpired {
				code = c
			} else if re != nil && re.Exit != 0 {
				code = re.Exit
			} else {
				code = execclient.CodeFailure
			}
		}
		fmt.Fprintln(e.stderr, e.name()+":", err)
	}
	if f.json {
		out.event(devsync.Event{Event: "exit", Code: code})
	}
	if code != 0 {
		return errSilent{code: code}
	}
	return nil
}
