package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/qdynamicsco/admrl-cli/internal/devsync"
	"github.com/qdynamicsco/admrl-cli/internal/devsync/wire"
	"github.com/qdynamicsco/admrl-cli/internal/execproto"
	"github.com/spf13/pflag"
)

// devNotes is the prose shared by the dev subcommands' help.
const devNotes = `The background daemon of 'dev start' ends itself after --ttl without a client request, open
'dev run'/'dev watch' stream or synced change, and then ends the session on the device;
--keep leaves the session held instead (rejoin it with another 'dev start').
Exit status: 3 device busy, 4 session expired (the saved session is forgotten), 125 sync or
session failure under 'dev run'.
Empty directories are synced. File names are normalised to Unicode NFC: ` + devsync.SupportedNames + `.
Offline (--lan): 'dev run', 'dev sync' and a 'dev start' that rejoins a session started online
work over the local network with a stored rescue LAN credential; a new session needs the API.`

// devFlags are the flags shared by every dev subcommand.
type devFlags struct {
	df      docFlags
	relay   bool
	direct  bool
	verbose bool
	json    bool
	natsURL string
	noWait  bool
	lan     LANFlags
}

func (f *devFlags) bind(fs *pflag.FlagSet) {
	f.df.bind(fs, flagsDoc)
	fs.BoolVar(&f.relay, "relay", false, "skip the direct path and relay through the mesh")
	fs.BoolVar(&f.direct, "direct", false, "fail rather than relay")
	fs.BoolVarP(&f.verbose, "verbose", "v", false, "log transport details to stderr")
	fs.BoolVar(&f.json, "json", false, "print one JSON object per line on stdout (human output goes to stderr)")
	fs.StringVar(&f.natsURL, "nats", "", "mesh URL override (debugging)")
	_ = fs.MarkHidden("nats")
	fs.BoolVar(&f.noWait, "no-wait", false, noWaitHelp)
	f.lan.Bind(fs)
}

// devOut prints events: JSON lines on stdout with --json, else text on
// stderr.
type devOut struct {
	e       *Env
	json    bool
	verbose bool
	enc     *json.Encoder
}

func (e *Env) newDevOut(f *devFlags) *devOut {
	return &devOut{e: e, json: f.json, verbose: f.verbose, enc: json.NewEncoder(e.stdout)}
}

func (o *devOut) event(ev devsync.Event) {
	if o.json {
		_ = o.enc.Encode(ev)
		return
	}
	w := o.e.stderr
	switch ev.Event {
	case "ready":
		fmt.Fprintf(w, "session %s, expires %s\n", ev.Session, ev.Expires)
	case "manifest":
		if o.verbose {
			fmt.Fprintf(w, "%s: indexed %d file(s)\n", ev.Mount, ev.Files)
		}
	case "need":
		if ev.Need > 0 {
			fmt.Fprintf(w, "%s: sending %d changed object(s)\n", ev.Mount, ev.Need)
		}
	case "applied":
		if ev.Message != "" {
			fmt.Fprintf(w, "%s: applied with problems: %s\n", ev.Mount, ev.Message)
		} else if ev.Files > 0 {
			fmt.Fprintf(w, "%s: synced %d file(s), %d byte(s)\n", ev.Mount, ev.Files, ev.Bytes)
		}
	case "warning":
		fmt.Fprintf(w, "warning: %s\n", ev.Message)
	case "error":
		fmt.Fprintf(w, "error: %s\n", ev.Message)
	case "disconnected":
		fmt.Fprintln(w, "connection lost, reconnecting")
	case "reconnected":
		fmt.Fprintln(w, "reconnected")
	case "ended":
		fmt.Fprintf(w, "session ended (%s)\n", ev.Reason)
	case "renewed", "synced":
		if o.verbose {
			fmt.Fprintf(w, "%s %s\n", ev.Event, ev.Expires)
		}
	default:
		fmt.Fprintf(w, "%s %s\n", ev.Event, ev.Message)
	}
}

// devExit turns a devsync error into a command error with the spec's exit
// code (3 busy, 4 expired, else 1; 125 when machinery fails under run).
func devExit(err error) error {
	if err == nil {
		return nil
	}
	var re *devsync.ReplyError
	if errors.As(err, &re) && re.Exit != 0 {
		return &exitErr{code: re.Exit, err: err}
	}
	return &exitErr{code: devsync.ExitCode(err), err: err}
}

// mountSpecs parses <local>:<dest> arguments. The split is at the last colon,
// so Windows drive letters in the local part are fine.
func mountSpecs(args []string) ([]devsync.MountSpec, error) {
	var out []devsync.MountSpec
	seen := map[string]bool{}
	for _, a := range args {
		i := strings.LastIndex(a, ":")
		if i <= 0 || i == len(a)-1 {
			return nil, usageErr("mount %q: want <local>:<dest>, e.g. ./out:/opt/app", a)
		}
		local, dest := a[:i], a[i+1:]
		if !strings.HasPrefix(dest, "/") || dest == "/" || strings.Contains(dest, "\\") {
			return nil, usageErr("mount %q: the destination must be an absolute container path other than /", a)
		}
		dest = strings.TrimRight(dest, "/")
		abs, err := filepath.Abs(local)
		if err != nil {
			return nil, err
		}
		st, err := os.Stat(abs)
		if err != nil || !st.IsDir() {
			return nil, usageErr("mount %q: %s is not a directory", a, local)
		}
		if seen[dest] {
			return nil, usageErr("destination %s is mounted twice", dest)
		}
		seen[dest] = true
		out = append(out, devsync.MountSpec{Local: abs, Dest: dest})
	}
	if len(out) == 0 {
		return nil, usageErr("give at least one <local>:<dest> mount")
	}
	return out, nil
}

// startFlags are the session options of `dev start` (also passed to the
// daemon, which parses the same arguments).
type startFlags struct {
	devFlags
	image, restart, ignoreFile string
	service                    string
	ttl, maxLife               time.Duration
	maxFileSize                int64
	keep                       bool
	device                     string
	mounts                     []devsync.MountSpec
}

func (f *startFlags) bind(fs *pflag.FlagSet) {
	f.devFlags.bind(fs)
	fs.StringVar(&f.service, "service", "", "service of a multi-service workload to hold and sync into (required when the workload has more than one)")
	fs.StringVar(&f.image, "image", "", "run the workload from this image for the session")
	fs.StringVar(&f.restart, "restart", "", "restart policy after a sync: never, on-change or signal=HUP (default: never with --image, else on-change)")
	fs.DurationVar(&f.ttl, "ttl", 4*time.Hour, "renew window: the device ends the session this long after the last renewal")
	fs.DurationVar(&f.maxLife, "max-life", 0, "hard limit on the session length (0: the fleet setting, if any)")
	fs.StringVar(&f.ignoreFile, "ignore-file", devsync.DefaultIgnoreFile, "extra ignore file at each mount root")
	fs.Int64Var(&f.maxFileSize, "max-file-size", devsync.DefaultMaxFileSize, "refuse files larger than this many bytes")
	fs.BoolVar(&f.keep, "keep", false, "on idle timeout leave the session held on the device instead of ending it")
}

// finish validates the positional arguments (device, then mounts).
func (f *startFlags) finish(pos []string) error {
	if len(pos) < 2 {
		return usageErr("usage: admrl dev start <device> <local>:<dest>...")
	}
	if f.relay && f.direct {
		return usageErr("--relay and --direct are mutually exclusive")
	}
	if f.service != "" && !execproto.ValidServiceName(f.service) {
		return usageErr("--service %q: not a service name (lowercase letters, digits, - and _, starting with a letter)", f.service)
	}
	f.device = pos[0]
	var err error
	if f.mounts, err = mountSpecs(pos[1:]); err != nil {
		return err
	}
	if f.restart != "" {
		if _, _, err := wire.ParseRestart(strings.Replace(f.restart, "signal=", wire.RestartSignalPrefix, 1)); err != nil {
			return usageErr("%v", err)
		}
	}
	return nil
}

// parseStart parses `dev start` arguments outside cobra (the daemon is
// started with the same arguments).
func (e *Env) parseStart(name string, args []string) (*startFlags, error) {
	var f startFlags
	fs := pflag.NewFlagSet(name, pflag.ContinueOnError)
	fs.SetOutput(io.Discard)
	f.bind(fs)
	if err := fs.Parse(args); err != nil {
		return nil, &exitErr{code: exitUsage, err: err}
	}
	if err := f.finish(fs.Args()); err != nil {
		return nil, err
	}
	return &f, nil
}

func (f *startFlags) restartPolicy() string {
	if f.restart != "" {
		p := strings.Replace(f.restart, "signal=", wire.RestartSignalPrefix, 1)
		if kind, sig, _ := wire.ParseRestart(p); kind == "signal" {
			return wire.RestartSignal(sig)
		}
		return p
	}
	if f.image != "" {
		return wire.RestartNever
	}
	return wire.RestartOnChange
}

func (f *startFlags) walk(warn func(string)) devsync.WalkOptions {
	return devsync.WalkOptions{IgnoreFile: f.ignoreFile, MaxFileSize: f.maxFileSize, Warn: warn}
}

func currentUser() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	return os.Getenv("USER")
}

func ceilSeconds(d time.Duration) int { return int((d + time.Second - 1) / time.Second) }

// devStart implements `admrl dev start`: index the tree to fail fast, fork
// the daemon and wait until it has synced.
func (e *Env) devStart(ctx context.Context, f *startFlags, args []string) error {
	out := e.newDevOut(&f.devFlags)
	dir, err := devsync.StateDir(f.device)
	if err != nil {
		return err
	}
	sock := devsync.SocketPath(f.device)
	if _, err := devsync.Ask(ctx, sock, devsync.Request{Op: "status"}, nil); err == nil {
		return fmt.Errorf("a developer session is already running on %s: use `admrl dev end %s` first", f.device, f.device)
	}
	for _, m := range f.mounts { // refuse bad trees before touching the device
		if _, err := devsync.BuildTree(m.Local, "", f.walk(func(s string) { out.event(devsync.Event{Event: "warning", Message: s}) })); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	_ = os.Remove(filepath.Join(dir, "daemon.err"))
	logf, err := os.OpenFile(filepath.Join(dir, "daemon.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600) // #nosec G304 -- our state dir
	if err != nil {
		return err
	}
	defer logf.Close()
	logStart, _ := logf.Seek(0, io.SeekEnd)
	self, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(self, append([]string{"dev", "_daemon", "--no-login"}, args...)...) // #nosec G204 -- our own binary
	cmd.Stdout, cmd.Stderr = logf, logf
	detach(cmd)
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start the daemon: %w", err)
	}
	exited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(exited) }()

	wctx, stop := context.WithCancel(ctx)
	defer stop()
	watching, heldShown := false, false
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	for ; ; <-tick.C {
		select {
		case <-ctx.Done():
			_ = cmd.Process.Kill()
			return errSilent{code: 130}
		case <-exited:
			return daemonFailure(dir)
		default:
		}
		if !heldShown { // the daemon's session waits for the organisation's approval
			if l := heldLogLine(filepath.Join(dir, "daemon.log"), logStart); l != "" {
				heldShown = true
				fmt.Fprintln(e.stderr, l)
			}
		}
		r, err := devsync.Ask(ctx, sock, devsync.Request{Op: "status"}, nil)
		if err != nil {
			continue
		}
		if !watching {
			watching = true
			go func() { _ = devsync.Watch(wctx, sock, out.event) }()
		}
		if r.Status.Synced {
			stop()
			_ = cmd.Process.Release()
			if out.json {
				out.event(devsync.Event{Event: "started", Session: r.Status.Session, Expires: r.Status.Expires.Format(time.RFC3339)})
			} else {
				fmt.Fprintf(e.stderr, "developer session %s on %s is syncing (expires %s); `admrl dev run %s -- cmd` to run, `admrl dev end %s` to finish\n",
					r.Status.Session, f.device, r.Status.Expires.Local().Format(time.Kitchen), f.device, f.device)
			}
			return nil
		}
	}
}

// heldLogLine is the daemon's line saying its session is held for the
// organisation's approval, written to its log after offset from, or "".
func heldLogLine(path string, from int64) string {
	f, err := os.Open(path) // #nosec G304 -- our state dir
	if err != nil {
		return ""
	}
	defer f.Close()
	b, _ := io.ReadAll(io.NewSectionReader(f, from, 64<<10))
	for _, l := range strings.Split(string(b), "\n") {
		if strings.Contains(l, ": held for the organisation's approval: ") {
			return l
		}
	}
	return ""
}

// daemonFailure reads the error the daemon left behind.
func daemonFailure(dir string) error {
	b, err := os.ReadFile(filepath.Join(dir, "daemon.err")) // #nosec G304 -- our state dir
	if err != nil {
		return fmt.Errorf("the daemon exited before the first sync; see %s", filepath.Join(dir, "daemon.log"))
	}
	msg, code := string(bytes.TrimSpace(b)), 1
	if i := strings.LastIndex(msg, "\nexit="); i >= 0 {
		code, _ = strconv.Atoi(msg[i+6:])
		msg = msg[:i]
	}
	return &exitErr{code: code, err: errors.New(msg)}
}

// devDaemon is the hidden `admrl dev _daemon`: it owns the device stream, the
// watcher and the index for one session.
func (e *Env) devDaemon(ctx context.Context, f *startFlags) (err error) {
	dir, err := devsync.StateDir(f.device)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			code := devsync.ExitCode(err)
			var x *exitErr
			if errors.As(err, &x) {
				code = x.code
			}
			_ = os.WriteFile(filepath.Join(dir, "daemon.err"), fmt.Appendf(nil, "%s\nexit=%d", err, code), 0o600)
		}
	}()
	sock := devsync.SocketPath(f.device)
	lock, err := devsync.AcquireLock(sock) // before the credential is issued: one daemon per device
	if err != nil {
		return err
	}
	defer lock.Release()
	t := e.newDevTransport(ctx, &f.devFlags, f.device, "dev")
	if err := t.open(ctx); err != nil {
		return err
	}
	defer t.close()

	// HELLO.session == the grant's own id starts a new session; the stored
	// id rejoins one that is still active for this principal.
	fresh := t.sessionID()
	hello := wire.Hello{
		Session: fresh, Mode: wire.ModeDev, UserHint: currentUser(), TTLSeconds: ceilSeconds(f.ttl),
		MaxLifeSeconds: capLife(ceilSeconds(f.maxLife), t.maxLife), Restart: f.restartPolicy(), Image: f.image,
		Service: f.service,
	}
	if sf, _ := devsync.LoadSession(dir); sf != nil && sf.Session != "" {
		hello.Session = sf.Session
	} else if t.s.LAN() && fresh == "" {
		return errors.New("over the local network a developer session can only be rejoined: start it while the API is reachable")
	}
	dm := devsync.NewDaemon(f.device, sock)
	dm.InitialSync, dm.IdleTimeout, dm.Keep = true, f.ttl, f.keep
	logEvents := json.NewEncoder(e.stderr)
	eng := devsync.NewEngine(devsync.EngineConfig{
		Dir: dir, Mounts: f.mounts, Dial: t.dial, Hello: hello,
		Walk:   f.walk(nil),
		Notice: func(m string) { fmt.Fprintln(e.stderr, m) },
		Sink:   func(ev devsync.Event) { dm.Sink(ev); _ = logEvents.Encode(ev) },
	})
	dm.Engine = eng
	if _, err := eng.ConnectRejoin(ctx, fresh); err != nil {
		var re *devsync.RemoteError
		if errors.As(err, &re) && (re.Code == execproto.CodeServiceRequired || re.Code == execproto.CodeUnknownService) {
			return serviceListError(f.device, f.service, re.Code, re.Message, e.deviceServices(ctx, &f.df, f.device))
		}
		return devExit(err)
	}
	cur := &devsync.SessionFile{
		Device: f.device, Session: eng.Client.Session(), Mounts: f.mounts, Restart: f.restart, Image: f.image, Service: f.service,
		IgnoreFile: f.ignoreFile, MaxFileSize: f.maxFileSize, TTLSeconds: ceilSeconds(f.ttl), MaxLifeSecs: hello.MaxLifeSeconds, Started: time.Now(),
	}
	if err := cur.Save(dir); err != nil { // also replaces a stale stored session id
		return err
	}
	l, err := devsync.Listen(sock)
	if err != nil {
		return err
	}
	serr := dm.Serve(ctx, l)
	switch {
	case dm.Ended() || fatalEnd(serr):
		_ = devsync.RemoveSession(dir)
	case serr != nil && !eng.Status(f.device).Synced:
		// The first sync failed: do not leave the device held.
		ectx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		_, _ = eng.Client.End(ectx, true)
		cancel()
		_ = devsync.RemoveSession(dir)
	}
	return devExit(serr)
}

func fatalEnd(err error) bool {
	var ee *devsync.EndedError
	if errors.As(err, &ee) {
		return true
	}
	var re *devsync.RemoteError
	return errors.As(err, &re) && (re.Code == wire.CodeExpired || re.Code == wire.CodeDenied)
}

// capLife merges the user's --max-life with the fleet limit: the smaller
// non-zero value wins.
func capLife(user, fleet int) int {
	switch {
	case user == 0:
		return fleet
	case fleet == 0 || user < fleet:
		return user
	}
	return fleet
}
