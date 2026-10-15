package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/AdmrlOS/edgewire/forward"
	"github.com/AdmrlOS/edgewire/session"
	"github.com/qdynamicsco/admrl-cli/internal/api"
	edgew "github.com/qdynamicsco/admrl-cli/internal/edgewire"
	"github.com/qdynamicsco/admrl-cli/internal/sshproxy"
)

type edgewireFlags struct {
	df      docFlags
	verbose bool
	relay   bool
	direct  bool
	natsURL string
	preset  string
	prio    string
}

// parsePriority maps the --priority flag value to a session priority.
func parsePriority(s string) (session.Priority, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "low":
		return session.Low, nil
	case "", "normal":
		return session.Normal, nil
	case "high":
		return session.High, nil
	case "critical":
		return session.Critical, nil
	}
	return 0, usageErr("invalid --priority %q (want low, normal, high or critical)", s)
}

// prioSession applies a priority to every stream opened through it
// (forward.Listen and forward.Stdio open streams without options).
type prioSession struct {
	session.Session
	prio session.Priority
}

func (p prioSession) OpenStream(ctx context.Context, target string, opts ...session.StreamOption) (net.Conn, error) {
	return p.Session.OpenStream(ctx, target, append([]session.StreamOption{session.WithPriority(p.prio)}, opts...)...)
}

// edgewireCmd implements `admrl edgewire forward|stdio`, the customer-facing
// reference client for EdgeWire device targets.
func (e *env) edgewireCmd(ctx context.Context, args []string) error {
	const usage = "usage: admrl edgewire forward [flags] <device> <target> <listen-addr>\n" +
		"       admrl edgewire stdio [flags] <device> <target>\n" +
		"       admrl edgewire token [--ttl 1h] [--device id]... [--target id]...   |   token revoke <id>"
	if len(args) > 0 && args[0] == "token" {
		return e.edgewireToken(ctx, args[1:])
	}
	if len(args) == 0 || (args[0] != "forward" && args[0] != "stdio") {
		return usageErr("%s", usage)
	}
	mode, rest := args[0], args[1:]
	var f edgewireFlags
	fs := e.flags("edgewire "+mode, &f.df)
	fs.BoolVar(&f.verbose, "v", false, "log transport details to stderr")
	fs.BoolVar(&f.verbose, "debug", false, "alias for -v")
	fs.BoolVar(&f.relay, "relay", false, "skip the direct path and relay through the mesh (best effort)")
	fs.BoolVar(&f.direct, "direct", false, "fail rather than relay")
	fs.StringVar(&f.natsURL, "nats", "", "mesh URL override (debugging)")
	fs.StringVar(&f.preset, "preset", "", "transport preset: default, low-latency or bulk")
	fs.StringVar(&f.prio, "priority", "normal", "stream priority: low, normal, high or critical")
	pos, err := parseArgs(fs, rest)
	if err != nil {
		return err
	}
	prio, err := parsePriority(f.prio)
	if err != nil {
		return err
	}
	want := 2
	if mode == "forward" {
		want = 3
	}
	if len(pos) != want {
		return usageErr("%s", usage)
	}
	if f.relay && f.direct {
		return usageErr("--relay and --direct are mutually exclusive")
	}
	if mode == "forward" {
		return e.runEdgeWire(ctx, &f, pos[0], pos[1], func(ctx context.Context, c *edgew.Conn) error {
			lns, err := listenLocal(ctx, prioSession{c.Session, prio}, pos[2], pos[1])
			if err != nil {
				return err
			}
			defer func() {
				for _, ln := range lns {
					ln.Close()
				}
			}()
			addrs := make([]string, len(lns))
			for i, ln := range lns {
				addrs[i] = ln.Addr().String()
			}
			start := time.Now()
			stop, hinted := e.watchStatus(func() {
				fmt.Fprintf(e.stderr, "admrl: %s\n", edgew.PathStatus(c.Session.Path(), time.Since(start)))
			})
			defer stop()
			hint := ""
			if hinted {
				hint = " (press Enter for path status)"
			}
			fmt.Fprintf(e.stderr, "admrl: forwarding %s -> %s on %s%s\n", strings.Join(addrs, ", "), pos[1], pos[0], hint)
			select {
			case <-ctx.Done():
				return nil
			case <-c.Done():
				return errors.New("the session ended")
			}
		})
	}
	return e.runEdgeWire(ctx, &f, pos[0], pos[1], func(ctx context.Context, c *edgew.Conn) error {
		return forward.Stdio(ctx, prioSession{c.Session, prio}, pos[1], e.stdin, e.stdout)
	})
}

// watchStatus runs status on every Enter typed at a terminal stdin and on
// SIGINFO (Ctrl-T on BSD/macOS) until stop is called. Forward mode only: stdio
// uses stdin as its data stream. hinted reports whether Enter is being read.
func (e *env) watchStatus(status func()) (stop func(), hinted bool) {
	trig := make(chan struct{}, 1)
	ping := func() {
		select {
		case trig <- struct{}{}:
		default:
		}
	}
	if hinted = isTerminal(e.stdin); hinted {
		go func() { // may outlive the command, blocked in Read, until the process exits
			for sc := bufio.NewScanner(e.stdin); sc.Scan(); {
				ping()
			}
		}()
	}
	stopInfo := notifyInfo(ping)
	done, exited := make(chan struct{}), make(chan struct{})
	go func() { defer close(exited); serveStatus(done, trig, status) }()
	return func() { stopInfo(); close(done); <-exited }, hinted
}

// serveStatus calls print for each trigger until done closes.
func serveStatus(done <-chan struct{}, trig <-chan struct{}, print func()) {
	for {
		select {
		case <-done:
			return
		case <-trig:
			select {
			case <-done:
				return
			default:
				print()
			}
		}
	}
}

// listenLocal forwards addr to target. A loopback host owns both 127.0.0.1 and
// [::1] on its port: another program on either would otherwise take the
// connections of a client that resolves localhost to the other family.
func listenLocal(ctx context.Context, s session.Session, addr, target string) ([]net.Listener, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || !(host == "localhost" || net.ParseIP(host).IsLoopback()) {
		ln, err := forward.Listen(ctx, s, addr, target)
		if err != nil {
			return nil, err
		}
		return []net.Listener{ln}, nil
	}
	if port != "0" {
		for _, h := range []string{"127.0.0.1", "::1"} {
			if c, err := net.DialTimeout("tcp", net.JoinHostPort(h, port), 200*time.Millisecond); err == nil {
				c.Close()
				return nil, fmt.Errorf("127.0.0.1:%[1]s / [::1]:%[1]s is already in use by another program; choose another local port", port)
			}
		}
	}
	var lns []net.Listener
	for _, h := range []string{"127.0.0.1", "::1"} {
		ln, err := forward.Listen(ctx, s, net.JoinHostPort(h, port), target)
		if err != nil {
			if errors.Is(err, syscall.EADDRNOTAVAIL) || errors.Is(err, syscall.EAFNOSUPPORT) {
				continue
			}
			for _, l := range lns {
				l.Close()
			}
			return nil, err
		}
		if lns == nil {
			_, port, _ = net.SplitHostPort(ln.Addr().String()) // port 0: reuse the first pick
		}
		lns = append(lns, ln)
	}
	return lns, nil
}

// runEdgeWire opens a session for target and runs fn on it.
func (e *env) runEdgeWire(ctx context.Context, f *edgewireFlags, deviceArg, target string, fn func(context.Context, *edgew.Conn) error) error {
	e.noLogin = f.df.noLogin
	if d := os.Getenv("ADMRL_DEBUG"); d == "1" || d == "true" {
		f.verbose = true
	}
	logger := log.New(e.stderr, "admrl: ", 0)
	mode := sshproxy.Auto
	if f.relay {
		mode = sshproxy.RelayOnly
	} else if f.direct {
		mode = sshproxy.DirectOnly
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
		issue := func(ctx context.Context, device string, k api.SessionKeys) (*api.SSHSession, error) {
			return src.Session(ctx, device, []string{target}, f.preset, k)
		}
		s, err := sshproxy.OpenWith(ctx, issue, sshproxy.Options{
			DeviceID: id, Mode: mode, NATSURL: f.natsURL, Log: logger, Debug: f.verbose,
			Name: "edgewire", Standard: true, Renew: src.Renew, End: src.End,
		})
		if api.IsStatus(err, 401) {
			err = &reloginError{err: err, token: c.Token, base: c.BaseURL}
		}
		return s, err
	}
	s, err := attempt()
	var rl *reloginError
	if errors.As(err, &rl) && e.autoLoginOK() {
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
	c, err := s.EdgeWire(ctx)
	if err != nil {
		return err
	}
	defer c.Stop()
	return fn(ctx, c)
}
