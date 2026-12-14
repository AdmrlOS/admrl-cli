package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/AdmrlOS/edgewire"
	"github.com/qdynamicsco/admrl-cli/pkg/api"
	"github.com/qdynamicsco/admrl-cli/pkg/ewtrust"
	"github.com/spf13/pflag"
)

type edgewireFlags struct {
	df                                                        docFlags
	verbose, relay, direct, publicKeys, noWait                bool
	preset, liveness, prio, cc                                string
	rate                                                      int
	keepalive, disconnectedMin, disconnectedMax, restartGrace time.Duration
}

func parsePriority(s string) (edgewire.Priority, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "low":
		return edgewire.Low, nil
	case "", "normal":
		return edgewire.Normal, nil
	case "high":
		return edgewire.High, nil
	}
	return 0, usageErr("invalid --priority %q (want low, normal or high)", s)
}

func (f *edgewireFlags) options() (edgewire.Options, error) {
	p, err := parsePriority(f.prio)
	if err != nil {
		return edgewire.Options{}, err
	}
	o := edgewire.Options{Priority: p, CongestionControl: f.cc, LocalRateMbps: f.rate}
	if f.relay && f.direct {
		return o, usageErr("--relay and --direct are mutually exclusive")
	}
	if f.relay {
		o.PathPolicy = edgewire.RelayOnly
	}
	if f.direct {
		o.PathPolicy = edgewire.DirectOnly
	}
	if f.cc != "" && f.cc != "bbr" && f.cc != "cubic" {
		return o, usageErr("invalid --cc %q (want bbr or cubic)", f.cc)
	}
	if f.rate < 0 {
		return o, usageErr("invalid --rate (want non-negative Mbps)")
	}
	// Legacy presets are no-ops: adaptive windows belong to the SDK.
	switch f.preset {
	case "", "default", "low-latency", "bulk", "fast", "economy":
	default:
		return o, usageErr("invalid --preset %q", f.preset)
	}
	liveness := f.liveness
	if liveness == "" && f.preset == "economy" {
		liveness = "economy"
	}
	switch liveness {
	case "", "fast":
		o.Liveness = edgewire.Fast
	case "economy":
		o.Liveness = edgewire.Economy
	default:
		return o, usageErr("invalid --liveness %q (want fast or economy)", f.liveness)
	}
	if f.keepalive != 0 || f.disconnectedMin != 0 || f.disconnectedMax != 0 || f.restartGrace != 0 {
		if liveness != "" {
			return o, usageErr("custom liveness bounds cannot be combined with --liveness or a liveness preset")
		}
		bounds := edgewire.LivenessBounds{ICEKeepaliveMs: 500, ICEDisconnectedMinMs: 1500, ICEDisconnectedMaxMs: 4000, RestartGraceMs: 250}
		for _, item := range []struct {
			d   time.Duration
			dst *uint32
		}{{f.keepalive, &bounds.ICEKeepaliveMs}, {f.disconnectedMin, &bounds.ICEDisconnectedMinMs}, {f.disconnectedMax, &bounds.ICEDisconnectedMaxMs}, {f.restartGrace, &bounds.RestartGraceMs}} {
			if item.d != 0 {
				if item.d < time.Millisecond || item.d > time.Minute || item.d%time.Millisecond != 0 {
					return o, usageErr("liveness bounds must be whole milliseconds in 1ms..1m")
				}
				*item.dst = uint32(item.d / time.Millisecond)
			}
		}
		if err := bounds.Check(time.Minute); err != nil {
			return o, usageErr("invalid custom liveness bounds: %v", err)
		}
		o.CustomLiveness = bounds
	}
	return o, nil
}

func (f *edgewireFlags) bind(fs *pflag.FlagSet) {
	f.df.bind(fs, flagsDoc)
	fs.BoolVar(&f.publicKeys, "public-keys", false, "display authenticated public identity keys (never private keys)")
	fs.BoolVarP(&f.verbose, "verbose", "v", false, "log SDK transport details to stderr")
	fs.BoolVar(&f.verbose, "debug", false, "alias for -v")
	fs.BoolVar(&f.relay, "relay", false, "use TURN relay paths only (not the rescue mesh)")
	fs.BoolVar(&f.direct, "direct", false, "use direct paths only")
	fs.StringVar(&f.preset, "preset", "", "liveness bundle: fast or economy; legacy default, low-latency and bulk remain adaptive")
	fs.StringVar(&f.liveness, "liveness", "", "liveness: fast or economy")
	fs.DurationVar(&f.keepalive, "ice-keepalive", 0, "custom ICE keepalive (whole milliseconds)")
	fs.DurationVar(&f.disconnectedMin, "ice-disconnected-min", 0, "custom minimum ICE disconnect timeout")
	fs.DurationVar(&f.disconnectedMax, "ice-disconnected-max", 0, "custom maximum ICE disconnect timeout (equal min/max pins it)")
	fs.DurationVar(&f.restartGrace, "restart-grace", 0, "custom ICE restart grace")
	fs.StringVar(&f.prio, "priority", "normal", "priority: low, normal or high")
	fs.StringVar(&f.cc, "cc", "bbr", "congestion controller: bbr or cubic")
	fs.IntVar(&f.rate, "rate", 0, "local egress rate cap in Mbps (0 = signed limit)")
	fs.BoolVar(&f.noWait, "no-wait", false, noWaitHelp)
}

// edgewireCmd runs `admrl edgewire ...` through the command tree.
func (e *Env) edgewireCmd(ctx context.Context, args []string) error {
	return e.execute(ctx, append([]string{"edgewire"}, args...))
}

// edgewireOpen implements `edgewire forward` (mode "forward", with a listen
// address) and `edgewire stdio` (mode "stdio").
func (e *Env) edgewireOpen(ctx context.Context, mode string, f *edgewireFlags, pos []string) error {
	o, err := f.options()
	if err != nil {
		return err
	}
	e.noLogin = f.df.noLogin
	c, err := e.execAPIClient(ctx, &f.df, pos[0])
	if err != nil {
		return err
	}
	id, err := resolve(ctx, c, "devices", strings.TrimSuffix(pos[0], ".admrl"))
	if err != nil {
		return err
	}
	roots, err := ewtrust.JSON()
	if err != nil {
		return err
	}
	// A held open is waited for below the SDK (session_held.go); the
	// transport bounds each request as the client's timeout did.
	hold := &heldSDK{e: e, c: c, ctx: ctx, base: cmpTransport(c.HTTP), noWait: f.noWait, token: func(ctx context.Context) (string, func(), error) {
		t, tid, _, err := c.ExchangeEdgeWireToken(ctx, api.EdgeWireScope{Devices: []string{id}, TTLSeconds: 900})
		return t, func() {
			rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
			_ = c.RevokeEdgeWireToken(rctx, tid)
			cancel()
		}, err
	}}
	hc := *c.HTTP
	hc.Transport, hc.Timeout = hold, 0
	sdk := edgewire.NewClient(edgewire.ClientOptions{TrustJSON: roots, HTTPClient: &hc})
	defer sdk.Close()
	o.DeviceID, o.OrgID, o.Service = id, e.orgID(c.OrgID), pos[1]
	o.Credential, o.APIURL, o.Client = c.Token, c.BaseURL, sdk
	level := slog.LevelWarn
	if f.verbose || os.Getenv("ADMRL_DEBUG") == "1" || os.Getenv("ADMRL_DEBUG") == "true" {
		level = slog.LevelDebug
	}
	o.Logger = slog.New(sdkLog{Handler: slog.NewTextHandler(e.stderr, &slog.HandlerOptions{Level: level}), e: e, verbose: level == slog.LevelDebug})
	remote, err := edgewire.Open(ctx, o)
	if herr := hold.take(); herr != nil && err != nil {
		return herr
	}
	switch {
	case err != nil && (mode == "stdio" || !targetDown(err)):
		return sdkOpenError(err, o.Service)
	case err != nil:
		// The session is up; only the device-side target refused this
		// stream. A forward keeps listening: every local connection opens
		// its own stream and reports its own failure.
		fmt.Fprintf(e.stderr, e.name()+": %v; forwarding anyway, each connection reports its failure\n", sdkOpenError(err, o.Service))
	default:
		defer remote.Close()
		if level == slog.LevelDebug || f.publicKeys {
			writeSDKIdentity(e.stderr, remote.Identity(), f.publicKeys)
		}
	}
	if mode == "stdio" {
		return sdkError(pipeSDK(ctx, remote, e.stdin, e.stdout))
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	if remote != nil {
		start := time.Now()
		stop, _ := e.watchStatus(func() { fmt.Fprintf(e.stderr, e.name()+": %s\n", pathStatus(remote.Path(), time.Since(start))) })
		defer stop()
		pathDone := make(chan struct{})
		go func() { defer close(pathDone); e.watchSDKPath(runCtx, remote) }()
		defer func() { cancel(); <-pathDone }()
		if remote.MaxMessageSize() > 0 {
			return e.forwardUDP(runCtx, pos[2], o)
		}
	}
	// Keep eager errors and the bound TCP endpoint display.
	lns, err := listenLocal(pos[2])
	if err != nil {
		return err
	}
	defer closeListeners(lns)
	addrs := make([]string, len(lns))
	for i, l := range lns {
		addrs[i] = l.Addr().String()
	}
	fmt.Fprintf(e.stderr, e.name()+": forwarding %s -> %s on %s (Enter / Ctrl-T for path status)\n", strings.Join(addrs, ", "), o.Service, o.DeviceID)
	stopListeners := context.AfterFunc(runCtx, func() { closeListeners(lns) })
	defer stopListeners()
	var wg sync.WaitGroup
	defer func() { cancel(); closeListeners(lns); wg.Wait() }()
	errs := make(chan error, len(lns))
	for _, ln := range lns {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				local, err := ln.Accept()
				if err != nil {
					errs <- err
					return
				}
				wg.Add(1)
				go func() {
					defer wg.Done()
					defer local.Close()
					end := context.AfterFunc(runCtx, func() { local.Close() })
					defer end()
					r, err := edgewire.Open(runCtx, o)
					if herr := hold.take(); herr != nil && err != nil {
						err = herr
					}
					if err != nil {
						fmt.Fprintf(e.stderr, e.name()+": open service: %v\n", sdkOpenError(err, o.Service))
						return
					}
					defer r.Close()
					if err = pipeSDK(runCtx, r, local, local); err != nil && runCtx.Err() == nil {
						fmt.Fprintf(e.stderr, e.name()+": forward: %v\n", sdkError(err))
					}
				}()
			}
		}()
	}
	select {
	case <-runCtx.Done():
		closeListeners(lns)
		return nil
	case err := <-errs:
		cancel()
		closeListeners(lns)
		if ctx.Err() != nil {
			return nil
		}
		return err
	}
}

func pipeSDK(ctx context.Context, r *edgewire.Conn, in io.Reader, out io.Writer) error {
	stop := context.AfterFunc(ctx, func() {
		r.Close()
		if c, ok := in.(io.Closer); ok {
			c.Close()
		}
	})
	defer stop()
	sent := make(chan error, 1)
	var closing atomic.Bool
	go func() {
		_, err := io.Copy(r, in)
		if err == nil {
			_ = r.CloseWrite()
		}
		if closing.Load() {
			// The receive side finished and closed both ends: this error is
			// the close itself, not a failure.
			err = nil
		}
		sent <- err
	}()
	_, err := io.Copy(out, r)
	closing.Store(true)
	_ = r.Close()
	if c, ok := in.(io.Closer); ok {
		c.Close()
	}
	sendErr := <-sent
	if ctx.Err() != nil {
		return nil
	}
	if err != nil {
		return err
	}
	return sendErr
}

func closeListeners(ls []net.Listener) {
	for _, l := range ls {
		_ = l.Close()
	}
}
func listenLocal(addr string) ([]net.Listener, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	hosts := []string{host}
	if host == "localhost" || net.ParseIP(host).IsLoopback() {
		hosts = []string{"127.0.0.1", "::1"}
	}
	var ls []net.Listener
	for _, h := range hosts {
		network := "tcp"
		if len(hosts) == 2 {
			network = "tcp4"
			if h == "::1" {
				network = "tcp6"
			}
		}
		l, err := net.Listen(network, net.JoinHostPort(h, port))
		if err != nil {
			closeListeners(ls)
			if errors.Is(err, syscall.EADDRINUSE) {
				return nil, fmt.Errorf("%s is already in use by another program; choose another local port", addr)
			}
			return nil, err
		}
		ls = append(ls, l)
		_, port, _ = net.SplitHostPort(l.Addr().String())
	}
	return ls, nil
}

func formatPath(i edgewire.PathInfo) string {
	if i.Local != "" && i.Remote != "" {
		return fmt.Sprintf("[mesh] %s path %s (%s) -> %s (%s)", i.Kind, i.Local, i.LocalType, i.Remote, i.RemoteType)
	}
	return fmt.Sprintf("[mesh] %s path", i.Kind)
}
func pathStatus(i edgewire.PathInfo, up time.Duration) string {
	s := formatPath(i) + ", up " + up.Round(time.Second).String()
	if i.RTT > 0 {
		s += ", rtt " + i.RTT.Round(time.Millisecond).String()
	}
	return s
}
func (e *Env) watchSDKPath(ctx context.Context, c *edgewire.Conn) {
	prev := c.Path()
	prev.RTT = 0
	fmt.Fprintf(e.stderr, e.name()+": %s\n", formatPath(prev))
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			p := c.Path()
			p.RTT = 0
			if p != prev {
				fmt.Fprintf(e.stderr, e.name()+": [mesh] path recovered: %s\n", formatPath(p))
				prev = p
			}
		}
	}
}

func (e *Env) watchStatus(status func()) (stop func(), hinted bool) {
	trig := make(chan struct{}, 1)
	ping := func() {
		select {
		case trig <- struct{}{}:
		default:
		}
	}
	if hinted = isTerminal(e.stdin); hinted {
		go func() {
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
