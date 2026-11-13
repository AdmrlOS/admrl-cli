package path

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/signal"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/transportcfg"
	"github.com/pion/ice/v4"
	"github.com/pion/stun/v4"
	"github.com/pion/transport/v5"
)

// Timing of the ICE agent (spec/paths.md section 7).
const (
	// GatherWait bounds how long the device waits for gathering before it
	// answers ew.open.
	GatherWait = 2 * time.Second
	// CheckInterval and checkWindow: connectivity checks during a restarted
	// generation run every CheckInterval for at least checkWindow, through a
	// dead path, before the generation is given up (spec/paths.md section
	// 6.2 rule 4).
	CheckInterval = 50 * time.Millisecond
	checkWindow   = 3 * time.Second
)

// ICEConfig configures one ICE path.
type ICEConfig struct {
	Servers     []transportcfg.ICEServer
	AllowRelay  bool // grant.paths.relay: without it TURN servers are ignored
	Controlling bool
	// RelayOnly gathers only relay candidates and refuses the peer's host and
	// server-reflexive candidates (client path policy "relay only",
	// spec/paths.md section 3).
	LocalICE  *signal.ICEInfo // optional pre-POST credentials, generated locally
	RelayOnly bool
	// DirectOnly refuses peer relay candidates as well as local TURN gathering.
	DirectOnly bool
	// Liveness is the grant's liveness profile (spec/paths.md section 7.1):
	// keepalive interval, silence that fires trigger T2 and the restart grace.
	// The zero value means LivenessEconomy.
	Liveness transportcfg.Liveness
	// InterfaceFilter returns true to keep an interface; nil uses
	// DefaultInterfaceFilter.
	InterfaceFilter func(name string) bool
	// IncludeLoopback gathers loopback host candidates (tests, same-host demos).
	IncludeLoopback bool
	// Net replaces the host network stack (tests drive a virtual network
	// through it); nil uses the real one with interfaces re-read on every
	// gather.
	Net transport.Net
	// NetChange, if set, replaces the built-in interface poll as the source of
	// trigger T1 (an OS notification source, or a test). A value means "the
	// host's addresses may have changed".
	NetChange <-chan struct{}
	// OnNetChange, if set, runs when trigger T1 fires, so the owner can drop
	// and re-establish the signalling connection at once (spec/paths.md
	// section 5). It runs on its own goroutine.
	OnNetChange func()
	// AllowPrivatePeers accepts remote candidates in RFC 1918, ULA and
	// CGNAT ranges. Without it they are accepted only when this side itself
	// gathered a private host candidate (a LAN or overlay peer is expected),
	// so a public-only device never probes the internal network on the word
	// of a signalling frame. Loopback is accepted only with IncludeLoopback.
	// Link-local, multicast and unspecified addresses are always refused.
	AllowPrivatePeers bool
	// RemoteAddrFilter, if set, is applied to every remote candidate address
	// in addition to the built-in policy; return false to refuse it. nil
	// means the built-in policy only.
	RemoteAddrFilter func(net.IP) bool
	// NoDirectUpgrade switches off the controlling agent's direct-path upgrade
	// probing (spec/paths.md section 3.1). It models an endpoint without it;
	// production callers leave it false.
	NoDirectUpgrade bool
	Logger          *slog.Logger
}

// DefaultInterfaceFilter excludes container, overlay and VPN interfaces.
func DefaultInterfaceFilter(name string) bool {
	for _, p := range []string{"docker", "veth", "br-", "cni", "flannel", "wg", "tailscale"} {
		if strings.HasPrefix(name, p) {
			return false
		}
	}
	return true
}

// ICEPath is a PathConn over a pion ICE agent. It also owns the signalling
// pump (candidates, restarts) and the failover machinery (triggers, restart,
// resend) because both ends need the identical logic.
type ICEPath struct {
	sockets      *socketNet
	packets      chan directPacket
	directActive atomic.Bool
	directTarget atomic.Pointer[socketTarget]
	restartOut   atomic.Pointer[restartDelivery] // successful restart delivery or its bounded deadline
	readChanged  chan struct{}
	cfg          ICEConfig
	agent        *ice.Agent
	conn         *ice.Conn
	log          *slog.Logger
	live         transportcfg.Liveness
	silence      atomic.Int64

	mu             sync.Mutex // guards the generation state below and p.conn, p.rd, p.sig
	gen            atomic.Uint32
	g              genState
	sig            signal.Signaler
	cancel         context.CancelFunc
	firstValidPair time.Time // first observed valid pair in this generation (mu)
	remoteCnt      int       // remote candidates accepted this generation

	connected chan struct{}
	connOnce  sync.Once
	closed    chan struct{}
	closeOnce sync.Once
	stopOnce  sync.Once   // ICE teardown must not block packet-path handover
	stopped   atomic.Bool // set before this package closes the agent itself
	events    chan Event
	info      atomic.Value // Info
	rd        time.Time

	// state is the pion connection state; selLocal is the selected pair's
	// local candidate, used by trigger T1 to find the pair's base address.
	state     atomic.Int32
	selMu     sync.Mutex
	selLocal  ice.Candidate
	netDown   bool         // selected base observed missing (selMu)
	netRetry  bool         // base returned; regather once current generation is answered (selMu)
	selAddrs  []netip.Addr // host addresses when the pair was selected
	baseSig   string       // interface address set when the path was created (trigger T1 baseline)
	restarts  atomic.Int32
	lastRx    atomic.Int64 // unix nano of the last packet read from the agent
	remoteAcc []time.Time  // accepted remote restarts in the last 30 s (mu)
	now       func() time.Time
	turnAddrs map[netip.Addr]struct{}
	recOnce   sync.Once
	wake      chan struct{} // nudges the recovery loop

	// Direct-path upgrade (upgrade.go).
	upFirst, upHold, upMax time.Duration
	upProbes               atomic.Int64
	upNudge                chan struct{}
	lastPair               string // generation and endpoints of the last EventPathChanged (selMu)
	lastClass              int    // pair class of lastPair (selMu)
	// legacyPairEvents (tests) reproduces the event behaviour of an endpoint
	// built before the upgrade: every selection callback is a path change.
	legacyPairEvents bool
}

// Limits on what a peer can make us do through signalling.
const (
	// RemoteRestartInterval is the minimum gap between restarts the peer
	// starts (spec/paths.md section 4.1 rule 3); the lowest safe value was
	// not determined, 1 s is the value used in all measured runs.
	RemoteRestartInterval = time.Second
	// remoteRestartsPer30s is the SHOULD ceiling on accepted remote restarts.
	remoteRestartsPer30s = 5
	maxRemoteCands       = 32  // per generation
	maxCandLen           = 512 // bytes of a candidate line
	maxCredLen           = 256 // bytes of ufrag or pwd
)

// NewICE creates the agent and starts gathering. Candidates are trickled once
// Start is called.
func NewICE(cfg ICEConfig) (*ICEPath, error) {
	lg := cfg.Logger
	if lg == nil {
		lg = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	p := &ICEPath{cfg: cfg, log: lg, connected: make(chan struct{}), closed: make(chan struct{}), events: make(chan Event, 32), now: time.Now, wake: make(chan struct{}, 1),
		upFirst: upgradeFirst, upHold: upgradeHold, upMax: upgradeMax, upNudge: make(chan struct{}, 1)}
	p.packets = make(chan directPacket, 256)
	p.readChanged = make(chan struct{})
	p.info.Store(Info{Kind: Direct})
	p.baseSig = addrSignatureWithLoopback(cfg.Net, p.filter(), cfg.IncludeLoopback)

	var urls []*stun.URI
	types := []ice.CandidateType{ice.CandidateTypeHost, ice.CandidateTypeServerReflexive}
	for _, s := range cfg.Servers {
		for _, raw := range s.URLs {
			u, err := stun.ParseURI(raw)
			if err != nil {
				return nil, fmt.Errorf("path: ice url %q: %w", raw, err)
			}
			if u.Scheme == stun.SchemeTypeTURN || u.Scheme == stun.SchemeTypeTURNS {
				p.addTURNAddrs(u.Host)
				if !cfg.AllowRelay {
					continue
				}
				u.Username, u.Password = s.Username, s.Credential
			}
			urls = append(urls, u)
		}
	}
	if cfg.AllowRelay {
		types = append(types, ice.CandidateTypeRelay)
	}
	if cfg.RelayOnly {
		types = []ice.CandidateType{ice.CandidateTypeRelay}
	}
	filter := p.filter()
	live := cfg.Liveness
	if live == (transportcfg.Liveness{}) {
		live = transportcfg.LivenessEconomy
	}
	p.live = live
	p.silence.Store(int64(live.Disconnected()))
	dt, ka := live.Disconnected(), live.Keepalive()
	var ft time.Duration // zero: pion never enters Failed (spec/paths.md section 2)
	opts := []ice.AgentOption{
		ice.WithUrls(urls),
		ice.WithNetworkTypes([]ice.NetworkType{ice.NetworkTypeUDP4, ice.NetworkTypeUDP6}),
		ice.WithCandidateTypes(types),
		ice.WithDisconnectedTimeout(dt),
		ice.WithFailedTimeout(ft),
		ice.WithKeepaliveInterval(ka),
		ice.WithInterfaceFilter(filter),
		ice.WithIPFilter(func(ip net.IP) bool { return !ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast() }),
		// Checking faster must not make pairs give up faster: pion fails a
		// pair after 7 requests (350 ms at 50 ms), so a path that comes back
		// a second later would need yet another restart. Keep probing 3 s.
		ice.WithCheckInterval(CheckInterval),
		ice.WithMaxBindingRequests(uint16(checkWindow / CheckInterval)),
	}
	if cfg.LocalICE != nil {
		opts = append(opts, ice.WithLocalCredentials(cfg.LocalICE.Ufrag, cfg.LocalICE.Pwd))
	}
	if cfg.RelayOnly {
		// Pion holds a relay pair back for 2 s so a direct pair can win the
		// nomination. A relay-only client gathers no direct candidate and
		// refuses the peer's, so there is nothing to wait for.
		opts = append(opts, ice.WithRelayAcceptanceMinWait(0))
	}
	if cfg.IncludeLoopback {
		opts = append(opts, ice.WithIncludeLoopback())
	}
	if p.upgradeEnabled() {
		// Lets upgradeLoop send renomination requests (spec/paths.md 3.1).
		// Initial nomination is unchanged: regular nomination never carries
		// the attribute, and pion's automatic renomination stays off.
		opts = append(opts, ice.WithRenomination(ice.DefaultNominationValueGenerator()))
	}
	if cfg.Net != nil {
		opts = append(opts, ice.WithNet(cfg.Net))
	} else {
		fn, err := newFreshNet()
		if err != nil {
			return nil, err
		}
		p.sockets = &socketNet{Net: fn, p: p, sockets: make(map[string]*iceSocket)}
		opts = append(opts, ice.WithNet(p.sockets))
	}
	a, err := ice.NewAgentWithOptions(opts...)
	if err != nil {
		return nil, err
	}
	p.agent = a
	if err := a.OnConnectionStateChange(p.onState); err != nil {
		_ = a.Close()
		return nil, err
	}
	if err := a.OnSelectedCandidatePairChange(p.onPair); err != nil {
		_ = a.Close()
		return nil, err
	}
	return p, nil
}

// addTURNAddrs resolves a TURN server host once, so onPair can recognise a
// peer that is reachable only through the relay (see onPair).
func (p *ICEPath) addTURNAddrs(host string) {
	if p.turnAddrs == nil {
		p.turnAddrs = map[netip.Addr]struct{}{}
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		p.turnAddrs[ip.Unmap()] = struct{}{}
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		p.log.Warn("cannot resolve turn server; relay detection for it is by candidate type only", "host", host, "err", err)
		return
	}
	for _, ip := range ips {
		p.turnAddrs[ip.Unmap()] = struct{}{}
	}
}

func (p *ICEPath) onState(s ice.ConnectionState) {
	p.log.Debug("ice state", "state", s.String())
	p.state.Store(int32(s))
	switch s {
	case ice.ConnectionStateConnected:
		p.connOnce.Do(func() { close(p.connected) })
		p.recOnce.Do(p.startLoops)
		p.kick()
	case ice.ConnectionStateDisconnected:
		// Not torn down: ICE often recovers, and QUIC survives a short gap.
		// The recovery loop applies trigger T2 once the restart grace has
		// passed (spec/paths.md section 6.1).
		emit(p.events, Event{Type: EventDegraded, Info: p.Path(), Reason: "ice disconnected", Generation: p.gen.Load()})
		p.kick()
	case ice.ConnectionStateFailed:
		emit(p.events, Event{Type: EventDegraded, Info: p.Path(), Reason: "ice failed"})
	case ice.ConnectionStateClosed:
		if p.stopped.Load() || !p.wasConnected() {
			return
		}
		emit(p.events, Event{Type: EventDegraded, Info: p.Path(), Reason: "ice agent closed"})
	}
}

func (p *ICEPath) filter() func(string) bool {
	if p.cfg.InterfaceFilter != nil {
		return p.cfg.InterfaceFilter
	}
	return DefaultInterfaceFilter
}

// Connected reports whether the agent is currently in the Connected (or
// Completed) state: false before the first connection and again once it
// reports Disconnected, Failed or Closed.
func (p *ICEPath) Connected() bool {
	switch ice.ConnectionState(p.state.Load()) {
	case ice.ConnectionStateConnected, ice.ConnectionStateCompleted:
		return true
	}
	return false
}

func (p *ICEPath) wasConnected() bool {
	select {
	case <-p.connected:
		return true
	default:
		return false
	}
}

func (p *ICEPath) onPair(l, r ice.Candidate) {
	p.observeCurrentValidPairs()
	gen := p.gen.Load()
	key := strconv.FormatUint(uint64(gen), 10) + "|" + l.String() + "|" + r.String()
	p.selMu.Lock()
	prev, prevClass := p.lastPair, p.lastClass
	p.lastPair, p.lastClass = key, p.pairClass(l, r)
	p.selMu.Unlock()
	// A renomination that confirms the pair already in use (spec/paths.md
	// section 3.1) re-runs pion's selection callback; it is not a change.
	if key == prev && !p.legacyPairEvents {
		return
	}
	info := p.storePair(l, r)
	reason := ""
	if !p.legacyPairEvents && prev != "" && strings.HasPrefix(prev, strconv.FormatUint(uint64(gen), 10)+"|") && p.pairClass(l, r) > prevClass {
		reason = ReasonDirectUpgrade
	}
	emit(p.events, Event{Type: EventPathChanged, Info: info, Reason: reason, Generation: gen})
	if info.Kind.Relayed() {
		emit(p.events, Event{Type: EventDegraded, Info: info, Reason: "relayed path: " + info.Kind.String(), Generation: gen})
	}
}

// startLoops starts the per-path background loops once data can flow.
func (p *ICEPath) startLoops() {
	go p.recoverLoop()
	go p.netLoop()
	go p.upgradeLoop()
}

// forgetPair makes the next selection callback report a path change even for
// the same pair (after silence or an agent restart within a generation).
func (p *ICEPath) forgetPair() {
	p.selMu.Lock()
	p.lastPair = ""
	p.selMu.Unlock()
}

// storePair classifies the selected pair and records it (Path, trigger T1's
// base address). Wait calls it too, so a caller that judges the pair right
// after Wait (direct-only policy) never sees the pre-selection default.
func (p *ICEPath) storePair(l, r ice.Candidate) Info {
	k := Direct
	if l.Type() == ice.CandidateTypeRelay || r.Type() == ice.CandidateTypeRelay || p.viaTURN(r) {
		k = RelayUDP
		if rc, ok := l.(*ice.CandidateRelay); ok {
			switch rc.RelayProtocol() {
			case "tcp", "tls", "dtls":
				k = RelayTLS
			}
		}
	}
	info := Info{Kind: k, LocalType: l.Type().String(), RemoteType: r.Type().String(),
		Local:  net.JoinHostPort(l.Address(), strconv.Itoa(l.Port())),
		Remote: net.JoinHostPort(r.Address(), strconv.Itoa(r.Port()))}
	p.info.Store(info)
	p.selMu.Lock()
	p.selLocal = l
	p.netDown, p.netRetry = false, false
	p.selAddrs = localAddrsWithLoopback(p.cfg.Net, p.filter(), p.cfg.IncludeLoopback)
	p.selMu.Unlock()
	if p.sockets != nil {
		s, a := p.lookupSocket()
		if s != nil && a != nil {
			p.directTarget.Store(&socketTarget{socket: s, remote: a})
		} else {
			p.directTarget.Store(nil)
		}
	}
	return info
}

// viaTURN reports a remote candidate that is really the peer's TURN
// allocation: the peer's relay candidate reaches us as a peer-reflexive (or
// server-reflexive) one from the TURN server's own address, because the peer
// need not signal it. Classifying it Direct would let a relayed path pass
// --direct checks and escape relay accounting.
func (p *ICEPath) viaTURN(r ice.Candidate) bool {
	if t := r.Type(); t != ice.CandidateTypePeerReflexive && t != ice.CandidateTypeServerReflexive {
		return false
	}
	ip, err := netip.ParseAddr(r.Address())
	if err != nil {
		return false
	}
	_, ok := p.turnAddrs[ip.Unmap()]
	return ok
}

// Local returns the local credentials and candidates gathered so far.
func (p *ICEPath) Local() (signal.ICEInfo, error) {
	u, pw, err := p.agent.GetLocalUserCredentials()
	if err != nil {
		return signal.ICEInfo{}, err
	}
	cs, err := p.agent.GetLocalCandidates()
	if err != nil {
		return signal.ICEInfo{}, err
	}
	info := signal.ICEInfo{Ufrag: u, Pwd: pw, Candidates: []string{}}
	for _, c := range cs {
		info.Candidates = append(info.Candidates, c.Marshal())
	}
	return info, nil
}

// Gather starts candidate gathering. Candidates are sent over the signaler
// as they appear (after Start) and are also readable through Local.
func (p *ICEPath) gather() error {
	return p.agent.GatherCandidates()
}

// WaitGathered returns when gathering completes or max elapses; the device
// uses it to build its ew.open reply.
func (p *ICEPath) WaitGathered(ctx context.Context, max time.Duration) {
	ctx, cancel := context.WithTimeout(ctx, max)
	defer cancel()
	done := make(chan struct{})
	var once sync.Once
	_ = p.agent.OnCandidate(func(c ice.Candidate) {
		if c == nil {
			once.Do(func() { close(done) })
		}
		p.onLocalCandidate(c)
	})
	if err := p.gather(); err != nil {
		return
	}
	select {
	case <-done:
	case <-ctx.Done():
	}
}

func (p *ICEPath) onLocalCandidate(c ice.Candidate) {
	p.mu.Lock()
	sig, gen := p.sig, p.gen.Load()
	out := p.restartOut.Load()
	p.mu.Unlock()
	if sig == nil {
		return // not started yet; Start replays Local candidates
	}
	if out != nil {
		select {
		case <-out.done:
			if !out.sent {
				return
			}
		default:
			select {
			case <-out.done:
				if !out.sent {
					return
				}
			case <-out.ctx.Done():
				// Completion cancels the send context too; if delivery won,
				// do not randomly discard a late candidate in this select.
				select {
				case <-out.done:
					if !out.sent {
						return
					}
				default:
					return // Local retains candidates for the ordered Resend.
				}
			case <-p.closed:
				return
			}
		}
	}
	f := signal.Frame{T: signal.TEOF, G: gen}
	if c != nil {
		f = signal.Frame{T: signal.TCand, G: gen, Cand: c.Marshal()}
	}
	_ = sig.Send(context.Background(), f)
}

// Start begins signalling: it announces local credentials and candidates,
// then pumps incoming frames until Close. remote is the peer's initial
// advertisement if already known (the client has the device's from the open
// reply); the device passes nil and learns the client's from the first
// restart frame.
func (p *ICEPath) Start(_ context.Context, sig signal.Signaler, remote *signal.ICEInfo) error {
	// The pump outlives the setup ctx; Close stops it.
	ctx, cancel := context.WithCancel(context.Background())
	p.mu.Lock()
	p.sig, p.cancel = sig, cancel
	p.mu.Unlock()
	// Make sure candidate callbacks are installed and gathering has started
	// (idempotent if WaitGathered already did it).
	if gs, _ := p.agent.GetGatheringState(); gs == ice.GatheringStateNew {
		_ = p.agent.OnCandidate(p.onLocalCandidate)
		if err := p.gather(); err != nil {
			cancel()
			return err
		}
	}
	local, err := p.Local()
	if err != nil {
		cancel()
		return err
	}
	p.mu.Lock()
	p.g = genState{ownUfrag: local.Ufrag, ownPwd: local.Pwd, selfStart: true, started: p.now()}
	p.mu.Unlock()
	if err := p.announce(ctx, local); err != nil {
		cancel()
		return err
	}
	if remote != nil {
		if len(remote.Ufrag) > maxCredLen || len(remote.Pwd) > maxCredLen {
			cancel()
			return errors.New("path: remote ice credentials too long")
		}
		if err := p.setRemote(remote.Ufrag, remote.Pwd); err != nil {
			cancel()
			return err
		}
		for _, c := range remote.Candidates {
			p.addCandidate(c)
		}
	}
	go p.pump(ctx)
	return nil
}

func (p *ICEPath) setRemote(ufrag, pwd string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.setRemoteLocked(ufrag, pwd)
}

// setRemoteLocked records the peer's credentials for the current generation
// (mu held). It is idempotent: the first credentials of a generation win.
func (p *ICEPath) setRemoteLocked(ufrag, pwd string) error {
	if p.g.peerSet {
		return nil
	}
	var err error
	if p.conn != nil {
		// Restart keeps the agent's check loop running; StartDial/StartAccept
		// would fail with ErrMultipleStart, so only the credentials change.
		err = p.agent.SetRemoteCredentials(ufrag, pwd)
	} else if p.cfg.Controlling {
		p.conn, err = p.agent.StartDial(ufrag, pwd)
	} else {
		p.conn, err = p.agent.StartAccept(ufrag, pwd)
	}
	if err == nil {
		p.g.peerSet, p.g.peerUfrag, p.g.peerPwd = true, ufrag, pwd
		p.g.peerAt = p.now()
	}
	return err
}

func (p *ICEPath) addCandidate(s string) {
	c, ok := p.acceptCandidate(s)
	if !ok {
		return
	}
	if err := p.agent.AddRemoteCandidate(c); err != nil {
		p.log.Debug("add remote candidate", "err", err)
	}
}

// acceptCandidate parses a remote candidate and applies the policy: bounded
// length and count per generation, a literal IP address (no name for pion to
// resolve on the peer's behalf), and an address class we are willing to send
// STUN checks to.
func (p *ICEPath) acceptCandidate(s string) (ice.Candidate, bool) {
	if len(s) > maxCandLen {
		p.log.Debug("remote candidate too long")
		return nil, false
	}
	c, err := ice.UnmarshalCandidate(s)
	if err != nil {
		p.log.Debug("bad remote candidate", "err", err)
		return nil, false
	}
	if p.cfg.DirectOnly && c.Type() == ice.CandidateTypeRelay {
		return nil, false
	}
	if p.cfg.RelayOnly && c.Type() != ice.CandidateTypeRelay {
		p.log.Debug("remote non-relay candidate refused (relay only)")
		return nil, false
	}
	ip, err := netip.ParseAddr(c.Address())
	if err != nil || c.Port() <= 0 || c.Port() > 65535 {
		p.log.Debug("remote candidate is not a literal ip:port")
		return nil, false
	}
	if !p.remoteIPAllowed(ip.Unmap()) {
		p.log.Debug("remote candidate address refused", "addr", ip)
		return nil, false
	}
	if f := p.cfg.RemoteAddrFilter; f != nil && !f(net.IP(ip.Unmap().AsSlice())) {
		p.log.Debug("remote candidate refused by RemoteAddrFilter", "addr", ip)
		return nil, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.remoteCnt >= maxRemoteCands {
		p.log.Debug("too many remote candidates this generation")
		return nil, false
	}
	p.remoteCnt++
	return c, true
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// remoteIPAllowed implements the address policy of ICEConfig.AllowPrivatePeers.
func (p *ICEPath) remoteIPAllowed(ip netip.Addr) bool {
	switch {
	case ip.IsUnspecified(), ip.IsMulticast(), ip.IsLinkLocalUnicast(), ip.IsLinkLocalMulticast():
		return false // includes 169.254.0.0/16 (cloud metadata)
	case ip.IsLoopback():
		return p.cfg.IncludeLoopback
	case ip.IsPrivate() || cgnat.Contains(ip):
		return p.cfg.AllowPrivatePeers || p.hasPrivateHost()
	}
	return true
}

// hasPrivateHost reports whether we gathered a private host candidate, i.e.
// this side is itself on a private network and private peers are expected.
func (p *ICEPath) hasPrivateHost() bool {
	cs, err := p.agent.GetLocalCandidates()
	if err == nil && privateHostIn(cs) {
		return true
	}
	// No candidates right now (mid-restart, or pion dropped them): the
	// host's own addresses say whether it is on a private network.
	for _, a := range localAddrs(p.cfg.Net, p.filter()) {
		if a.IsPrivate() || cgnat.Contains(a) {
			return true
		}
	}
	return false
}

func privateHostIn(cs []ice.Candidate) bool {
	for _, c := range cs {
		if c.Type() != ice.CandidateTypeHost {
			continue
		}
		if ip, err := netip.ParseAddr(c.Address()); err == nil {
			ip = ip.Unmap()
			if !ip.IsLoopback() && (ip.IsPrivate() || cgnat.Contains(ip)) {
				return true
			}
		}
	}
	return false
}

// frameOK bounds the size of signalling fields before any are used.
func frameOK(f signal.Frame) bool {
	return len(f.Cand) <= maxCandLen && len(f.Ufrag) <= maxCredLen && len(f.Pwd) <= maxCredLen
}

func (p *ICEPath) pump(ctx context.Context) {
	for {
		f, err := p.sig.Recv(ctx)
		if err != nil {
			return
		}
		if !frameOK(f) {
			p.log.Debug("oversize signalling frame dropped", "t", f.T)
			continue
		}
		switch f.T {
		case signal.TCand:
			if f.G == p.gen.Load() {
				p.addCandidate(f.Cand)
			}
		case signal.TRestart:
			p.onRemoteCreds(ctx, f)
		}
	}
}

// Wait blocks for nomination; recovery callers need the connected watcher.
func (p *ICEPath) Wait(ctx context.Context, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	select {
	case <-p.connected:
		if pair, err := p.agent.GetSelectedCandidatePair(); err == nil && pair != nil {
			p.storePair(pair.Local, pair.Remote)
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-p.closed:
		return net.ErrClosed
	}
}

// WaitValid returns as soon as data can flow, while regular nomination keeps
// selecting the preferred path in the background.
func (p *ICEPath) WaitValid(ctx context.Context, timeout time.Duration) error {
	t := time.NewTimer(timeout)
	defer t.Stop()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		if p.useValidPair() {
			return nil
		}
		select {
		case <-tick.C:
			continue
		case <-p.connected:
			p.selMu.Lock()
			have := p.selLocal != nil
			p.selMu.Unlock()
			if !have { // the pair callback may still be queued
				if pr, err := p.agent.GetSelectedCandidatePair(); err == nil && pr != nil {
					p.storePair(pr.Local, pr.Remote)
				}
			}
			return nil
		case <-t.C:
			return errors.New("path: ice connect timeout")
		case <-ctx.Done():
			return ctx.Err()
		case <-p.closed:
			return net.ErrClosed
		}
	}
}

func (p *ICEPath) ReadFrom(b []byte) (int, net.Addr, error) {
	// QUIC may start reading before the peer's credentials arrive (device
	// side), so wait for the conn instead of failing.
	var c *ice.Conn
	for {
		p.mu.Lock()
		c = p.conn
		rd := p.rd
		p.mu.Unlock()
		if c != nil {
			break
		}
		if !rd.IsZero() && time.Now().After(rd) {
			return 0, nil, os.ErrDeadlineExceeded
		}
		select {
		case <-p.closed:
			return 0, nil, net.ErrClosed
		case <-time.After(20 * time.Millisecond):
		}
	}
	n, err := c.Read(b)
	if err == nil {
		p.lastRx.Store(p.now().UnixNano())
	}
	if err != nil {
		select {
		case <-p.closed:
			return 0, nil, net.ErrClosed
		default:
		}
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return 0, nil, err
		}
		// The agent died underneath us (closed from outside, or torn
		// down after Failed). QUIC would treat a read error as fatal, so
		// park instead: the owner either swaps the path (which expires
		// our read deadline and retries on the new conn) or closes us.
		return 0, nil, p.parkUntilReplaced()
	}
	return n, virtualRemote, nil
}

// parkUntilReplaced blocks a reader whose agent is gone until Close or the
// read deadline, whichever comes first.
func (p *ICEPath) parkUntilReplaced() error {
	for {
		p.mu.Lock()
		rd := p.rd
		p.mu.Unlock()
		if !rd.IsZero() && time.Now().After(rd) {
			return os.ErrDeadlineExceeded
		}
		select {
		case <-p.closed:
			return net.ErrClosed
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func (p *ICEPath) WriteTo(b []byte, _ net.Addr) (int, error) {
	p.mu.Lock()
	c := p.conn
	p.mu.Unlock()
	if c == nil {
		return len(b), nil
	}
	n, err := c.Write(b)
	if err != nil {
		select {
		case <-p.closed:
			return n, err
		default:
		}
		// Mid-restart, or the agent died and the owner is about to swap
		// the path: drop like a lossy link instead of failing QUIC.
		return len(b), nil
	}
	return n, err
}

func (p *ICEPath) Close() error {
	p.closeOnce.Do(func() {
		p.stopped.Store(true)
		close(p.closed)
		p.mu.Lock()
		if p.cancel != nil {
			p.cancel()
		}
		p.mu.Unlock()
		// Pion joins gathering, including context-free TURN TCP dials. The
		// session is already closed; do not hold application completion hostage
		// to an unused candidate's OS connect timeout.
		go func() {
			// Join queued callbacks off their own goroutines, even if StopICE
			// already called Close. Ordinary Close does not join notifiers.
			_ = p.agent.GracefulClose()
			// The recovery loop also emits valid-pair events under mu.
			p.mu.Lock()
			close(p.events)
			p.mu.Unlock()
		}()
	})
	return nil
}

func (p *ICEPath) LocalAddr() net.Addr  { return virtualLocal }
func (p *ICEPath) Path() Info           { return p.info.Load().(Info) }
func (p *ICEPath) Events() <-chan Event { return p.events }

func (p *ICEPath) SetDeadline(t time.Time) error { return p.SetReadDeadline(t) }
func (p *ICEPath) SetReadDeadline(t time.Time) error {
	p.mu.Lock()
	p.rd = t
	close(p.readChanged)
	p.readChanged = make(chan struct{})
	c := p.conn
	p.mu.Unlock()
	if c == nil {
		return nil
	}
	return c.SetReadDeadline(t)
}
func (p *ICEPath) SetWriteDeadline(time.Time) error { return nil }

// Agent exposes the pion agent for tests and diagnostics.
func (p *ICEPath) Agent() *ice.Agent { return p.agent }

// StopICE retires ICE without waiting for gathering teardown and keeps the
// signalling pump running for packet frames. Pion's Close
// waits for pending TURN TCP connects, which can outlive the device's accept
// deadline. The packet relay and signalling pump must be usable immediately;
// Full Close also retires teardown asynchronously.
func (p *ICEPath) StopICE() {
	p.stopped.Store(true)
	p.stopOnce.Do(func() { go func() { _ = p.agent.Close() }() })
}
