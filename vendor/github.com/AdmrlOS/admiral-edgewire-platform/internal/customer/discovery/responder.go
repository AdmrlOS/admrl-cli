package discovery

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/internal/customer/lancred"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// Responder limits (spec/lan.md section 5.2).
const (
	ResponseTTL     = 120 // seconds
	MaxInboundPerIf = 50  // packets per second per interface
	mdnsPort        = 5353
	qClassUnicast   = 1 << 15
)

var (
	group4 = &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: mdnsPort}
	group6 = &net.UDPAddr{IP: net.ParseIP("ff02::fb"), Port: mdnsPort}
)

// ResponderOptions configures a Responder.
type ResponderOptions struct {
	// Interfaces selects the interfaces answered on; nil uses every up,
	// multicast-capable interface (loopback only with IncludeLoopback).
	Interfaces []net.Interface
	// Filter, if set, further restricts interfaces by name (the agent
	// passes its ICE interface filter: no docker, veth, workload bridge).
	Filter          func(name string) bool
	IncludeLoopback bool
	// AllowAddr, if set, restricts the addresses advertised.
	AllowAddr func(netip.Addr) bool
}

// Responder answers A/AAAA questions for N(C) only, by unicast to the
// querier, and never sends unsolicited packets (spec/lan.md section 5.2).
//
// It is not built on pion's mdns server: that server reads a concrete
// *ipv4.PacketConn on a *net.UDPConn, so the required unicast-only filter
// and inbound cap cannot be layered on it. The wire behaviour (answers for
// local names only, A/AAAA only, address of the receiving interface) is the
// same; clients resolve with pion (Resolve).
type Responder struct {
	opts ResponderOptions
	mu   sync.Mutex
	run  *responderRun
	sent atomic.Uint64
}

type responderRun struct {
	key    string          // the sorted name set, for change detection
	names  map[string]bool // lower-case fully qualified names answered
	c4     *ipv4.PacketConn
	c6     *ipv6.PacketConn
	ifaces map[int]net.Interface
	wg     sync.WaitGroup
	lim    map[int]*window
	ans    map[answerKey]time.Time
	mu     sync.Mutex
}

type answerKey struct {
	ifIndex int
	qtype   dnsmessage.Type
	name    string
}

type window struct {
	start time.Time
	n     int
}

// NewResponder returns a stopped responder; Update starts it.
func NewResponder(o ResponderOptions) *Responder { return &Responder{opts: o} }

// Sent counts answers written (diagnostics and tests).
func (r *Responder) Sent() uint64 { return r.sent.Load() }

// MaxExtraNames bounds the extra names one responder answers.
const MaxExtraNames = 8

// Update serves N(c) plus the extra fully qualified names (an internal LAN
// application's keyed labels, "<label>.local."), restarting when the name
// set changes (local names are fixed per run); nil and no extra names stops
// the responder. Extra names get exactly the treatment of N(c): A/AAAA
// only, unicast replies, the same inbound and answer limits.
func (r *Responder) Update(c *lancred.DeviceCert, extra ...string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(extra) > MaxExtraNames {
		return errors.New("discovery: too many extra names")
	}
	names := map[string]bool{}
	if c != nil {
		names[strings.ToLower(Name(c.Disc, c.Dev))] = true
	}
	for _, n := range extra {
		if !strings.HasSuffix(n, ".local.") || len(n) > 253 {
			return errors.New("discovery: extra name must be a fully qualified .local. name")
		}
		names[strings.ToLower(n)] = true
	}
	list := make([]string, 0, len(names))
	for n := range names {
		list = append(list, n)
	}
	sort.Strings(list)
	key := strings.Join(list, " ")
	if r.run != nil && r.run.key == key {
		return nil
	}
	if r.run != nil {
		r.run.stop()
		r.run = nil
	}
	if len(names) == 0 {
		return nil
	}
	run, err := r.start(key, names)
	if err != nil {
		return err
	}
	r.run = run
	return nil
}

// Close stops the responder.
func (r *Responder) Close() error { return r.Update(nil) }

func (r *Responder) interfaces() ([]net.Interface, error) {
	ifs := r.opts.Interfaces
	if ifs == nil {
		all, err := net.Interfaces()
		if err != nil {
			return nil, err
		}
		ifs = all
	}
	var out []net.Interface
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || (i.Flags&net.FlagLoopback != 0 && !r.opts.IncludeLoopback) {
			continue
		}
		if i.Flags&net.FlagMulticast == 0 && i.Flags&net.FlagLoopback == 0 {
			continue
		}
		if r.opts.Filter != nil && !r.opts.Filter(i.Name) {
			continue
		}
		out = append(out, i)
	}
	return out, nil
}

func (r *Responder) start(key string, names map[string]bool) (*responderRun, error) {
	ifs, err := r.interfaces()
	if err != nil {
		return nil, err
	}
	run := &responderRun{key: key, names: names, ifaces: map[int]net.Interface{}, lim: map[int]*window{}, ans: map[answerKey]time.Time{}}
	lc := net.ListenConfig{Control: reuseControl}
	if l, err := lc.ListenPacket(context.Background(), "udp4", "0.0.0.0:5353"); err == nil {
		run.c4 = ipv4.NewPacketConn(l)
		_ = run.c4.SetControlMessage(ipv4.FlagInterface|ipv4.FlagDst, true)
		_ = run.c4.SetMulticastLoopback(r.opts.IncludeLoopback)
	}
	if l, err := lc.ListenPacket(context.Background(), "udp6", "[::]:5353"); err == nil {
		run.c6 = ipv6.NewPacketConn(l)
		_ = run.c6.SetControlMessage(ipv6.FlagInterface|ipv6.FlagDst, true)
		_ = run.c6.SetMulticastLoopback(r.opts.IncludeLoopback)
	}
	for _, i := range ifs {
		joined := false
		if run.c4 != nil && run.c4.JoinGroup(&i, group4) == nil {
			joined = true
		}
		if run.c6 != nil && run.c6.JoinGroup(&i, group6) == nil {
			joined = true
		}
		if joined {
			run.ifaces[i.Index] = i
		}
	}
	if len(run.ifaces) == 0 {
		run.stop()
		return nil, errors.New("discovery: no usable interface for the responder")
	}
	if run.c4 != nil {
		run.wg.Add(1)
		go r.read4(run)
	}
	if run.c6 != nil {
		run.wg.Add(1)
		go r.read6(run)
	}
	return run, nil
}

func (run *responderRun) stop() {
	if run.c4 != nil {
		_ = run.c4.Close()
	}
	if run.c6 != nil {
		_ = run.c6.Close()
	}
	run.wg.Wait()
}

func (r *Responder) read4(run *responderRun) {
	defer run.wg.Done()
	b := make([]byte, 9000)
	for {
		n, cm, src, err := run.c4.ReadFrom(b)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if cm == nil {
			continue
		}
		reply := r.handle(run, b[:n], cm.IfIndex, cm.Dst, src, false)
		if reply != nil {
			if _, err := run.c4.WriteTo(reply, &ipv4.ControlMessage{IfIndex: cm.IfIndex}, src); err == nil {
				r.sent.Add(1)
			}
		}
	}
}

func (r *Responder) read6(run *responderRun) {
	defer run.wg.Done()
	b := make([]byte, 9000)
	for {
		n, cm, src, err := run.c6.ReadFrom(b)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if cm == nil {
			continue
		}
		reply := r.handle(run, b[:n], cm.IfIndex, cm.Dst, src, true)
		if reply != nil {
			if _, err := run.c6.WriteTo(reply, &ipv6.ControlMessage{IfIndex: cm.IfIndex}, src); err == nil {
				r.sent.Add(1)
			}
		}
	}
}

// admit is the inbound cap: MaxInboundPerIf packets per second per interface.
func (run *responderRun) admit(ifIndex int, now time.Time) bool {
	run.mu.Lock()
	defer run.mu.Unlock()
	w := run.lim[ifIndex]
	if w == nil {
		w = &window{start: now}
		run.lim[ifIndex] = w
	}
	if now.Sub(w.start) >= time.Second || now.Before(w.start) {
		w.start, w.n = now, 0
	}
	w.n++
	return w.n <= MaxInboundPerIf
}

// answered is RFC 6762 section 6: at most one answer per name, type and
// interface per second.
func (run *responderRun) answered(k answerKey, now time.Time) bool {
	run.mu.Lock()
	defer run.mu.Unlock()
	if t, ok := run.ans[k]; ok && now.Sub(t) < time.Second && !now.Before(t) {
		return true
	}
	run.ans[k] = now
	return false
}

// handle returns the unicast reply for one inbound packet, or nil.
func (r *Responder) handle(run *responderRun, pkt []byte, ifIndex int, dst net.IP, src net.Addr, v6 bool) []byte {
	now := time.Now()
	ifc, ok := run.ifaces[ifIndex]
	if !ok || !run.admit(ifIndex, now) {
		return nil
	}
	s, ok := src.(*net.UDPAddr)
	if !ok {
		return nil
	}
	var p dnsmessage.Parser
	h, err := p.Start(pkt)
	if err != nil || h.Response || h.OpCode != 0 {
		return nil
	}
	q, err := p.Question()
	if err != nil {
		return nil
	}
	if _, err := p.Question(); !errors.Is(err, dnsmessage.ErrSectionDone) {
		return nil // one question per query, as pion's client sends
	}
	if q.Type != dnsmessage.TypeA && q.Type != dnsmessage.TypeAAAA {
		return nil // no PTR, SRV, TXT, ANY: nothing to enumerate
	}
	qname := strings.ToLower(q.Name.String())
	if q.Class&^qClassUnicast != dnsmessage.ClassINET || !run.names[qname] {
		return nil
	}
	group := (v6 && dst.Equal(group6.IP)) || (!v6 && dst.Equal(group4.IP))
	unicast := q.Class&qClassUnicast != 0 || s.Port != mdnsPort || !group
	if !unicast {
		return nil // QM from port 5353: a multicast reply would be seen by every host
	}
	addr, ok := r.localAddr(ifc, q.Type == dnsmessage.TypeA)
	if !ok || run.answered(answerKey{ifIndex, q.Type, qname}, now) {
		return nil
	}
	hdr := dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: ResponseTTL}
	var body dnsmessage.ResourceBody
	if addr.Is4() {
		body = &dnsmessage.AResource{A: addr.As4()}
	} else {
		body = &dnsmessage.AAAAResource{AAAA: addr.As16()}
	}
	msg := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: h.ID, Response: true, Authoritative: true},
		Questions: []dnsmessage.Question{{Name: q.Name, Type: q.Type, Class: dnsmessage.ClassINET}},
		Answers:   []dnsmessage.Resource{{Header: hdr, Body: body}},
	}
	out, err := msg.Pack()
	if err != nil {
		return nil
	}
	return out
}

// localAddr picks the receiving interface's address of the wanted family:
// IPv4, or IPv6 ULA/global (never link-local, spec/lan.md section 5.2).
func (r *Responder) localAddr(ifc net.Interface, v4 bool) (netip.Addr, bool) {
	addrs, err := ifc.Addrs()
	if err != nil {
		return netip.Addr{}, false
	}
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(n.IP)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		if v4 != ip.Is4() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsUnspecified() {
			continue
		}
		if ip.IsLoopback() && !r.opts.IncludeLoopback {
			continue
		}
		if r.opts.AllowAddr != nil && !r.opts.AllowAddr(ip) {
			continue
		}
		return ip, true
	}
	return netip.Addr{}, false
}
