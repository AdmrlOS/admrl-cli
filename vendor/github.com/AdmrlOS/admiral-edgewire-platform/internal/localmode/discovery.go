package localmode

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// Discovery timing (Addendum D4.5).
const (
	DiscoverBudget = 3 * time.Second
	QueryInterval  = time.Second
	FamilyGrace    = 250 * time.Millisecond
	qClassUnicast  = 1 << 15
	maxAnswers     = 256
)

var b32 = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

func label(disc []byte, parts ...string) string {
	m := hmac.New(sha256.New, disc)
	for _, p := range parts {
		m.Write([]byte(p))
	}
	return b32.EncodeToString(m.Sum(nil)[:15])
}

// BuildLabel is base32lower_nopad(HMAC-SHA256(disc_build, BuildLabelDomain)[0:15]),
// answered by every device of the build.
func BuildLabel(disc []byte) string { return label(disc, BuildLabelDomain) }

// DeviceLabel is base32lower_nopad(HMAC-SHA256(disc_build, DeviceLabelDomain || dev)[0:15]).
func DeviceLabel(disc []byte, dev string) string { return label(disc, DeviceLabelDomain, dev) }

// BuildName and DeviceName are the labels as fully qualified .local. names.
func BuildName(disc []byte) string              { return BuildLabel(disc) + ".local." }
func DeviceName(disc []byte, dev string) string { return DeviceLabel(disc, dev) + ".local." }

// DiscoverOptions configures Collect.
type DiscoverOptions struct {
	// Interfaces limits the interfaces queried; nil queries every up,
	// multicast-capable interface (loopback only with IncludeLoopback).
	Interfaces      []net.Interface
	IncludeLoopback bool
	// Budget bounds the whole collection (default DiscoverBudget).
	Budget time.Duration
	// First returns FamilyGrace after the first answer instead of waiting
	// for the whole budget (single-device resolution).
	First bool
}

func interfaces(o DiscoverOptions) ([]net.Interface, error) {
	ifs := o.Interfaces
	if ifs == nil {
		all, err := net.Interfaces()
		if err != nil {
			return nil, err
		}
		ifs = all
	}
	var out []net.Interface
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || (i.Flags&net.FlagLoopback != 0 && !o.IncludeLoopback) {
			continue
		}
		if i.Flags&net.FlagMulticast == 0 && i.Flags&net.FlagLoopback == 0 {
			continue
		}
		out = append(out, i)
	}
	return out, nil
}

// Collect asks for name (A and AAAA, QU, from an ephemeral port so answers
// are unicast to us), re-sent every QueryInterval, and returns every
// distinct address answered within the budget, IPv6 first. pion's
// QueryAddr returns only the first answer, so the build label (answered by
// every device of a build) needs this collector. It never answers or
// announces anything itself.
func Collect(ctx context.Context, name string, o DiscoverOptions) ([]netip.Addr, error) {
	if !strings.HasSuffix(name, ".local.") {
		return nil, errors.New("localmode: discovery name must end in .local.")
	}
	budget := o.Budget
	if budget <= 0 {
		budget = DiscoverBudget
	}
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	ifs, err := interfaces(o)
	if err != nil {
		return nil, err
	}
	if len(ifs) == 0 {
		return nil, errors.New("localmode: no interface to query")
	}
	n, err := dnsmessage.NewName(name)
	if err != nil {
		return nil, err
	}
	var mu sync.Mutex
	seen := map[netip.Addr]bool{}
	first := make(chan struct{})
	var firstOnce sync.Once
	add := func(a netip.Addr) {
		mu.Lock()
		defer mu.Unlock()
		if !seen[a] && len(seen) < maxAnswers {
			seen[a] = true
			firstOnce.Do(func() { close(first) })
		}
	}
	var wg sync.WaitGroup
	var conns []net.PacketConn
	if l, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero}); err == nil {
		conns = append(conns, l)
		p := ipv4.NewPacketConn(l)
		_ = p.SetMulticastLoopback(o.IncludeLoopback)
		send := func() {
			for _, q := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
				pkt := question(n, q)
				for i := range ifs {
					if p.SetMulticastInterface(&ifs[i]) == nil {
						_, _ = p.WriteTo(pkt, nil, &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: 5353})
					}
				}
			}
		}
		wg.Add(2)
		go func() { defer wg.Done(); read(l, n, add) }()
		go func() { defer wg.Done(); resend(ctx, send) }()
	}
	if l, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6unspecified}); err == nil {
		conns = append(conns, l)
		p := ipv6.NewPacketConn(l)
		_ = p.SetMulticastLoopback(o.IncludeLoopback)
		send := func() {
			for _, q := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
				pkt := question(n, q)
				for i := range ifs {
					if p.SetMulticastInterface(&ifs[i]) == nil {
						_, _ = p.WriteTo(pkt, nil, &net.UDPAddr{IP: net.ParseIP("ff02::fb"), Port: 5353, Zone: ifs[i].Name})
					}
				}
			}
		}
		wg.Add(2)
		go func() { defer wg.Done(); read(l, n, add) }()
		go func() { defer wg.Done(); resend(ctx, send) }()
	}
	if len(conns) == 0 {
		return nil, errors.New("localmode: no socket for discovery")
	}
	if o.First {
		select {
		case <-first:
			t := time.NewTimer(FamilyGrace)
			select {
			case <-t.C:
			case <-ctx.Done():
				t.Stop()
			}
		case <-ctx.Done():
		}
	} else {
		<-ctx.Done()
	}
	cancel()
	for _, c := range conns {
		_ = c.Close()
	}
	wg.Wait()
	mu.Lock()
	defer mu.Unlock()
	out := make([]netip.Addr, 0, len(seen))
	for a := range seen {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Is6() != out[j].Is6() {
			return out[i].Is6()
		}
		return out[i].Less(out[j])
	})
	if len(out) == 0 {
		return nil, errors.New("localmode: no answer")
	}
	return out, nil
}

func question(n dnsmessage.Name, t dnsmessage.Type) []byte {
	b, _ := (&dnsmessage.Message{Questions: []dnsmessage.Question{{Name: n, Type: t, Class: dnsmessage.ClassINET | qClassUnicast}}}).Pack()
	return b
}

func resend(ctx context.Context, send func()) {
	t := time.NewTicker(QueryInterval)
	defer t.Stop()
	for {
		send()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// read collects A/AAAA answers for exactly name from responses.
func read(c net.PacketConn, name dnsmessage.Name, add func(netip.Addr)) {
	b := make([]byte, 9000)
	want := strings.ToLower(name.String())
	for {
		n, _, err := c.ReadFrom(b)
		if err != nil {
			return
		}
		var p dnsmessage.Parser
		h, err := p.Start(b[:n])
		if err != nil || !h.Response {
			continue
		}
		if err := p.SkipAllQuestions(); err != nil {
			continue
		}
		for {
			rh, err := p.AnswerHeader()
			if err != nil {
				break
			}
			if strings.ToLower(rh.Name.String()) != want {
				_ = p.SkipAnswer()
				continue
			}
			switch rh.Type {
			case dnsmessage.TypeA:
				r, err := p.AResource()
				if err != nil {
					break
				}
				add(netip.AddrFrom4(r.A))
			case dnsmessage.TypeAAAA:
				r, err := p.AAAAResource()
				if err != nil {
					break
				}
				if a := netip.AddrFrom16(r.AAAA); !a.Is4In6() {
					add(a)
				}
			default:
				_ = p.SkipAnswer()
			}
		}
	}
}
