// Package discovery implements device-UUID addressing over keyed mDNS names
// (spec/lan.md section 5): the keyed name N(C), a query-only responder that
// answers A/AAAA questions for N(C) by unicast and never announces, client
// resolution with pion/mdns/v2, and parsing of the CLI device name forms.
//
// The package is neutral: the device agent and the internal rescue LAN share
// one responder per device certificate.
package discovery

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/internal/customer/grant"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/customer/lancred"
	"github.com/pion/logging"
	"github.com/pion/mdns/v2"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// NameDomain is the HMAC message prefix of spec/lan.md section 5.1.
const NameDomain = "edgewire-lan-name-v1"

// Resolution timing (spec/lan.md section 5.3).
const (
	QueryInterval = time.Second
	QueryBudget   = 3 * time.Second
)

var b32 = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// Label is base32lower_nopad(HMAC-SHA256(disc, NameDomain || dev)[0:15]).
func Label(disc []byte, dev string) string {
	m := hmac.New(sha256.New, disc)
	m.Write([]byte(NameDomain))
	m.Write([]byte(dev))
	return b32.EncodeToString(m.Sum(nil)[:15])
}

// Name is N(C) = Label || ".local." for a device certificate.
func Name(disc []byte, dev string) string { return Label(disc, dev) + ".local." }

// ParseDeviceName accepts "<uuid>", "<uuid>.admrl" and "<uuid>.admrl." in any
// letter case and returns the lower-case UUID; every other form is not a LAN
// device name.
func ParseDeviceName(s string) (string, bool) {
	s = strings.ToLower(s)
	s = strings.TrimSuffix(s, ".")
	s = strings.TrimSuffix(s, ".admrl")
	if !grant.ValidUUID(s) {
		return "", false
	}
	return s, true
}

// ResolveOptions configures Resolve.
type ResolveOptions struct {
	// Interfaces limits the interfaces queried; nil queries all.
	Interfaces []net.Interface
	// IncludeLoopback queries loopback interfaces too (tests, same host).
	IncludeLoopback bool
	// Budget bounds the whole resolution (default QueryBudget).
	Budget time.Duration
}

// FamilyGrace is how long Resolve waits for the other family after the
// first answer.
const FamilyGrace = 250 * time.Millisecond

// Resolve asks for N(C) type AAAA and type A in parallel (one pion
// QueryAddr per family, re-sent every QueryInterval) and returns the answered
// addresses, IPv6 first. After the first answer it waits at most FamilyGrace
// for the other family. The UUID itself never appears on the wire.
func Resolve(ctx context.Context, c *lancred.DeviceCert, o ResolveOptions) ([]netip.Addr, error) {
	if c == nil {
		return nil, errors.New("discovery: no device certificate")
	}
	budget := o.Budget
	if budget <= 0 {
		budget = QueryBudget
	}
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	name := strings.TrimSuffix(Name(c.Disc, c.Dev), ".")
	type res struct {
		v6   bool
		addr netip.Addr
		err  error
	}
	out := make(chan res, 2)
	for _, v6 := range []bool{true, false} {
		go func() {
			a, err := query(ctx, name, v6, o)
			out <- res{v6, a, err}
		}()
	}
	var v4, v6 []netip.Addr
	var lastErr error
	for i := 0; i < 2; i++ {
		var r res
		if i == 1 && len(v4)+len(v6) > 0 {
			t := time.NewTimer(FamilyGrace)
			select {
			case r = <-out:
				t.Stop()
			case <-t.C:
				cancel()
				r = <-out
			}
		} else {
			r = <-out
		}
		switch {
		case r.err != nil:
			lastErr = r.err
		case r.v6:
			v6 = append(v6, r.addr)
		default:
			v4 = append(v4, r.addr)
		}
	}
	all := append(v6, v4...)
	if len(all) == 0 {
		if lastErr == nil {
			lastErr = errors.New("discovery: no answer")
		}
		return nil, lastErr
	}
	return all, nil
}

// query runs one pion client for one family. Its "multicast" socket is bound
// to an ephemeral port: answers are unicast to the querier, so the client
// never needs port 5353 and never hears other hosts' traffic.
func query(ctx context.Context, name string, v6 bool, o ResolveOptions) (netip.Addr, error) {
	var p4 *ipv4.PacketConn
	var p6 *ipv6.PacketConn
	if v6 {
		l, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6unspecified})
		if err != nil {
			return netip.Addr{}, err
		}
		p6 = ipv6.NewPacketConn(l)
	} else {
		l, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
		if err != nil {
			return netip.Addr{}, err
		}
		p4 = ipv4.NewPacketConn(l)
	}
	opts := []mdns.ServerOption{mdns.WithQueryInterval(QueryInterval), mdns.WithIncludeLoopback(o.IncludeLoopback),
		mdns.WithRecordTypes(), mdns.WithCacheRefresh(false), mdns.WithLoggerFactory(quiet{})}
	if o.Interfaces != nil {
		opts = append(opts, mdns.WithInterfaces(o.Interfaces...))
	}
	conn, err := mdns.NewServer(p4, p6, opts...)
	if err != nil {
		if p4 != nil {
			_ = p4.Close()
		}
		if p6 != nil {
			_ = p6.Close()
		}
		return netip.Addr{}, err
	}
	defer conn.Close()
	_, addr, err := conn.QueryAddr(ctx, name)
	if err != nil {
		return netip.Addr{}, err
	}
	if v6 != (addr.Is6() && !addr.Is4In6()) {
		return netip.Addr{}, errors.New("discovery: answer of the other family")
	}
	return addr.Unmap(), nil
}

// quiet silences pion's logger.
type quiet struct{}

func (quiet) NewLogger(string) logging.LeveledLogger {
	f := logging.NewDefaultLoggerFactory()
	f.DefaultLogLevel = logging.LogLevelDisabled
	return f.NewLogger("mdns")
}
