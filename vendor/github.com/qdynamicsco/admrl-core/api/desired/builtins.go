package desired

import (
	"net"
	"strings"
)

// Built-in connectivity fallbacks. The customer lists in the policy are placed
// before these and can never remove them. The device and the backend both
// derive the effective lists from EffectiveLists.
var (
	// BuiltinNTPPools are chrony `pool` sources.
	BuiltinNTPPools = []string{"time.cloudflare.com", "time.google.com", "time.aws.com"}
	// BuiltinProbeTargets are the public anycast connectivity probes.
	BuiltinProbeTargets = []string{"1.1.1.2:80", "9.9.9.9:443"}
	// BuiltinTimeSources are the HTTP endpoints queried for a rough clock fix.
	BuiltinTimeSources = []string{
		"http://1.1.1.1",
		"http://1.0.0.1",
		"http://clients3.google.com/generate_204",
	}
	// BuiltinDNS are the public resolvers tried when the system resolver fails.
	BuiltinDNS = []string{"9.9.9.9:53", "1.1.1.2:53"}
	// BuiltinDNSv6 are added to BuiltinDNS only when the host has global IPv6.
	BuiltinDNSv6 = []string{"[2620:fe::fe]:53", "[2606:4700:4700::1112]:53"}
)

// Sources of a ListEntry.
const (
	ListCustomer = "customer"
	ListBuiltin  = "builtin"
	ListDevice   = "device"
)

// ListEntry is one entry of an effective connectivity list, in the order used.
type ListEntry struct {
	Value  string `json:"value" cbor:"1,keyasint"`
	Source string `json:"source" cbor:"2,keyasint"` // ListCustomer | ListBuiltin | ListDevice
}

// Lists are the effective connectivity lists in the order the device uses them.
type Lists struct {
	NTPServers   []ListEntry `json:"ntpServers" cbor:"1,keyasint,omitempty"`
	ProbeTargets []ListEntry `json:"probeTargets" cbor:"2,keyasint,omitempty"`
	DNSServers   []ListEntry `json:"dnsServers" cbor:"3,keyasint,omitempty"`
	TimeSources  []ListEntry `json:"timeSources" cbor:"4,keyasint,omitempty"`
}

// listBuilder appends entries, dropping blanks and case-insensitive
// duplicates (first occurrence wins).
type listBuilder struct {
	seen map[string]bool
	out  []ListEntry
}

func (b *listBuilder) add(source string, values ...string) {
	if b.seen == nil {
		b.seen = map[string]bool{}
	}
	for _, s := range values {
		s = strings.TrimSpace(s)
		k := strings.ToLower(s)
		if s == "" || b.seen[k] {
			continue
		}
		b.seen[k] = true
		b.out = append(b.out, ListEntry{Value: s, Source: source})
	}
}

// EffectiveLists merges the customer lists with the built-ins exactly as the
// device does. apiHost is the backend host (probe target apiHost:443 first and
// time source http://<apiHost>/ last, both tagged ListDevice). ipv6 adds
// BuiltinDNSv6 (tagged ListDevice: added only when the device has global IPv6).
// Dedup is case-insensitive, first occurrence wins.
func EffectiveLists(e Effective, apiHost string, ipv6 bool) Lists {
	var l Lists

	var ntp listBuilder
	for _, h := range e.NTPServers {
		if ValidHost(h) {
			ntp.add(ListCustomer, h)
		}
	}
	ntp.add(ListBuiltin, BuiltinNTPPools...)
	l.NTPServers = ntp.out

	var probe listBuilder
	probe.add(ListDevice, net.JoinHostPort(apiHost, "443"))
	probe.add(ListCustomer, e.ProbeTargets...)
	probe.add(ListBuiltin, BuiltinProbeTargets...)
	l.ProbeTargets = probe.out

	var dns listBuilder
	for _, s := range e.DNSServers {
		if net.ParseIP(s) != nil {
			s = net.JoinHostPort(s, "53")
		}
		dns.add(ListCustomer, s)
	}
	dns.add(ListBuiltin, BuiltinDNS...)
	if ipv6 {
		dns.add(ListDevice, BuiltinDNSv6...)
	}
	l.DNSServers = dns.out

	var ts listBuilder
	ts.add(ListBuiltin, BuiltinTimeSources...)
	ts.add(ListDevice, "http://"+apiHost+"/")
	l.TimeSources = ts.out
	return l
}

// HostnameFromName derives the device hostname from the device name: a
// DNS-label-style slug (lowercase [a-z0-9-], single dashes, no leading or
// trailing dash, at most 54 bytes so "<slug>-workload" stays within 63). It
// returns "" when nothing usable remains (empty, "unknown", only punctuation or
// non-ASCII). Every byte outside [a-z0-9], including each byte of a multi-byte
// rune, collapses into one dash.
func HostnameFromName(name string) string {
	const maxLen = 63 - len("-workload")
	s := strings.ToLower(strings.TrimSpace(name))
	if s == "" || s == "unknown" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	lastDash := true // suppresses a leading dash
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
			lastDash = false
			continue
		}
		if !lastDash {
			b.WriteByte('-')
			lastDash = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > maxLen {
		out = strings.TrimRight(out[:maxLen], "-")
	}
	return out
}
