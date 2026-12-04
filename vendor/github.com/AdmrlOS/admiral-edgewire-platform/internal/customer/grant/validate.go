package grant

import (
	"bytes"
	"fmt"
	"strings"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/identity"
	"github.com/fxamacker/cbor/v2"
)

var topKeys = []string{"v", "rev", "application", "sid", "org", "dev", "principal", "scope", "client_pub", "device_pub",
	"targets", "paths", "ice_servers", "preset", "overrides", "limits", "liveness", "nbf", "exp"}

// DecodeStructure is spec/grant.md section 3 rule 1: the bytes are a CBOR map
// without duplicate keys that has exactly the keys of section 1.1 (nested maps
// too, public keys in the form of the grant's version) and the right types.
// A grant whose v is not a supported version fails first with a
// *VersionError (wrapping ErrInvalid). It checks nothing else.
func DecodeStructure(b []byte) (*Grant, error) {
	var raw map[string]cbor.RawMessage
	if err := Unmarshal(b, &raw); err != nil {
		return nil, bad("decode: %v", err)
	}
	var v uint64
	if Unmarshal(raw["v"], &v) == nil && v != Version && v != VersionTagged {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, &VersionError{Object: "grant", V: v})
	}
	if err := exactKeys(raw, topKeys...); err != nil {
		return nil, err
	}
	for _, key := range []string{"client_pub", "device_pub"} {
		if err := identity.CheckEncoding(raw[key], v == VersionTagged); err != nil {
			return nil, bad("%s: %v", key, err)
		}
	}
	for _, sub := range []struct {
		key  string
		keys []string
	}{
		{"paths", []string{"relay"}},
		{"limits", []string{"mbps", "streams"}},
		{"liveness", []string{"ice_keepalive_ms", "ice_disconnected_min_ms", "ice_disconnected_max_ms", "restart_grace_ms"}},
	} {
		var m map[string]cbor.RawMessage
		if err := Unmarshal(raw[sub.key], &m); err != nil {
			return nil, bad("%s: %v", sub.key, err)
		}
		if err := exactKeys(m, sub.keys...); err != nil {
			return nil, bad("%s: %v", sub.key, err)
		}
	}
	var servers []map[string]cbor.RawMessage
	if err := Unmarshal(raw["ice_servers"], &servers); err != nil {
		return nil, bad("ice_servers: %v", err)
	}
	for _, s := range servers {
		if _, ok := s["urls"]; !ok {
			return nil, bad("ice_servers: urls missing")
		}
	}
	var g Grant
	if err := UnmarshalStrict(b, &g); err != nil {
		return nil, bad("decode: %v", err)
	}
	return &g, nil
}

func exactKeys(m map[string]cbor.RawMessage, want ...string) error {
	if len(m) != len(want) {
		return bad("grant map has %d keys, want %d", len(m), len(want))
	}
	for _, k := range want {
		if _, ok := m[k]; !ok {
			return bad("missing key %q", k)
		}
	}
	return nil
}

// Decode is DecodeStructure plus Validate: structure and bounds, WITHOUT
// checking signatures or time. The device authorises with TrustStore.Verify.
func DecodeSigned(s SignedGrant) (*Grant, error) {
	g, err := DecodeStructure(s.Grant)
	if err != nil {
		return nil, err
	}
	if err := g.Validate(); err != nil {
		return nil, err
	}
	return g, nil
}

// Validate applies spec/grant.md section 3 rules 3, 4, 5 and 7 in order.
// Rule 6 (time) and the per-role rules 8 and 9 are the caller's.
func (g *Grant) Validate() error {
	// Rule 3: version, application, scope, before anything is dispatched.
	switch {
	case !Supported(g.V):
		return fmt.Errorf("%w: %w", ErrInvalid, &VersionError{Object: "grant", V: uint64(g.V)}) // #nosec G115 -- error text only
	case g.Application != ApplicationWorkloadForward:
		return bad("unknown application %q", g.Application)
	case g.Scope != ScopeStandard:
		return bad("scope %q is not standard", g.Scope)
	}
	// Rule 4: formats and bounds.
	switch {
	case g.Rev < 1:
		return bad("rev must be at least 1")
	case !ValidSID(g.SID):
		return bad("bad sid")
	case !ValidUUID(g.Org):
		return bad("bad org")
	case !ValidUUID(g.Dev):
		return bad("bad dev")
	case !ValidPrincipal(g.Principal):
		return bad("bad principal")
	}
	if err := checkTargets(g.Targets); err != nil {
		return err
	}
	if err := CheckICEServers(g.ICEServers, g.Paths.Relay); err != nil {
		return err
	}
	if g.Limits.Mbps < 0 || g.Limits.Streams < 0 || g.Limits.Streams > MaxStreams {
		return bad("bad limits")
	}
	p, err := g.Params()
	if err != nil {
		return err
	}
	if err := g.Liveness.Check(p.MaxIdleTimeout); err != nil {
		return bad("%v", err)
	}
	// Rule 5: lifetime. Compared in seconds: converting a huge difference to a
	// Duration wraps (2^55 s * 1e9 overflows to 0) and would pass.
	if g.NBF <= 0 || g.EXP <= g.NBF || g.EXP-g.NBF > int64(MaxLifetime/time.Second) {
		return bad("bad validity window")
	}
	// Rule 7: key lengths, and the key form of the version.
	tagged := g.V == VersionTagged
	if g.ClientPub.Validate() != nil || g.ClientPub.Tagged() != tagged {
		return bad("bad client_pub")
	}
	if g.DevicePub.Validate() != nil || g.DevicePub.Tagged() != tagged {
		return bad("bad device_pub")
	}
	return nil
}

func checkTargets(t []string) error {
	if len(t) == 0 || len(t) > MaxTargets {
		return bad("targets count %d", len(t))
	}
	for i, n := range t {
		if !targetRe.MatchString(n) {
			return bad("bad target %q", n)
		}
		if n == "ssh" || n == "exec" || n == "debug" {
			return bad("reserved target %q", n)
		}
		// Strictly ascending: sorted and no duplicates.
		if i > 0 && strings.Compare(t[i-1], n) >= 0 {
			return bad("targets not sorted ascending or duplicate at %q", n)
		}
	}
	return nil
}

// ValidPrincipal reports whether p is user:<id> or service_account:<id>.
func ValidPrincipal(p string) bool {
	for _, pre := range []string{"user:", "service_account:"} {
		if strings.HasPrefix(p, pre) && len(p) > len(pre) && len(p) < 256 {
			return true
		}
	}
	return false
}

// CheckICEServers applies the ice_servers constraints of spec/grant.md 1.1.
func CheckICEServers(servers []ICEServer, relay bool) error {
	if len(servers) > MaxICEServers {
		return bad("too many ice servers")
	}
	turn := false
	for _, s := range servers {
		if len(s.URLs) == 0 || len(s.URLs) > 8 {
			return bad("ice server urls")
		}
		for _, u := range s.URLs {
			if !validICEURL(u) {
				return bad("bad ice url %q", u)
			}
			if strings.HasPrefix(u, "turn:") || strings.HasPrefix(u, "turns:") {
				turn = true
				if s.Username == "" || s.Credential == "" {
					return bad("turn server without credentials")
				}
			}
		}
	}
	if turn && !relay {
		return bad("turn entry present but paths.relay is false")
	}
	return nil
}

func validICEURL(u string) bool {
	for _, p := range []string{"stun:", "stuns:", "turn:", "turns:"} {
		if strings.HasPrefix(u, p) && len(u) > len(p) && len(u) < 256 {
			return true
		}
	}
	return false
}

// Immutable reports whether the fields that a successor must not change are
// byte-equal in a and b (spec/grant.md section 5 rule 2).
func Immutable(a, b *Grant) bool {
	x, y := *a, *b
	for _, g := range []*Grant{&x, &y} {
		g.Rev, g.Targets, g.NBF, g.EXP = 0, nil, 0, 0
	}
	xb, e1 := Marshal(&x)
	yb, e2 := Marshal(&y)
	return e1 == nil && e2 == nil && bytes.Equal(xb, yb)
}

// PeekVersion returns the `v` field of grant bytes without validating
// anything else, so a device can answer UNSUPPORTED to a grant version it
// does not implement before structural rules (spec/wire.md section 10).
func PeekVersion(b []byte) (int, bool) {
	var raw map[string]cbor.RawMessage
	if Unmarshal(b, &raw) != nil {
		return 0, false
	}
	var v int
	if Unmarshal(raw["v"], &v) != nil {
		return 0, false
	}
	return v, true
}
