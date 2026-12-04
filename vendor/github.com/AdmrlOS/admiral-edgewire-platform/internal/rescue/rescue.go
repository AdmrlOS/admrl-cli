// Package rescue is the internal rescue application: admin SSH, workload
// exec and privileged debug over EdgeWire sessions, with the NATS packet relay
// as a last resort path. It is NOT part of the public specification
// (spec/README.md section 4) and is isolated from the customer packages: the
// root package must never import it (see layering_test.go at the module root).
//
// Rescue grants have their own internal version (Version) and signing scope;
// they never verify under the customer rules of platform/grant, and customer
// grants never verify here. Phase 3 re-exports the pieces the backend and the
// device need through platform/rescue.
package rescue

import (
	"fmt"
	"strings"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/identity"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/sigalg"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/rescuegrant"
	"github.com/fxamacker/cbor/v2"
)

// Version is the signed rescue grant schema. Customer grants have a separate
// schema, signing scope and application policy; their numbers are not comparable.
// Version carries both keys in the legacy form {ed25519, mldsa65};
// VersionTagged is the same schema with both keys in the tagged form
// {ed25519, pq: {alg, key}}, used when either key is not ML-DSA-65.
const (
	Version       = 2
	VersionTagged = 3
)

// VersionFor is the rescue grant version for these keys.
func VersionFor(client, device identity.PublicKey) int {
	if client.Alg() != sigalg.MLDSA65 || device.Alg() != sigalg.MLDSA65 {
		return VersionTagged
	}
	return Version
}

// formKeys writes both keys in the form of the grant's version.
func formKeys(g *grant.Grant) {
	for _, k := range []*identity.PublicKey{&g.ClientPub, &g.DevicePub} {
		if g.V == VersionTagged {
			*k = k.TaggedForm()
		} else if l, ok := k.LegacyForm(); ok {
			*k = l
		}
	}
}

// ALPN is the rescue application protocol identifier (versioned
// independently of the customer ALPN).
const ALPN = "admrl-rescue"

// Applications.
const (
	ApplicationAdminSSH     = "admin-ssh"
	ApplicationWorkloadExec = "workload-exec"
	ApplicationAdminDebug   = "admin-debug"
	// ApplicationWorkloadDev holds a developer session (config hold, dev
	// mounts, sync and run); ApplicationWorkloadFiles writes into a named
	// persistent volume. Both are served by the agent's devsync handler.
	ApplicationWorkloadDev   = "workload-dev"
	ApplicationWorkloadFiles = "workload-files"
)

// preset is the single rescue transport preset: it must survive an ICE
// restart (>= 30 s) and is not tunable.
var preset = grant.TransportParams{MaxIdleTimeoutMs: 30000, KeepAliveMs: 10000, StreamWindowInit: 256 << 10, StreamWindowMax: 2 << 20,
	ConnWindowMax: 6 << 20, MaxIncomingStream: 64}

// binding is what an application fixes: SID prefix and the single target.
var binding = map[string]struct{ prefix, target string }{
	ApplicationAdminSSH:      {"ssh_", "ssh"},
	ApplicationWorkloadExec:  {"wx_", "exec"},
	ApplicationAdminDebug:    {"wd_", "debug"},
	ApplicationWorkloadDev:   {"dv_", "dev"},
	ApplicationWorkloadFiles: {"wf_", "files"},
}

// wire is the encoded rescue grant: the customer fields minus rev and
// liveness (which rescue grants do not have).
type wire struct {
	V           int                   `cbor:"v"`
	SID         string                `cbor:"sid"`
	Org         string                `cbor:"org"`
	Dev         string                `cbor:"dev"`
	Principal   string                `cbor:"principal"`
	Scope       string                `cbor:"scope"`
	Application string                `cbor:"application"`
	ClientPub   identity.PublicKey    `cbor:"client_pub"`
	DevicePub   identity.PublicKey    `cbor:"device_pub"`
	Targets     []string              `cbor:"targets"`
	Paths       grant.Paths           `cbor:"paths"`
	ICEServers  []grant.ICEServer     `cbor:"ice_servers"`
	Preset      string                `cbor:"preset"`
	Overrides   grant.TransportParams `cbor:"overrides"`
	Limits      grant.Limits          `cbor:"limits"`
	NBF         int64                 `cbor:"nbf"`
	EXP         int64                 `cbor:"exp"`
}

// Params resolves a rescue grant's transport parameters.
func Params(g *grant.Grant) (grant.Params, error) {
	if g.Preset != grant.PresetRescue || g.Overrides != (grant.TransportParams{}) {
		return grant.Params{}, grant.Bad("rescue preset takes no overrides")
	}
	return grant.ResolveWith(preset, grant.TransportParams{}, g.Limits)
}

// Validate applies the rescue rules to a decoded grant.
func Validate(g *grant.Grant) error {
	b, ok := binding[g.Application]
	tagged := g.V == VersionTagged
	switch {
	case g.V != Version && !tagged:
		return grant.Unsupported("rescue grant", uint64(g.V)) // #nosec G115 -- error text only
	case g.V != VersionFor(g.ClientPub, g.DevicePub) || g.ClientPub.Tagged() != tagged || g.DevicePub.Tagged() != tagged:
		return grant.Bad("public keys do not match rescue version %d", g.V)
	case !ok:
		return grant.Bad("unknown rescue application %q", g.Application)
	case g.Scope != grant.ScopeRescue:
		return grant.Bad("rescue grant needs scope rescue")
	case !strings.HasPrefix(g.SID, b.prefix) || !validSID(g.SID, b.prefix):
		return grant.Bad("application/sid mismatch")
	case len(g.Targets) != 1 || g.Targets[0] != b.target:
		return grant.Bad("application/target mismatch")
	case !grant.ValidUUID(g.Org) || !grant.ValidUUID(g.Dev):
		return grant.Bad("bad org or dev")
	case !grant.ValidPrincipal(g.Principal):
		return grant.Bad("bad principal")
	case g.ClientPub.Validate() != nil || g.DevicePub.Validate() != nil:
		return grant.Bad("bad public key")
	case g.NBF <= 0 || g.EXP <= g.NBF || g.EXP-g.NBF > int64(grant.MaxLifetime/time.Second):
		return grant.Bad("bad validity window")
	case g.Limits.Mbps < 0 || g.Limits.Streams < 0 || g.Limits.Streams > grant.MaxStreams:
		return grant.Bad("bad limits")
	}
	if err := grant.CheckICEServers(g.ICEServers, g.Paths.Relay); err != nil {
		return err
	}
	if _, err := Params(g); err != nil {
		return err
	}
	return nil
}

func validSID(sid, prefix string) bool {
	rest := strings.TrimPrefix(sid, prefix)
	if len(rest) != 20 {
		return false
	}
	for _, c := range rest {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// Decode parses and validates a rescue grant (structure and bounds, no
// signatures, no time).
func Decode(sg grant.SignedGrant) (*grant.Grant, error) {
	if len(sg.Grant) > 64<<10 {
		return nil, grant.Bad("rescue grant too large")
	}
	var raw map[string]cbor.RawMessage
	if err := grant.Unmarshal(sg.Grant, &raw); err != nil {
		return nil, grant.Bad("decode: %v", err)
	}
	var v uint64
	if grant.Unmarshal(raw["v"], &v) == nil && v != Version && v != VersionTagged {
		return nil, grant.Unsupported("rescue grant", v)
	}
	for _, key := range []string{"v", "sid", "org", "dev", "principal", "scope", "application", "client_pub", "device_pub", "targets", "paths", "ice_servers", "preset", "overrides", "limits", "nbf", "exp"} {
		if _, ok := raw[key]; !ok {
			return nil, grant.Bad("missing rescue field %q", key)
		}
	}
	if len(raw) != 17 {
		return nil, grant.Bad("unexpected rescue fields")
	}
	for _, key := range []string{"client_pub", "device_pub"} {
		if err := identity.CheckEncoding(raw[key], v == VersionTagged); err != nil {
			return nil, grant.Bad("%s: %v", key, err)
		}
	}
	var w wire
	if err := grant.UnmarshalStrict(sg.Grant, &w); err != nil {
		return nil, grant.Bad("decode: %v", err)
	}
	var g grant.Grant
	if err := grant.UnmarshalStrict(sg.Grant, &g); err != nil {
		return nil, grant.Bad("decode: %v", err)
	}
	if err := Validate(&g); err != nil {
		return nil, err
	}
	return &g, nil
}

// Verify checks signatures against a rescue-scope key, then structure, then
// time (30 s skew).
func Verify(t *grant.TrustStore, sg grant.SignedGrant) (*grant.Grant, error) {
	k, err := t.VerifySignature(sg)
	if err != nil {
		return nil, err
	}
	g, err := Decode(sg)
	if err != nil {
		return nil, err
	}
	if k.Scope != grant.ScopeRescue {
		return nil, grant.Bad("scope %q signed by %q key", g.Scope, k.Scope)
	}
	now := t.Clock()
	// spec/trust.md section 3.3: the issuer entry must be inside its own
	// window and must cover the grant's exp.
	if !k.Usable(now) {
		return nil, fmt.Errorf("%w: kid %q outside its trust window", grant.ErrUnknown, sg.KID)
	}
	if !k.Covers(g.EXP) {
		return nil, grant.Bad("grant exp %d beyond issuer entry not_after %d", g.EXP, k.NotAfter)
	}
	if now.Add(grant.MaxSkew).Unix() < g.NBF {
		return nil, grant.Bad("not yet valid")
	}
	if now.Add(-grant.MaxSkew).Unix() >= g.EXP {
		return nil, grant.ErrExpired
	}
	return g, nil
}

// Sign validates and signs a rescue grant. A grant of Version gets the
// version its keys call for (VersionFor) and its keys in that version's form.
func Sign(i *grant.Issuer, g *grant.Grant) (grant.SignedGrant, error) {
	if g.ICEServers == nil {
		g.ICEServers = []grant.ICEServer{}
	}
	if g.V == Version {
		g.V = VersionFor(g.ClientPub, g.DevicePub)
		formKeys(g)
	}
	if err := Validate(g); err != nil {
		return grant.SignedGrant{}, err
	}
	b, err := grant.Marshal(&wire{V: g.V, SID: g.SID, Org: g.Org, Dev: g.Dev, Principal: g.Principal, Scope: g.Scope,
		Application: g.Application, ClientPub: g.ClientPub, DevicePub: g.DevicePub, Targets: g.Targets, Paths: g.Paths,
		ICEServers: g.ICEServers, Preset: g.Preset, Overrides: g.Overrides, Limits: g.Limits, NBF: g.NBF, EXP: g.EXP})
	if err != nil {
		return grant.SignedGrant{}, err
	}
	return i.SignRaw(b)
}

// NewTracker judges rescue renewals: nothing but the validity window may
// change.
func NewTracker(first *grant.Grant) *grant.Tracker {
	t := grant.NewTracker(first)
	t.RenewalOnly = true
	return t
}

// NewSID returns a session id for an application.
func NewSID(application string) (string, error) {
	b, ok := binding[application]
	if !ok {
		return "", fmt.Errorf("rescue: unknown application %q", application)
	}
	return grant.NewSIDWithPrefix(strings.TrimSuffix(b.prefix, "_"))
}

// Target returns the single target an application binds (ssh, exec, debug,
// dev, files).
func Target(application string) (string, bool) {
	b, ok := binding[application]
	return b.target, ok
}

// SIDPrefix returns the cloud session id prefix of an application (wx_,
// ssh_, ...). Device handlers dispatch on it.
func SIDPrefix(application string) (string, bool) {
	b, ok := binding[application]
	return b.prefix, ok
}

// SessionParams resolves the fixed rescue transport preset with lim.
func SessionParams(lim grant.Limits) (grant.Params, error) {
	return grant.ResolveWith(preset, grant.TransportParams{}, lim)
}
