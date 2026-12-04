// Package grant provides the private rescue signing and validation primitives.
// Rescue envelopes are validated by internal/rescue under its independent
// schema and application policy. The customer-shaped Grant helpers retained
// here are internal implementation details, not the public customer verifier.
package grant

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
	"time"

	cgrant "github.com/AdmrlOS/admiral-edgewire-platform/internal/customer/grant"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/identity"
	"github.com/fxamacker/cbor/v2"
)

// Domain separates grant signatures from every other EdgeWire signature
// (spec/grant.md section 1: the signed v field separates payload schemas).
const Domain = "admrl-rescue-grant"

// Version is the customer-shaped helper schema, not the rescue envelope schema.
const Version = 3

// ApplicationWorkloadForward is the only application a customer grant names.
const ApplicationWorkloadForward = "workload-forward"

// Scope selects the issuer class that must have signed the grant. Customer
// verifiers act on ScopeStandard entries only; ScopeRescue is internal.
const (
	ScopeStandard = "standard"
	ScopeRescue   = "rescue"
)

// Limits of the format (spec/grant.md sections 1.1 and 5).
const (
	MaxLifetime    = time.Hour
	MaxSkew        = 30 * time.Second
	MaxTargets     = 32
	MaxUpgrades    = 16
	MaxICEServers  = 8
	MaxStreams     = 4096
	DefaultStreams = 256
)

var (
	sidRe    = regexp.MustCompile(`^ew_[0-9a-f]{20}$`)
	targetRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)
	uuidRe   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// ValidSID reports whether sid matches ^ew_[0-9a-f]{20}$. The shape also makes
// the sid safe to splice into NATS subjects.
func ValidSID(sid string) bool { return sidRe.MatchString(sid) }

// NewSID returns a random customer session id.
func NewSID() (string, error) { return NewSIDWithPrefix("ew") }

// NewSIDWithPrefix returns a random session id with prefix + "_" + 20 hex
// characters. Customer code uses NewSID; other prefixes are internal.
func NewSIDWithPrefix(prefix string) (string, error) {
	b := make([]byte, 10)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return prefix + "_" + hex.EncodeToString(b), nil
}

// ValidUUID reports whether s is a lower-case UUID.
func ValidUUID(s string) bool { return uuidRe.MatchString(s) }

// ValidTargetName reports whether s is a syntactically valid service name.
func ValidTargetName(s string) bool { return targetRe.MatchString(s) }

// ICEServer is a STUN or TURN server the peers may use.
type ICEServer struct {
	URLs       []string `cbor:"urls" json:"urls"`
	Username   string   `cbor:"username" json:"username"`
	Credential string   `cbor:"credential" json:"credential"`
}

// Paths states which path classes the grant allows. Customer grants carry
// only Relay; NATS exists for the internal rescue application and a customer
// verifier rejects any grant that encodes it.
type Paths struct {
	Relay bool `cbor:"relay" json:"relay"`
	NATS  bool `cbor:"nats,omitempty" json:"nats,omitempty"` // internal (rescue)
}

// Limits are enforced by the device.
type Limits struct {
	Mbps    int `cbor:"mbps" json:"mbps"`
	Streams int `cbor:"streams" json:"streams"`
}

// Liveness is the ICE liveness profile carried in the signed grant
// (spec/paths.md section 7.1). Milliseconds.
type Liveness struct {
	ICEKeepaliveMs       uint32 `cbor:"ice_keepalive_ms" json:"ice_keepalive_ms"`
	ICEDisconnectedMinMs uint32 `cbor:"ice_disconnected_min_ms" json:"ice_disconnected_min_ms"`
	ICEDisconnectedMaxMs uint32 `cbor:"ice_disconnected_max_ms" json:"ice_disconnected_max_ms"`
	RestartGraceMs       uint32 `cbor:"restart_grace_ms" json:"restart_grace_ms"`
}

// The two measured profiles (spec/paths.md section 7.1).
var (
	LivenessFast    = Liveness{ICEKeepaliveMs: 500, ICEDisconnectedMinMs: 1500, ICEDisconnectedMaxMs: 4000, RestartGraceMs: 250}
	LivenessEconomy = Liveness{ICEKeepaliveMs: 2000, ICEDisconnectedMinMs: 5000, ICEDisconnectedMaxMs: 15000, RestartGraceMs: 1000}
)

// Keepalive, Disconnected and Grace return the profile as durations.
func (l Liveness) Keepalive() time.Duration {
	return time.Duration(l.ICEKeepaliveMs) * time.Millisecond
}

// Disconnected is the silence that fires trigger T2.
func (l Liveness) Disconnected() time.Duration {
	return time.Duration(l.ICEDisconnectedMinMs) * time.Millisecond
}

// SilenceThreshold selects a bounded timeout for independent inbound erasures.
// The probability target is conditional on the loss estimate and available
// signed headroom; correlated bursts and a binding maximum cannot guarantee it.
func (l Liveness) SilenceThreshold(loss float64) time.Duration {
	n := 2.0
	if loss > 0 && loss < 1 {
		n = math.Ceil(math.Log(1e-4) / math.Log(loss))
	}
	if loss >= 1 || math.IsNaN(loss) {
		return time.Duration(l.ICEDisconnectedMaxMs) * time.Millisecond
	}
	ms := max(float64(l.ICEDisconnectedMinMs), min(float64(l.ICEDisconnectedMaxMs), n*float64(l.ICEKeepaliveMs)))
	return time.Duration(ms) * time.Millisecond
}

// Grace is the delay between T2 and the restart.
func (l Liveness) Grace() time.Duration { return time.Duration(l.RestartGraceMs) * time.Millisecond }

// TransportParams are the tunable QUIC parameters. Zero means "preset value".
// Durations are milliseconds, windows are bytes.
type TransportParams struct {
	MaxIdleTimeoutMs  uint32 `cbor:"max_idle_ms,omitempty" json:"max_idle_ms,omitempty"`
	KeepAliveMs       uint32 `cbor:"keepalive_ms,omitempty" json:"keepalive_ms,omitempty"`
	StreamWindowInit  uint32 `cbor:"stream_win_init,omitempty" json:"stream_win_init,omitempty"`
	StreamWindowMax   uint32 `cbor:"stream_win_max,omitempty" json:"stream_win_max,omitempty"`
	ConnWindowMax     uint32 `cbor:"conn_win_max,omitempty" json:"conn_win_max,omitempty"`
	MaxIncomingStream uint32 `cbor:"max_streams,omitempty" json:"max_streams,omitempty"`
}

// Grant is the signed payload (spec/grant.md section 1.1). All keys are
// REQUIRED when encoding.
type Grant struct {
	V           int                `cbor:"v" json:"v"`
	Rev         uint64             `cbor:"rev" json:"rev"`
	Application string             `cbor:"application" json:"application"`
	SID         string             `cbor:"sid" json:"sid"`
	Org         string             `cbor:"org" json:"org"`
	Dev         string             `cbor:"dev" json:"dev"`
	Principal   string             `cbor:"principal" json:"principal"`
	Scope       string             `cbor:"scope" json:"scope"`
	ClientPub   identity.PublicKey `cbor:"client_pub" json:"client_pub"`
	DevicePub   identity.PublicKey `cbor:"device_pub" json:"device_pub"`
	Targets     []string           `cbor:"targets" json:"targets"`
	Paths       Paths              `cbor:"paths" json:"paths"`
	ICEServers  []ICEServer        `cbor:"ice_servers" json:"ice_servers"`
	Preset      string             `cbor:"preset" json:"preset"`
	Overrides   TransportParams    `cbor:"overrides" json:"overrides"`
	Limits      Limits             `cbor:"limits" json:"limits"`
	Liveness    Liveness           `cbor:"liveness" json:"liveness"`
	NBF         int64              `cbor:"nbf" json:"nbf"`
	EXP         int64              `cbor:"exp" json:"exp"`
}

// SignedGrant is the wire form. Grant holds the exact bytes that were signed.
type SignedGrant struct {
	KID      string `cbor:"kid" json:"kid"`
	Grant    []byte `cbor:"grant" json:"grant"`
	SigEd    []byte `cbor:"sig_ed25519" json:"sig_ed25519"`
	SigMLDSA []byte `cbor:"sig_mldsa65" json:"sig_mldsa65"`
}

var (
	encMode, _ = cbor.CoreDetEncOptions().EncMode()
	// decMode: spec/README.md section 6 limits; unknown keys are ignored
	// (control and signalling messages). Grants use strictMode.
	decMode, _ = cbor.DecOptions{DupMapKey: cbor.DupMapKeyEnforcedAPF, MaxNestedLevels: 8, MaxArrayElements: 1024, MaxMapPairs: 64}.DecMode()
	// strictMode additionally fails on a key the target struct lacks, at
	// every nesting level (spec/grant.md section 3 rule 1).
	strictMode, _ = cbor.DecOptions{DupMapKey: cbor.DupMapKeyEnforcedAPF, MaxNestedLevels: 8, MaxArrayElements: 1024, MaxMapPairs: 64,
		ExtraReturnErrors: cbor.ExtraDecErrorUnknownField}.DecMode()
)

// Marshal encodes v with the deterministic CBOR mode used throughout.
func Marshal(v any) ([]byte, error) { return encMode.Marshal(v) }

// Unmarshal decodes CBOR with duplicate-key and size limits. Unknown map
// keys are ignored so that control and signalling messages can only gain keys.
// Grants are decoded with Decode, which rejects unknown keys.
func Unmarshal(b []byte, v any) error { return decMode.Unmarshal(b, v) }

// UnmarshalStrict is Unmarshal that fails on unknown map keys.
func UnmarshalStrict(b []byte, v any) error { return strictMode.Unmarshal(b, v) }

// Err values for callers that map failures to wire codes.
var (
	ErrInvalid       = errors.New("grant invalid")
	ErrExpired       = errors.New("grant expired")
	ErrUnknown       = errors.New("grant issuer unknown")
	ErrTargetDenied  = errors.New("grant target denied")
	ErrLimitExceeded = errors.New("grant limit exceeded")
)

// Bad returns an error wrapping ErrInvalid.
func Bad(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

func bad(format string, a ...any) error { return Bad(format, a...) }

// ErrUnsupportedVersion and VersionError are the customer ones: one sentinel
// for every object version a verifier does not implement.
var ErrUnsupportedVersion = cgrant.ErrUnsupportedVersion

// VersionError names an object version a verifier does not implement.
type VersionError = cgrant.VersionError

// Unsupported returns a *VersionError for object version v, wrapping
// ErrInvalid.
func Unsupported(object string, v uint64) error {
	return fmt.Errorf("%w: %w", ErrInvalid, &VersionError{Object: object, V: v})
}

// KID derives the key id from the public key: first 8 bytes of
// sha256(ed25519 || mldsa65), hex (identity.KeyID).
func KID(pub identity.PublicKey) string { return identity.KeyID(pub) }

// Issuer signs grants.
type Issuer struct {
	KID string
	Key *identity.Keypair
}

// NewIssuer wraps a key with its derived kid.
func NewIssuer(k *identity.Keypair) *Issuer { return &Issuer{KID: KID(k.Public()), Key: k} }

// Sign validates the grant (spec/grant.md section 3 rules 3, 4, 5, 7; not the
// time window or the per-role checks) and signs it. Targets are not sorted
// for the caller: unsorted targets are an error.
func (i *Issuer) Sign(g *Grant) (SignedGrant, error) {
	if g.ICEServers == nil {
		g.ICEServers = []ICEServer{}
	}
	if err := g.Validate(); err != nil {
		return SignedGrant{}, err
	}
	b, err := Marshal(g)
	if err != nil {
		return SignedGrant{}, err
	}
	return i.SignRaw(b)
}

// SignRaw signs already encoded grant bytes without validating them. It is
// the entry point of the internal rescue application, which validates its
// own grant version; customer code uses Sign.
func (i *Issuer) SignRaw(grantBytes []byte) (SignedGrant, error) {
	sig, err := i.Key.Sign(SignedBytes(grantBytes))
	if err != nil {
		return SignedGrant{}, err
	}
	return SignedGrant{KID: i.KID, Grant: grantBytes, SigEd: sig.Ed25519, SigMLDSA: sig.MLDSA65}, nil
}

// SignedBytes is the message the issuer signs: Domain || grant.
func SignedBytes(grantBytes []byte) []byte { return append([]byte(Domain), grantBytes...) }

// SortTargets returns a sorted copy (bytewise ascending), the order a v3
// grant requires.
func SortTargets(t []string) []string {
	out := append([]string(nil), t...)
	sort.Strings(out)
	return out
}
