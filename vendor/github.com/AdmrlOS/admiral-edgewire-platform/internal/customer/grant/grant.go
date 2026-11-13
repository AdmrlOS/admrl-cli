// Package grant defines the signed EdgeWire customer grant (grant version 3,
// spec/grant.md): CBOR format, hybrid Ed25519 + ML-DSA-65 signing, the issuer
// trust store, verification and the successor rules for renewal, upgrade and
// shrink.
//
// The package also exports the low-level pieces (Issuer.SignRaw,
// TrustStore.VerifySignature, the field validators) that the internal rescue
// application uses for its own grant version. Customer code paths use Verify
// and Decode only, which accept version 3 and nothing else.
package grant

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/identity"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/sessionpolicy"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/transportcfg"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/wirecodec"
)

// Domain separates grant signatures from every other EdgeWire signature
// (spec/grant.md section 1: the signed v field separates payload schemas).
const Domain = "edgewire-grant"

// Version is the only customer grant version (spec/grant.md section 1.1).
const Version = 3

// ApplicationWorkloadForward is the only application a customer grant names.
const ApplicationWorkloadForward = "workload-forward"

// ScopeStandard selects the customer issuer class.
const (
	ScopeStandard = "standard"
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

// ICEServer describes a STUN or TURN server.
type ICEServer = transportcfg.ICEServer

// Paths states whether the customer grant allows TURN relay paths.
type Paths struct {
	Relay bool `cbor:"relay" json:"relay"`
}

// Limits are enforced by the device.
type Limits struct {
	Mbps    int `cbor:"mbps" json:"mbps"`
	Streams int `cbor:"streams" json:"streams"`
}

// Liveness carries the signed bounds resolved by grant verification.
type Liveness = transportcfg.Liveness

var (
	LivenessFast    = transportcfg.LivenessFast
	LivenessEconomy = transportcfg.LivenessEconomy
)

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
type SignedGrant = sessionpolicy.Credential

// Marshal uses the common bounded deterministic wire codec.
func Marshal(v any) ([]byte, error)         { return wirecodec.Marshal(v) }
func Unmarshal(b []byte, v any) error       { return wirecodec.Unmarshal(b, v) }
func UnmarshalStrict(b []byte, v any) error { return wirecodec.UnmarshalStrict(b, v) }

// Err values for callers that map failures to wire codes.
var (
	ErrInvalid       = errors.New("grant invalid")
	ErrExpired       = sessionpolicy.ErrExpired
	ErrUnknown       = errors.New("grant issuer unknown")
	ErrTargetDenied  = sessionpolicy.ErrTargetDenied
	ErrLimitExceeded = sessionpolicy.ErrLimitExceeded
)

// Bad returns an error wrapping ErrInvalid.
func Bad(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

func bad(format string, a ...any) error { return Bad(format, a...) }

// KID derives the key id from the public key: first 8 bytes of
// sha256(ed25519 || mldsa65), hex.
func KID(pub identity.PublicKey) string {
	h := sha256.New()
	h.Write(pub.Ed25519)
	h.Write(pub.MLDSA65)
	return hex.EncodeToString(h.Sum(nil)[:8])
}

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
