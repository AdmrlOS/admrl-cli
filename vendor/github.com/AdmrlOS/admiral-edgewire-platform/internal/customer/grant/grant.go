// Package grant defines the signed EdgeWire customer grant (grant versions 3
// and 5, spec/grant.md): CBOR format, hybrid Ed25519 + ML-DSA-65 signing, the
// issuer trust store, verification and the successor rules for renewal,
// upgrade and shrink.
//
// The package also exports the low-level pieces (Issuer.SignRaw,
// TrustStore.VerifySignature, the field validators) that the internal rescue
// application uses for its own grant version. Customer code paths use Verify
// and Decode only, which accept versions 3 and 5 and nothing else.
package grant

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/identity"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/sessionpolicy"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/sigalg"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/transportcfg"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/wirecodec"
)

// Domain separates grant signatures from every other EdgeWire signature
// (spec/grant.md section 1: the signed v field separates payload schemas).
const Domain = "edgewire-grant"

// Customer grant versions (spec/grant.md section 1.1). Version 3 carries
// both keys in the legacy form {ed25519, mldsa65}; VersionTagged carries both
// in the tagged form {ed25519, pq: {alg, key}} and is used when either key is
// not ML-DSA-65. 4 is never a customer grant version (the frozen vectors pin
// it as unsupported).
const (
	Version       = 3
	VersionTagged = 5
)

// SupportedVersions lists the grant versions this implementation verifies,
// the value a client advertises in the session request `versions`.
func SupportedVersions() []int { return []int{Version, VersionTagged} }

// Supported reports whether v is a grant version this implementation verifies.
func Supported(v int) bool { return v == Version || v == VersionTagged }

// VersionFor is the grant version an issuer uses for these keys: VersionTagged
// when any key is not ML-DSA-65, else Version.
func VersionFor(keys ...identity.PublicKey) int {
	for _, k := range keys {
		if k.Alg() != sigalg.MLDSA65 {
			return VersionTagged
		}
	}
	return Version
}

// ErrUnsupportedVersion is wrapped by every refusal of an object version the
// verifier does not implement (grant, device certificate, LAN credential).
var ErrUnsupportedVersion = errors.New("unsupported object version")

// VersionError names the object and the version a verifier does not know. It
// unwraps to ErrUnsupportedVersion.
type VersionError struct {
	Object string
	V      uint64
}

func (e *VersionError) Error() string {
	return fmt.Sprintf("%s version %d is not supported", e.Object, e.V)
}
func (e *VersionError) Unwrap() error { return ErrUnsupportedVersion }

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
// sha256(ed25519 || mldsa65), hex, for an ML-DSA-65 key; first 8 bytes of
// identity.Fingerprint for any other algorithm (identity.KeyID).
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
//
// A grant of version 3 or VersionTagged gets the version its keys call for
// (VersionFor) and its keys in that version's form.
func (i *Issuer) Sign(g *Grant) (SignedGrant, error) {
	if g.ICEServers == nil {
		g.ICEServers = []ICEServer{}
	}
	if Supported(g.V) {
		g.formKeys()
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
	if sig.PQ != nil { // the envelope has an ML-DSA-65 field only
		return SignedGrant{}, fmt.Errorf("grant: issuer key is %s, want ML-DSA-65", i.Key.Alg())
	}
	return SignedGrant{KID: i.KID, Grant: grantBytes, SigEd: sig.Ed25519, SigMLDSA: sig.MLDSA65}, nil
}

// formKeys sets V from the keys and writes both keys in that version's form.
func (g *Grant) formKeys() {
	g.V = VersionFor(g.ClientPub, g.DevicePub)
	for _, k := range []*identity.PublicKey{&g.ClientPub, &g.DevicePub} {
		if g.V == VersionTagged {
			*k = k.TaggedForm()
		} else if l, ok := k.LegacyForm(); ok {
			*k = l
		}
	}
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
