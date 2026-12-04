// Package lancred implements the offline LAN objects of spec/lan.md: the
// device certificate and the LAN credential, both carried in the hybrid
// SignedObject envelope of spec/trust.md under their own signing domains, and
// their verification against certified standard issuer entries only.
//
// The package is neutral (no rescue policy, no root SDK imports) so the
// private platform can mirror it for the issuer and the device.
package lancred

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/internal/customer/grant"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/identity"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/customer/trustchain"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/wirecodec"
	"github.com/fxamacker/cbor/v2"
)

// Signing domains (spec/lan.md section 1).
const (
	DomainDeviceCert = "edgewire-device-cert"
	DomainCredential = "edgewire-lan-cred"
)

// Bounds (spec/lan.md sections 1 to 3). Version bodies carry their public
// key in the legacy form {ed25519, mldsa65}; VersionTagged bodies carry it in
// the tagged form {ed25519, pq} and are issued when the key is not ML-DSA-65.
const (
	Version         = 1
	VersionTagged   = 2
	MaxSignedBytes  = 32 << 10 // CBOR size of a LAN Signed envelope
	MaxCertLifetime = 2678400  // 31 d
	MaxCredLifetime = 2592000  // 30 d
	MaxDevs         = 256
	MaxFleets       = 16
	MaxSessions     = 16
	DiscLen         = 16
	DefaultLANPort  = 47740
	// Skew is the clock tolerance in seconds (spec/trust.md section 6).
	Skew = trustchain.Skew
)

// Signed is the envelope of spec/lan.md section 1 (the trust.md SignedObject).
type Signed = trustchain.SignedObject

// Errors. Every rejection wraps exactly one of these.
var (
	ErrMalformed   = errors.New("lancred: malformed object")
	ErrUntrusted   = errors.New("lancred: signer is not a certified standard issuer")
	ErrSignature   = errors.New("lancred: bad signature")
	ErrBounds      = errors.New("lancred: field out of bounds")
	ErrNotYetValid = errors.New("lancred: not yet valid")
	ErrExpired     = errors.New("lancred: expired")
	ErrRevoked     = errors.New("lancred: revoked")
	ErrScope       = errors.New("lancred: device not covered")
)

// Close codes of spec/wire.md section 9 used for LAN refusals.
const (
	CodeGrantInvalid = 1
	CodeGrantExpired = 2
	CodeRevoked      = 3
)

// Code maps a verification error to the close code a device sends
// (spec/lan.md section 4.1): expired -> GRANT_EXPIRED, revoked ->
// REVOKED, everything else GRANT_INVALID.
func Code(err error) uint16 {
	switch {
	case errors.Is(err, ErrExpired):
		return CodeGrantExpired
	case errors.Is(err, ErrRevoked):
		return CodeRevoked
	}
	return CodeGrantInvalid
}

func fail(sentinel error, format string, a ...any) error {
	return fmt.Errorf("%w: %s", sentinel, fmt.Sprintf(format, a...))
}

// DeviceCert is the device certificate body v1 or v2 (spec/lan.md section 2.1).
type DeviceCert struct {
	V         uint64             `cbor:"v" json:"v"`
	Dev       string             `cbor:"dev" json:"dev"`
	Org       string             `cbor:"org" json:"org"`
	Fleet     string             `cbor:"fleet" json:"fleet"`
	DevicePub identity.PublicKey `cbor:"device_pub" json:"device_pub"`
	Disc      []byte             `cbor:"disc" json:"disc"`
	LANPort   uint64             `cbor:"lan_port" json:"lan_port"`
	Scope     string             `cbor:"scope" json:"scope"`
	NBF       int64              `cbor:"nbf" json:"nbf"`
	EXP       int64              `cbor:"exp" json:"exp"`
}

// Limits of a LAN credential.
type Limits struct {
	Mbps     uint64 `cbor:"mbps" json:"mbps"`
	Streams  uint64 `cbor:"streams" json:"streams"`
	Sessions uint64 `cbor:"sessions" json:"sessions"`
}

// Credential is the LAN credential body v1 or v2 (spec/lan.md section 3.1).
type Credential struct {
	V           uint64             `cbor:"v" json:"v"`
	ID          string             `cbor:"id" json:"id"`
	Application string             `cbor:"application" json:"application"`
	Org         string             `cbor:"org" json:"org"`
	Principal   string             `cbor:"principal" json:"principal"`
	Scope       string             `cbor:"scope" json:"scope"`
	HolderPub   identity.PublicKey `cbor:"holder_pub" json:"holder_pub"`
	Devs        []string           `cbor:"devs" json:"devs"`
	Fleets      []string           `cbor:"fleets" json:"fleets"`
	Targets     []string           `cbor:"targets" json:"targets"`
	Preset      string             `cbor:"preset" json:"preset"`
	Limits      Limits             `cbor:"limits" json:"limits"`
	NBF         int64              `cbor:"nbf" json:"nbf"`
	EXP         int64              `cbor:"exp" json:"exp"`
}

var (
	certKeys = []string{"v", "dev", "org", "fleet", "device_pub", "disc", "lan_port", "scope", "nbf", "exp"}
	credKeys = []string{"v", "id", "application", "org", "principal", "scope", "holder_pub", "devs", "fleets", "targets", "preset", "limits", "nbf", "exp"}
	credIDRe = regexp.MustCompile(`^lc_[0-9a-f]{20}$`)
)

// DecodeSigned strictly decodes the CBOR form of a LAN envelope (at most
// MaxSignedBytes).
func DecodeSigned(b []byte) (Signed, error) {
	if len(b) > MaxSignedBytes {
		return Signed{}, fail(ErrMalformed, "object of %d bytes", len(b))
	}
	var o Signed
	if err := trustchain.StrictDecode(b, &o, "kid", "body", "sig_ed25519", "sig_mldsa65"); err != nil {
		return Signed{}, fail(ErrMalformed, "%v", err)
	}
	return o, nil
}

func checkSize(o Signed) error {
	b, err := o.Encode()
	if err != nil || len(b) > MaxSignedBytes {
		return fail(ErrMalformed, "envelope too large or unencodable")
	}
	return nil
}

// nested requires raw[key] to be a map with exactly keys.
func nested(raw map[string]cbor.RawMessage, key string, keys ...string) error {
	v, ok := raw[key]
	if !ok {
		return nil // reported by the strict decoder
	}
	var m map[string]cbor.RawMessage
	if err := wirecodec.Unmarshal(v, &m); err != nil || len(m) != len(keys) {
		return fail(ErrMalformed, "%s must be a map of %d keys", key, len(keys))
	}
	for _, k := range keys {
		if m[k] == nil {
			return fail(ErrMalformed, "%s lacks %q", key, k)
		}
	}
	return nil
}

// array requires raw[key] to be a CBOR array (not null).
func array(raw map[string]cbor.RawMessage, key string) error {
	if v, ok := raw[key]; ok && (len(v) == 0 || v[0]>>5 != 4) {
		return fail(ErrMalformed, "%s must be an array", key)
	}
	return nil
}

// pubKey requires raw[key] to be a public key map in the form of the body's
// version (raw["v"]); an absent key is reported by the strict decoder.
func pubKey(raw map[string]cbor.RawMessage, key string) error {
	v, ok := raw[key]
	if !ok {
		return nil
	}
	var ver uint64
	_ = wirecodec.Unmarshal(raw["v"], &ver)
	if err := identity.CheckEncoding(v, ver == VersionTagged); err != nil {
		return fail(ErrMalformed, "%s: %v", key, err)
	}
	return nil
}

// checkForm requires a known version whose key form matches pub.
func checkForm(v uint64, pub identity.PublicKey, object string) error {
	if v != Version && v != VersionTagged {
		return fmt.Errorf("%w: %w", ErrBounds, &grant.VersionError{Object: object, V: v})
	}
	if pub.Tagged() != (v == VersionTagged) {
		return fail(ErrBounds, "v %d with a key in the other form", v)
	}
	return nil
}

// versionFor is the body version for pub, with pub in that version's form.
func versionFor(pub identity.PublicKey) (uint64, identity.PublicKey) {
	if l, ok := pub.LegacyForm(); ok {
		return Version, l
	}
	return VersionTagged, pub.TaggedForm()
}

func decodeBody(body []byte, v any, keys []string, check func(map[string]cbor.RawMessage) error) error {
	var raw map[string]cbor.RawMessage
	if err := wirecodec.Unmarshal(body, &raw); err != nil {
		return fail(ErrMalformed, "%v", err)
	}
	if err := check(raw); err != nil {
		return err
	}
	if err := trustchain.StrictDecode(body, v, keys...); err != nil {
		return fail(ErrMalformed, "%v", err)
	}
	return nil
}

// DecodeDeviceCert strictly decodes a device certificate body.
func DecodeDeviceCert(body []byte) (*DeviceCert, error) {
	var c DeviceCert
	err := decodeBody(body, &c, certKeys, func(raw map[string]cbor.RawMessage) error {
		return pubKey(raw, "device_pub")
	})
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// DecodeCredential strictly decodes a LAN credential body.
func DecodeCredential(body []byte) (*Credential, error) {
	var c Credential
	err := decodeBody(body, &c, credKeys, func(raw map[string]cbor.RawMessage) error {
		for _, k := range []string{"devs", "fleets", "targets"} {
			if err := array(raw, k); err != nil {
				return err
			}
		}
		if err := nested(raw, "limits", "mbps", "streams", "sessions"); err != nil {
			return err
		}
		return pubKey(raw, "holder_pub")
	})
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// Check is spec/lan.md section 4.2 rule 2 without the time and issuer rules.
func (c *DeviceCert) Check() error {
	if err := checkForm(c.V, c.DevicePub, "device certificate"); err != nil {
		return err
	}
	switch {
	case c.Scope != grant.ScopeStandard:
		return fail(ErrBounds, "scope %q", c.Scope)
	case !grant.ValidUUID(c.Dev), !grant.ValidUUID(c.Org), c.Fleet != "" && !grant.ValidUUID(c.Fleet):
		return fail(ErrBounds, "bad dev, org or fleet")
	case len(c.Disc) != DiscLen:
		return fail(ErrBounds, "disc of %d bytes", len(c.Disc))
	case c.LANPort < 1 || c.LANPort > 65535:
		return fail(ErrBounds, "lan_port %d", c.LANPort)
	case c.DevicePub.Validate() != nil:
		return fail(ErrBounds, "bad device_pub")
	case c.NBF <= 0 || c.EXP <= c.NBF || c.EXP-c.NBF > MaxCertLifetime:
		return fail(ErrBounds, "validity %d..%d", c.NBF, c.EXP)
	}
	return nil
}

func sortedUUIDs(name string, v []string, max int) error {
	if len(v) > max {
		return fail(ErrBounds, "%d %s", len(v), name)
	}
	for i, s := range v {
		if !grant.ValidUUID(s) || (i > 0 && v[i-1] >= s) {
			return fail(ErrBounds, "%s not sorted unique lower-case UUIDs at %d", name, i)
		}
	}
	return nil
}

// checkTargets is grant.md 1.1 targets (1..32, sorted, unique, not reserved).
func checkTargets(t []string) error {
	if len(t) == 0 || len(t) > grant.MaxTargets {
		return fail(ErrBounds, "targets count %d", len(t))
	}
	for i, n := range t {
		if !grant.ValidTargetName(n) || n == "ssh" || n == "exec" || n == "debug" || (i > 0 && t[i-1] >= n) {
			return fail(ErrBounds, "bad, reserved or unsorted target %q", n)
		}
	}
	return nil
}

// Check is spec/lan.md section 4.1 rules 3 and 4 (formats and lifetime).
func (c *Credential) Check() error {
	if err := checkForm(c.V, c.HolderPub, "LAN credential"); err != nil {
		return err
	}
	switch {
	case c.Application != grant.ApplicationWorkloadForward:
		return fail(ErrBounds, "application %q", c.Application)
	case c.Scope != grant.ScopeStandard:
		return fail(ErrBounds, "scope %q", c.Scope)
	case !credIDRe.MatchString(c.ID):
		return fail(ErrBounds, "bad id")
	case !grant.ValidUUID(c.Org):
		return fail(ErrBounds, "bad org")
	case !grant.ValidPrincipal(c.Principal):
		return fail(ErrBounds, "bad principal")
	case c.HolderPub.Validate() != nil:
		return fail(ErrBounds, "bad holder_pub")
	case len(c.Devs) == 0 && len(c.Fleets) == 0:
		return fail(ErrBounds, "devs and fleets both empty")
	case c.Limits.Streams > grant.MaxStreams || c.Limits.Sessions < 1 || c.Limits.Sessions > MaxSessions:
		return fail(ErrBounds, "bad limits")
	case c.NBF <= 0 || c.EXP <= c.NBF || c.EXP-c.NBF > MaxCredLifetime:
		return fail(ErrBounds, "validity %d..%d", c.NBF, c.EXP)
	}
	if err := sortedUUIDs("devs", c.Devs, MaxDevs); err != nil {
		return err
	}
	if err := sortedUUIDs("fleets", c.Fleets, MaxFleets); err != nil {
		return err
	}
	if err := checkTargets(c.Targets); err != nil {
		return err
	}
	if _, err := c.Params(); err != nil {
		return fail(ErrBounds, "%v", err)
	}
	return nil
}

// Params resolves the credential's preset and limits (no overrides in v1).
func (c *Credential) Params() (grant.Params, error) {
	if c.Limits.Mbps > 1<<31 || c.Limits.Streams > grant.MaxStreams {
		return grant.Params{}, errors.New("limits out of range")
	}
	return grant.Resolve(c.Preset, grant.TransportParams{}, grant.Limits{Mbps: int(c.Limits.Mbps), Streams: int(c.Limits.Streams)}) // #nosec G115 -- bounded above
}

// Covers is spec/lan.md section 4.1 rule 6: same organisation and the
// device or its certified fleet in scope.
func (c *Credential) Covers(cert *DeviceCert) bool {
	if c.Org != cert.Org {
		return false
	}
	for _, d := range c.Devs {
		if d == cert.Dev {
			return true
		}
	}
	if cert.Fleet != "" {
		for _, f := range c.Fleets {
			if f == cert.Fleet {
				return true
			}
		}
	}
	return false
}

// HasTarget reports whether target is in the credential.
func (c *Credential) HasTarget(target string) bool {
	for _, t := range c.Targets {
		if t == target {
			return true
		}
	}
	return false
}

// Admit is the device half of spec/lan.md section 4.1 rules 5 (revocation)
// and 6 for a credential that verified (VerifyCredential). revoked may be nil.
func (c *Credential) Admit(cert *DeviceCert, minNBF int64, revoked func(id string) bool) error {
	if c.NBF < minNBF {
		return fail(ErrRevoked, "nbf %d below min_nbf %d", c.NBF, minNBF)
	}
	if revoked != nil && revoked(c.ID) {
		return fail(ErrRevoked, "credential %s", c.ID)
	}
	if !c.Covers(cert) {
		return fail(ErrScope, "credential does not cover device %s", cert.Dev)
	}
	return nil
}

// Issuer signs LAN objects with a certified issuer key (tests and the
// private issuer; the SDK runtime never signs).
type Issuer struct {
	Key  *identity.Keypair
	Cert trustchain.IssuerCert // the key's certificate body
	IC   trustchain.SignedObject
}

// NewIssuer pairs a key with its issuer certificate.
func NewIssuer(k *identity.Keypair, ic trustchain.SignedObject) (*Issuer, error) {
	c, err := trustchain.DecodeCert(ic.Body)
	if err != nil {
		return nil, err
	}
	if c.KID != grant.KID(k.Public()) {
		return nil, fail(ErrBounds, "certificate is for kid %q", c.KID)
	}
	return &Issuer{Key: k, Cert: *c, IC: ic}, nil
}

func (i *Issuer) sign(domain string, body any, exp int64) (Signed, error) {
	if exp > i.Cert.EXP {
		return Signed{}, fail(ErrBounds, "exp %d beyond issuer certificate exp %d", exp, i.Cert.EXP)
	}
	b, err := wirecodec.Marshal(body)
	if err != nil {
		return Signed{}, err
	}
	o, err := trustchain.SignObject(i.Key, domain, b)
	if err != nil {
		return Signed{}, err
	}
	return o, checkSize(o)
}

// SignCert signs a device certificate; it refuses exp > IC.exp. A v1 or v2
// body gets the version its device key calls for (v2 unless ML-DSA-65).
func (i *Issuer) SignCert(c DeviceCert) (Signed, error) {
	if c.V == Version || c.V == VersionTagged {
		c.V, c.DevicePub = versionFor(c.DevicePub)
	}
	if err := c.Check(); err != nil {
		return Signed{}, err
	}
	return i.sign(DomainDeviceCert, c, c.EXP)
}

// SignCred signs a LAN credential; it refuses exp > IC.exp. nil lists are
// encoded as empty arrays. A v1 or v2 body gets the version its holder key
// calls for (v2 unless ML-DSA-65).
func (i *Issuer) SignCred(c Credential) (Signed, error) {
	if c.V == Version || c.V == VersionTagged {
		c.V, c.HolderPub = versionFor(c.HolderPub)
	}
	for _, p := range []*[]string{&c.Devs, &c.Fleets} {
		if *p == nil {
			*p = []string{}
		}
	}
	if err := c.Check(); err != nil {
		return Signed{}, err
	}
	return i.sign(DomainCredential, c, c.EXP)
}

// issuerKey resolves the signing key of o (spec/lan.md section 1): from the
// carried issuer certificate ic when present (verified against ch's roots
// and revocation state), else from a certified, bounded standard entry of
// ch's trust set. Legacy (uncertified or unbounded) and rescue entries never
// count.
func issuerKey(ch *trustchain.Chain, o Signed, ic *trustchain.SignedObject, now time.Time) (identity.PublicKey, int64, error) {
	if ch == nil {
		return identity.PublicKey{}, 0, fail(ErrUntrusted, "no trust chain")
	}
	t := now.Unix()
	if ic != nil {
		c, err := trustchain.DecodeCert(ic.Body)
		if err != nil || c.KID != o.KID {
			return identity.PublicKey{}, 0, fail(ErrUntrusted, "carried certificate is not for kid %q", o.KID)
		}
		cert, err := ch.VerifyCert(*ic, now)
		if err != nil {
			switch {
			case errors.Is(err, trustchain.ErrRevoked):
				return identity.PublicKey{}, 0, fail(ErrRevoked, "%v", err)
			case errors.Is(err, trustchain.ErrExpired):
				return identity.PublicKey{}, 0, fail(ErrExpired, "%v", err)
			}
			return identity.PublicKey{}, 0, fail(ErrUntrusted, "%v", err)
		}
		if cert.Scope != grant.ScopeStandard {
			return identity.PublicKey{}, 0, fail(ErrUntrusted, "scope %q", cert.Scope)
		}
		return cert.Pub, cert.EXP, nil
	}
	k, ok := ch.Store().Lookup(o.KID)
	if !ok || !k.Certified || k.Scope != grant.ScopeStandard || k.NotAfter == 0 {
		return identity.PublicKey{}, 0, fail(ErrUntrusted, "kid %q", o.KID)
	}
	if ch.State().Revoked[o.KID] > t-Skew {
		return identity.PublicKey{}, 0, fail(ErrRevoked, "kid %q", o.KID)
	}
	if (k.NotBefore != 0 && t+Skew < k.NotBefore) || t-Skew >= k.NotAfter {
		return identity.PublicKey{}, 0, fail(ErrExpired, "kid %q outside its window", o.KID)
	}
	return k.Pub, k.NotAfter, nil
}

func verifyEnvelope(ch *trustchain.Chain, o Signed, ic *trustchain.SignedObject, domain string, now time.Time) (identity.PublicKey, int64, error) {
	pub, naf, err := issuerKey(ch, o, ic, now)
	if err != nil {
		return identity.PublicKey{}, 0, err
	}
	if err := o.VerifyDomain(domain, pub); err != nil {
		return identity.PublicKey{}, 0, fail(ErrSignature, "%v", err)
	}
	return pub, naf, nil
}

func checkTime(nbf, exp int64, now time.Time) error {
	t := now.Unix()
	if t+Skew < nbf {
		return fail(ErrNotYetValid, "nbf %d", nbf)
	}
	if t-Skew >= exp {
		return fail(ErrExpired, "exp %d", exp)
	}
	return nil
}

// VerifyDeviceCert is spec/lan.md section 4.2 rules 1 to 3. Rules 4 to 6
// (device identity, organisation, discovery name, Auth) are the caller's.
func VerifyDeviceCert(ch *trustchain.Chain, o Signed, ic *trustchain.SignedObject, now time.Time) (*DeviceCert, error) {
	if err := checkSize(o); err != nil {
		return nil, err
	}
	c, err := DecodeDeviceCert(o.Body)
	if err != nil {
		return nil, err
	}
	_, naf, err := verifyEnvelope(ch, o, ic, DomainDeviceCert, now)
	if err != nil {
		return nil, err
	}
	if err := c.Check(); err != nil {
		return nil, err
	}
	if c.EXP > naf {
		return nil, fail(ErrBounds, "exp %d beyond issuer certificate exp %d", c.EXP, naf)
	}
	if err := checkTime(c.NBF, c.EXP, now); err != nil {
		return nil, err
	}
	return c, nil
}

// VerifyCredential is spec/lan.md section 4.1 rules 1 to 5 (time part) and
// returns the credential with its issuer key. Revocation, scope (Admit),
// targets, Auth and admission are the caller's.
func VerifyCredential(ch *trustchain.Chain, o Signed, ic *trustchain.SignedObject, now time.Time) (*Credential, identity.PublicKey, error) {
	if err := checkSize(o); err != nil {
		return nil, identity.PublicKey{}, err
	}
	c, err := DecodeCredential(o.Body)
	if err != nil {
		return nil, identity.PublicKey{}, err
	}
	pub, naf, err := verifyEnvelope(ch, o, ic, DomainCredential, now)
	if err != nil {
		return nil, identity.PublicKey{}, err
	}
	if err := c.Check(); err != nil {
		return nil, identity.PublicKey{}, err
	}
	if c.EXP > naf {
		return nil, identity.PublicKey{}, fail(ErrBounds, "exp %d beyond issuer certificate exp %d", c.EXP, naf)
	}
	if err := checkTime(c.NBF, c.EXP, now); err != nil {
		return nil, identity.PublicKey{}, err
	}
	return c, pub, nil
}

// BodyEqual reports whether two envelopes carry the same body.
func BodyEqual(a, b Signed) bool { return bytes.Equal(a.Body, b.Body) }
