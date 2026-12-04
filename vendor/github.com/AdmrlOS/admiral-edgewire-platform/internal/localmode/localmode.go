// Package localmode implements the private local mode objects of a
// standalone (unclaimed) device (standalone-build Addendum D4): the build's
// local root, the local credential (body v1) signed by the root key itself,
// the root-signed min_nbf revocation floor, the device's self-signed local
// certificate, the mutual Auth exchange on ALPN admrl-local and the keyed
// discovery labels.
//
// The wire constants mirror admrl-core api/localmode v0.1.7; this module
// does not depend on admrl-core (TestConstantsMatchContract pins them).
//
// Internal: imported only by the local facade; never by the customer path
// or rescue, and it never links rescue (internal/layering).
package localmode

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/internal/customer/grant"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/customer/trustchain"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/identity"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/session"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/sigalg"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/wirecodec"
	"github.com/fxamacker/cbor/v2"
)

// Wire constants (admrl-core api/localmode v0.1.7).
const (
	ALPN              = "admrl-local"
	DomainCredential  = "admrl-local-cred"
	DomainAuth        = "admrl-local-auth"
	DomainDevice      = "admrl-local-device"
	DomainMinNBF      = "admrl-local-minnbf"
	BuildLabelDomain  = "admrl-local-build-v1"
	DeviceLabelDomain = "admrl-local-device-v1"
	SIDPrefix         = "ll_"
	RootVersion       = 1

	// Exporter labels of the session id and the Auth transcript (this
	// module's, like rescue LAN's; not in the admrl-core contract).
	SIDLabel  = "admrl local sid"
	AuthLabel = "admrl local auth"

	Version = 1
	// VersionTagged is the device certificate body of a device whose key is
	// not ML-DSA-65: device_pub in the tagged form {ed25519, pq: {alg, key}},
	// self-signed in a version 2 envelope {kid, body, sigs}. Every other
	// object, and the certificate of an ML-DSA-65 device, is Version.
	VersionTagged = 2
)

// Bounds.
const (
	DefaultCredentialTTL = 30 * 24 * time.Hour
	MaxCredentialTTL     = 365 * 24 * time.Hour
	MaxLifetime          = int64(MaxCredentialTTL / time.Second)
	MaxCredentialDevs    = 256
	MaxSignedBytes       = 32 << 10
	MaxAuthMessage       = 96 << 10
	Skew                 = trustchain.Skew // 30 s
	SIDExportLen         = 10
	AuthExportLen        = 64
	DefaultLANPort       = 47740
	backdate             = 60
)

// Signed is the envelope (SDK spec/trust.md SignedObject).
type Signed = trustchain.SignedObject

// Errors. Every rejection wraps exactly one of these.
var (
	ErrMalformed   = errors.New("localmode: malformed object")
	ErrUntrusted   = errors.New("localmode: not signed by the pinned local root")
	ErrSignature   = errors.New("localmode: bad signature")
	ErrBounds      = errors.New("localmode: field out of bounds")
	ErrNotYetValid = errors.New("localmode: not yet valid")
	ErrExpired     = errors.New("localmode: expired")
	ErrRevoked     = errors.New("localmode: revoked")
	ErrScope       = errors.New("localmode: device not covered")
)

// Code maps a rejection to the close code the device sends (rescue LAN
// mapping: expired GRANT_EXPIRED, revoked REVOKED, everything else
// GRANT_INVALID).
func Code(err error) session.ErrorCode {
	switch {
	case errors.Is(err, ErrExpired):
		return session.GrantExpired
	case errors.Is(err, ErrRevoked):
		return session.Revoked
	}
	return session.GrantInvalid
}

func fail(sentinel error, format string, a ...any) error {
	return fmt.Errorf("%w: %s", sentinel, fmt.Sprintf(format, a...))
}

var (
	idRe  = regexp.MustCompile(`^ll_[0-9a-f]{20}$`)
	kidRe = regexp.MustCompile(`^lr_[0-9a-f]{16}$`)
)

// ValidID reports whether s is a local credential or session id.
func ValidID(s string) bool { return idRe.MatchString(s) }

// ValidKID reports whether s is a local root kid.
func ValidKID(s string) bool { return kidRe.MatchString(s) }

// KIDOf is "lr_" + hex(sha256(ed25519 || mldsa65)[0:8]) (identity.KeyID).
func KIDOf(p identity.PublicKey) string { return "lr_" + identity.KeyID(p) }

// Fingerprint is the first 16 bytes of identity.Hash (sha256(ed25519 || mldsa65)) in four
// groups of 8 hex digits.
func Fingerprint(p identity.PublicKey) string {
	h := identity.Hash(p)
	s := hex.EncodeToString(h[:16])
	return s[0:8] + "-" + s[8:16] + "-" + s[16:24] + "-" + s[24:32]
}

// NewID returns a fresh ll_ id.
func NewID() (string, error) {
	b := make([]byte, 10)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return SIDPrefix + hex.EncodeToString(b), nil
}

// Root is local-root.json (admrl-core localmode.Root, same fields and JSON
// names, so a struct conversion is the only glue a consumer needs).
type Root struct {
	Version   int    `json:"version"`
	KID       string `json:"kid"`
	Ed25519   []byte `json:"ed25519"`
	MLDSA65   []byte `json:"mldsa65"`
	DiscBuild []byte `json:"disc_build"`
}

// Pub is the root's public key.
func (r Root) Pub() identity.PublicKey {
	return identity.PublicKey{Ed25519: append([]byte(nil), r.Ed25519...), MLDSA65: append([]byte(nil), r.MLDSA65...)}
}

// Validate checks the shape, the key and that KID matches it.
func (r Root) Validate() error {
	switch {
	case r.Version != RootVersion:
		return fail(ErrBounds, "root version %d", r.Version)
	case r.Pub().Validate() != nil:
		return fail(ErrBounds, "bad root public key")
	case len(r.DiscBuild) != 16:
		return fail(ErrBounds, "disc_build must be 16 bytes")
	case r.KID != KIDOf(r.Pub()):
		return fail(ErrBounds, "root kid does not match the key")
	}
	return nil
}

// signObject signs body under domain with k; the envelope names kid.
func signObject(k *identity.Keypair, domain, kid string, body []byte) (Signed, error) {
	sig, err := k.Sign(append([]byte(domain), body...))
	if err != nil {
		return Signed{}, err
	}
	o := Signed{KID: kid, Body: body, SigEd25519: sig.Ed25519, SigMLDSA65: sig.MLDSA65}
	if sig.PQ != nil { // a version 1 envelope has an ML-DSA-65 field only
		o = Signed{KID: kid, Body: body, Sigs: []sigalg.Sig{{Alg: sigalg.Ed25519, KID: kid, Sig: sig.Ed25519}, {Alg: sig.PQ.Alg, KID: kid, Sig: sig.PQ.Sig}}}
	}
	return o, checkSize(o)
}

// verifyObject checks o under domain with pub in the envelope form the key
// calls for: version 1 for an ML-DSA-65 key, version 2 (a signature by kid
// for the Ed25519 and the post-quantum half) for any other.
func verifyObject(o Signed, domain string, pub identity.PublicKey) error {
	if pub.Alg() == sigalg.MLDSA65 {
		return o.VerifyDomain(domain, pub) // refuses a version 2 envelope
	}
	if o.Sigs == nil || len(o.SigEd25519) > 0 || len(o.SigMLDSA65) > 0 {
		return fmt.Errorf("envelope form does not match the %s key", pub.Alg())
	}
	keys := []sigalg.Key{{Alg: sigalg.Ed25519, Key: pub.Ed25519}, {Alg: pub.Alg(), Key: pub.PQBytes()}}
	return sigalg.VerifyAll(keys, o.KID, append([]byte(domain), o.Body...), o.Sigs)
}

func checkSize(o Signed) error {
	b, err := o.Encode()
	if err != nil || len(b) > MaxSignedBytes {
		return fail(ErrMalformed, "envelope too large or unencodable")
	}
	return nil
}

func isArray(v cbor.RawMessage) bool { return len(v) > 0 && v[0]>>5 == 4 }

// pubShape requires key to be {ed25519, mldsa65}, or {ed25519, pq: {alg,
// key}} when tagged.
func pubShape(raw map[string]cbor.RawMessage, key string, tagged bool) error {
	v, ok := raw[key]
	if !ok {
		return nil // StrictDecode reports the missing key
	}
	if err := identity.CheckEncoding(v, tagged); err != nil {
		return fail(ErrMalformed, "%s: %v", key, err)
	}
	return nil
}

// ---- credential ----

// Credential is the local credential body v1 (Addendum D4.3), signed by
// the build's root key directly (no issuer chain). Devs empty means any
// device pinning this root.
type Credential struct {
	V         uint64             `cbor:"v" json:"v"`
	ID        string             `cbor:"id" json:"id"`
	RootKID   string             `cbor:"root_kid" json:"root_kid"`
	HolderPub identity.PublicKey `cbor:"holder_pub" json:"holder_pub"`
	Devs      []string           `cbor:"devs" json:"devs"`
	NBF       int64              `cbor:"nbf" json:"nbf"`
	EXP       int64              `cbor:"exp" json:"exp"`
}

var credKeys = []string{"v", "id", "root_kid", "holder_pub", "devs", "nbf", "exp"}

// DecodeCredential strictly decodes a body: exactly the v1 keys, correct
// types, deterministic encoding, at most MaxSignedBytes.
func DecodeCredential(body []byte) (*Credential, error) {
	if len(body) > MaxSignedBytes {
		return nil, fail(ErrMalformed, "body of %d bytes", len(body))
	}
	var raw map[string]cbor.RawMessage
	if err := wirecodec.Unmarshal(body, &raw); err != nil {
		return nil, fail(ErrMalformed, "%v", err)
	}
	if v, ok := raw["devs"]; ok && !isArray(v) {
		return nil, fail(ErrMalformed, "devs must be an array")
	}
	if err := pubShape(raw, "holder_pub", false); err != nil {
		return nil, err
	}
	var c Credential
	if err := trustchain.StrictDecode(body, &c, credKeys...); err != nil {
		return nil, fail(ErrMalformed, "%v", err)
	}
	return &c, nil
}

// Check is the body rules (no signature, no time).
func (c *Credential) Check() error {
	switch {
	case c.V != Version:
		return fail(ErrBounds, "v %d", c.V)
	case !idRe.MatchString(c.ID):
		return fail(ErrBounds, "bad id")
	case !kidRe.MatchString(c.RootKID):
		return fail(ErrBounds, "bad root_kid")
	case c.HolderPub.Validate() != nil || c.HolderPub.Tagged(): // client keys stay ML-DSA-65
		return fail(ErrBounds, "bad holder_pub")
	case len(c.Devs) > MaxCredentialDevs:
		return fail(ErrBounds, "%d devs", len(c.Devs))
	case c.NBF <= 0 || c.EXP <= c.NBF || c.EXP-c.NBF > MaxLifetime:
		return fail(ErrBounds, "validity %d..%d", c.NBF, c.EXP)
	}
	for i, d := range c.Devs {
		if !grant.ValidUUID(d) || (i > 0 && c.Devs[i-1] >= d) {
			return fail(ErrBounds, "devs not sorted, unique and valid at %d", i)
		}
	}
	return nil
}

// Covers reports whether the credential admits device dev.
func (c *Credential) Covers(dev string) bool {
	if len(c.Devs) == 0 {
		return true
	}
	for _, d := range c.Devs {
		if d == dev {
			return true
		}
	}
	return false
}

// Admit is the live part of device admission: nbf at or above min_nbf
// (REVOKED otherwise) and the device covered.
func (c *Credential) Admit(dev string, minNBF int64) error {
	if c.NBF < minNBF {
		return fail(ErrRevoked, "nbf %d below min_nbf %d", c.NBF, minNBF)
	}
	if !c.Covers(dev) {
		return fail(ErrScope, "credential does not cover device %s", dev)
	}
	return nil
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

// VerifyCredential verifies o against the pinned root key: envelope size,
// strict body, the envelope and body naming the root's kid, both
// signatures under DomainCredential, the body rules and validity at now
// (30 s skew). Revocation (min_nbf) and device coverage are Admit's.
func VerifyCredential(rootPub identity.PublicKey, o Signed, now time.Time) (*Credential, error) {
	if rootPub.Validate() != nil {
		return nil, fail(ErrUntrusted, "no pinned root")
	}
	if err := checkSize(o); err != nil {
		return nil, err
	}
	c, err := DecodeCredential(o.Body)
	if err != nil {
		return nil, err
	}
	kid := KIDOf(rootPub)
	if o.KID != kid || c.RootKID != kid {
		return nil, fail(ErrUntrusted, "credential names root %q", c.RootKID)
	}
	if err := o.VerifyDomain(DomainCredential, rootPub); err != nil {
		return nil, fail(ErrSignature, "%v", err)
	}
	if err := c.Check(); err != nil {
		return nil, err
	}
	if err := checkTime(c.NBF, c.EXP, now); err != nil {
		return nil, err
	}
	return c, nil
}

// CredentialParams is what the root holder grants. ID is generated when
// empty, Devs are sorted here, TTL defaults to 30 d and is clamped to 1 y.
type CredentialParams struct {
	ID        string
	HolderPub identity.PublicKey
	Devs      []string
	TTL       time.Duration
	Now       time.Time // zero: wall clock
}

// MintCredential signs a credential with the root key (nbf backdated 60 s).
func MintCredential(root *identity.Keypair, p CredentialParams) (Signed, *Credential, error) {
	if root == nil {
		return Signed{}, nil, errors.New("localmode: no root key")
	}
	if p.ID == "" {
		id, err := NewID()
		if err != nil {
			return Signed{}, nil, err
		}
		p.ID = id
	}
	now := p.Now
	if now.IsZero() {
		now = time.Now()
	}
	ttl := p.TTL
	if ttl <= 0 {
		ttl = DefaultCredentialTTL
	}
	n := int64(ttl / time.Second)
	if n > MaxLifetime-backdate {
		n = MaxLifetime - backdate
	}
	devs := sortedCopy(p.Devs)
	c := Credential{V: Version, ID: p.ID, RootKID: KIDOf(root.Public()), HolderPub: p.HolderPub, Devs: devs, NBF: now.Unix() - backdate, EXP: now.Unix() + n}
	if err := c.Check(); err != nil {
		return Signed{}, nil, err
	}
	b, err := wirecodec.Marshal(c)
	if err != nil {
		return Signed{}, nil, err
	}
	o, err := signObject(root, DomainCredential, c.RootKID, b)
	if err != nil {
		return Signed{}, nil, err
	}
	return o, &c, nil
}

func sortedCopy(v []string) []string {
	out := append([]string{}, v...)
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// ---- min_nbf (revoke-all) ----

// MinNBF is the root-signed revocation floor body v1: credentials with
// nbf below min_nbf are refused (REVOKED).
type MinNBF struct {
	V       uint64 `cbor:"v" json:"v"`
	RootKID string `cbor:"root_kid" json:"root_kid"`
	MinNBF  int64  `cbor:"min_nbf" json:"min_nbf"`
}

// maxMinNBF bounds min_nbf to a sane Unix time (year 2286).
const maxMinNBF = 1 << 33

// MintMinNBF signs a revocation floor with the root key.
func MintMinNBF(root *identity.Keypair, minNBF int64) (Signed, error) {
	if root == nil || minNBF <= 0 || minNBF >= maxMinNBF {
		return Signed{}, fail(ErrBounds, "min_nbf %d", minNBF)
	}
	m := MinNBF{V: Version, RootKID: KIDOf(root.Public()), MinNBF: minNBF}
	b, err := wirecodec.Marshal(m)
	if err != nil {
		return Signed{}, err
	}
	return signObject(root, DomainMinNBF, m.RootKID, b)
}

// VerifyMinNBF verifies a revocation floor against the pinned root and
// returns min_nbf. The device keeps the maximum it has seen.
func VerifyMinNBF(rootPub identity.PublicKey, o Signed) (int64, error) {
	if rootPub.Validate() != nil {
		return 0, fail(ErrUntrusted, "no pinned root")
	}
	if err := checkSize(o); err != nil {
		return 0, err
	}
	var m MinNBF
	if err := trustchain.StrictDecode(o.Body, &m, "v", "root_kid", "min_nbf"); err != nil {
		return 0, fail(ErrMalformed, "%v", err)
	}
	kid := KIDOf(rootPub)
	if o.KID != kid || m.RootKID != kid {
		return 0, fail(ErrUntrusted, "min_nbf names root %q", m.RootKID)
	}
	if err := o.VerifyDomain(DomainMinNBF, rootPub); err != nil {
		return 0, fail(ErrSignature, "%v", err)
	}
	if m.V != Version || m.MinNBF <= 0 || m.MinNBF >= maxMinNBF {
		return 0, fail(ErrBounds, "min_nbf %d", m.MinNBF)
	}
	return m.MinNBF, nil
}

// ---- device certificate ----

// DeviceCert is the device's self-signed local certificate body v1
// (domain admrl-local-device): it binds the device id to its identity key
// and the build root it pins. It proves nothing on its own; the client
// pins dev -> device_pub on first contact (TOFU).
type DeviceCert struct {
	V         uint64             `cbor:"v" json:"v"`
	Dev       string             `cbor:"dev" json:"dev"`
	DevicePub identity.PublicKey `cbor:"device_pub" json:"device_pub"`
	RootKID   string             `cbor:"root_kid" json:"root_kid"`
	LANPort   uint16             `cbor:"lan_port" json:"lan_port"`
	NBF       int64              `cbor:"nbf" json:"nbf"`
}

var certKeys = []string{"v", "dev", "device_pub", "root_kid", "lan_port", "nbf"}

// certVersion is the device certificate version for a device key.
func certVersion(pub identity.PublicKey) uint64 {
	if pub.Alg() == sigalg.MLDSA65 {
		return Version
	}
	return VersionTagged
}

func (c *DeviceCert) check() error {
	switch {
	case c.V != Version && c.V != VersionTagged:
		return fmt.Errorf("%w: %w", ErrBounds, &grant.VersionError{Object: "local device certificate", V: c.V})
	case !grant.ValidUUID(c.Dev):
		return fail(ErrBounds, "bad dev")
	case c.DevicePub.Validate() != nil || c.V != certVersion(c.DevicePub) || c.DevicePub.Tagged() != (c.V == VersionTagged):
		return fail(ErrBounds, "bad device_pub")
	case !kidRe.MatchString(c.RootKID):
		return fail(ErrBounds, "bad root_kid")
	case c.LANPort == 0:
		return fail(ErrBounds, "bad lan_port")
	case c.NBF <= 0:
		return fail(ErrBounds, "bad nbf")
	}
	return nil
}

// MintDeviceCert self-signs a device certificate with the device key: Version
// for an ML-DSA-65 key, VersionTagged for any other.
func MintDeviceCert(key *identity.Keypair, dev, rootKID string, port uint16, nbf int64) (Signed, *DeviceCert, error) {
	if key == nil {
		return Signed{}, nil, errors.New("localmode: no device key")
	}
	pub := key.Public()
	if l, ok := pub.LegacyForm(); ok {
		pub = l
	} else {
		pub = pub.TaggedForm()
	}
	c := DeviceCert{V: certVersion(pub), Dev: dev, DevicePub: pub, RootKID: rootKID, LANPort: port, NBF: nbf}
	if err := c.check(); err != nil {
		return Signed{}, nil, err
	}
	b, err := wirecodec.Marshal(c)
	if err != nil {
		return Signed{}, nil, err
	}
	o, err := signObject(key, DomainDevice, grant.KID(c.DevicePub), b)
	if err != nil {
		return Signed{}, nil, err
	}
	return o, &c, nil
}

// VerifyDeviceCert strictly decodes a device certificate and checks its
// self-signature and that it pins rootKID.
func VerifyDeviceCert(o Signed, rootKID string) (*DeviceCert, error) {
	if err := checkSize(o); err != nil {
		return nil, err
	}
	var raw map[string]cbor.RawMessage
	if err := wirecodec.Unmarshal(o.Body, &raw); err != nil {
		return nil, fail(ErrMalformed, "%v", err)
	}
	var v uint64
	if wirecodec.Unmarshal(raw["v"], &v) == nil && v != Version && v != VersionTagged {
		return nil, fmt.Errorf("%w: %w", ErrBounds, &grant.VersionError{Object: "local device certificate", V: v})
	}
	if err := pubShape(raw, "device_pub", v == VersionTagged); err != nil {
		return nil, err
	}
	var c DeviceCert
	if err := trustchain.StrictDecode(o.Body, &c, certKeys...); err != nil {
		return nil, fail(ErrMalformed, "%v", err)
	}
	if err := c.check(); err != nil {
		return nil, err
	}
	if o.KID != grant.KID(c.DevicePub) {
		return nil, fail(ErrMalformed, "envelope kid is not the device key's")
	}
	if err := verifyObject(o, DomainDevice, c.DevicePub); err != nil {
		return nil, fail(ErrSignature, "%v", err)
	}
	if c.RootKID != rootKID {
		return nil, fail(ErrUntrusted, "device pins root %q", c.RootKID)
	}
	return &c, nil
}
