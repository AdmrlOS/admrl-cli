package issuer

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/internal/customer/grant"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/customer/lancred"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/customer/trustchain"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/identity"
	"github.com/AdmrlOS/admiral-edgewire-platform/meter"
)

// ErrNoCertifiedKey means no root-certified standard key may sign a LAN
// object now. LAN verifiers refuse legacy (uncertified) signers
// (spec/lan.md section 1), so a legacy-only issuer cannot mint them.
var ErrNoCertifiedKey = errors.New("issuer: no certified standard key may sign LAN objects")

// lanBackdate is nbf = now - 60 (spec/lan.md sections 2.2 and 3.1).
const lanBackdate = 60

// LANObject is a minted LAN object with the issuer certificate of its
// signing key, to send with it (spec/lan.md section 1, "carrying the
// certificate"). EXP is the possibly clamped exp.
type LANObject struct {
	Signed     lancred.Signed
	IssuerCert trustchain.SignedObject
	EXP        int64
}

// DeviceCertParams is what the backend decided for a device certificate
// (spec/lan.md section 2.2). TTL is min(org lan_max_ttl + 1 d, 31 d); exp is
// further clamped to 31 d and to the signing issuer certificate.
type DeviceCertParams struct {
	Dev, Org, Fleet string
	DevicePub       identity.PublicKey
	Disc            []byte // 16 random bytes per (device, org)
	LANPort         uint16 // 0 = 47740
	TTL             time.Duration
}

// LANCredentialParams is what the backend authorised for a LAN credential
// (spec/lan.md section 3.2). ID is generated when empty. Targets, Devs and
// Fleets are sorted here. TTL is clamped to 30 d and the issuer certificate.
type LANCredentialParams struct {
	ID, Org, Principal string
	HolderPub          identity.PublicKey
	Devs, Fleets       []string
	Targets            []string
	Preset             string // default "default"
	Limits             lancred.Limits
	TTL                time.Duration
}

// Now is the issuer's clock (Config.Now).
func (i *Issuer) Now() time.Time { return i.c.Now() }

// CertifiedSigner is SignerFor restricted to root-certified keys: legacy
// keys count only through their certificates, Signer.Cert is always set and
// Signer.EXP is clamped to that certificate. Offline verifiers (LAN objects
// of any scope) accept certified signers only. It fails with
// ErrNoCertifiedKey when no certified key of scope may sign now.
func (i *Issuer) CertifiedSigner(scope string, now time.Time, exp int64) (Signer, error) {
	revoked, err := revokedKIDs(i.c.Revocations, now)
	if err != nil {
		return Signer{}, err
	}
	var certified []*key
	for _, k := range i.keys {
		if len(k.certs) > 0 {
			c := *k
			c.Legacy = false
			certified = append(certified, &c)
		}
	}
	s, err := selectKey(certified, revoked, scope, now, exp)
	if err != nil || s.Cert == nil {
		return Signer{}, ErrNoCertifiedKey
	}
	return s, nil
}

// lanSigner picks the certified standard key for an object requested to
// expire at exp, clamping exp to its certificate (spec/lan.md section 1).
func (i *Issuer) lanSigner(now time.Time, exp int64) (*lancred.Issuer, int64, error) {
	s, err := i.CertifiedSigner(grant.ScopeStandard, now, exp)
	if err != nil {
		return nil, 0, err
	}
	li, err := lancred.NewIssuer(s.Issuer.Key, *s.Cert)
	if err != nil {
		return nil, 0, err
	}
	if s.EXP > li.Cert.EXP {
		s.EXP = li.Cert.EXP
	}
	return li, s.EXP, nil
}

func lanTTL(ttl, def time.Duration, max int64) int64 {
	if ttl <= 0 {
		ttl = def
	}
	n := int64(ttl / time.Second)
	if n > max-lanBackdate {
		n = max - lanBackdate
	}
	return n
}

// lanForm is the body version for pub (v2 unless ML-DSA-65) with pub in that
// version's form, as lancred.Issuer signs it; the returned body matches the
// signed one.
func lanForm(pub identity.PublicKey) (uint64, identity.PublicKey) {
	if l, ok := pub.LegacyForm(); ok {
		return lancred.Version, l
	}
	return lancred.VersionTagged, pub.TaggedForm()
}

// MintDeviceCert signs a device certificate with the certified standard
// key SignerFor would pick, exp clamped to its issuer certificate.
func (i *Issuer) MintDeviceCert(p DeviceCertParams) (*LANObject, *lancred.DeviceCert, error) {
	now := i.c.Now()
	t := now.Unix()
	port := uint64(p.LANPort)
	if port == 0 {
		port = lancred.DefaultLANPort
	}
	li, exp, err := i.lanSigner(now, t+lanTTL(p.TTL, lancred.MaxCertLifetime*time.Second, lancred.MaxCertLifetime))
	if err != nil {
		return nil, nil, err
	}
	v, pub := lanForm(p.DevicePub)
	c := lancred.DeviceCert{V: v, Dev: p.Dev, Org: p.Org, Fleet: p.Fleet, DevicePub: pub, Disc: append([]byte(nil), p.Disc...),
		LANPort: port, Scope: grant.ScopeStandard, NBF: t - lanBackdate, EXP: exp}
	o, err := li.SignCert(c)
	if err != nil {
		return nil, nil, err
	}
	return &LANObject{Signed: o, IssuerCert: li.IC, EXP: exp}, &c, nil
}

// NewLANCredentialID returns a fresh lc_ id (spec/lan.md section 3.1).
func NewLANCredentialID() (string, error) {
	b := make([]byte, 10)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "lc_" + hex.EncodeToString(b), nil
}

// MintLANCredential signs a LAN credential with the certified standard key
// SignerFor would pick; the returned EXP is the clamped expires_at. The
// backend persists the durable record (spec/lan.md section 7.1) before
// returning it to the caller.
func (i *Issuer) MintLANCredential(p LANCredentialParams) (*LANObject, *lancred.Credential, error) {
	now := i.c.Now()
	t := now.Unix()
	if p.ID == "" {
		id, err := NewLANCredentialID()
		if err != nil {
			return nil, nil, err
		}
		p.ID = id
	}
	if p.Preset == "" {
		p.Preset = grant.PresetDefault
	}
	li, exp, err := i.lanSigner(now, t+lanTTL(p.TTL, 7*24*time.Hour, lancred.MaxCredLifetime))
	if err != nil {
		return nil, nil, err
	}
	v, pub := lanForm(p.HolderPub)
	c := lancred.Credential{V: v, ID: p.ID, Application: grant.ApplicationWorkloadForward, Org: p.Org, Principal: p.Principal, Scope: grant.ScopeStandard,
		HolderPub: pub, Devs: grant.SortTargets(p.Devs), Fleets: grant.SortTargets(p.Fleets), Targets: grant.SortTargets(p.Targets), Preset: p.Preset,
		Limits: p.Limits, NBF: t - lanBackdate, EXP: exp}
	o, err := li.SignCred(c)
	if err != nil {
		return nil, nil, err
	}
	if c.Devs == nil {
		c.Devs = []string{}
	}
	if c.Fleets == nil {
		c.Fleets = []string{}
	}
	return &LANObject{Signed: o, IssuerCert: li.IC, EXP: exp}, &c, nil
}

// ownCertified returns the public key of one of this issuer's certified
// standard keys for kid and the latest exp of its certificates.
func (i *Issuer) ownCertified(kid string) (identity.PublicKey, int64, bool) {
	for _, k := range i.keys {
		if k.Issuer.KID != kid || k.scope != grant.ScopeStandard || len(k.certs) == 0 {
			continue
		}
		var naf int64
		for _, c := range k.certs {
			if c.body.EXP > naf {
				naf = c.body.EXP
			}
		}
		return k.Issuer.Key.Public(), naf, true
	}
	return identity.PublicKey{}, 0, false
}

// VerifyLANCredential checks a LAN credential this issuer signed: a
// certified standard key of its own, both signatures, the strict body and
// bounds, exp within the signing key's certificates, and validity at now.
// Revocation is the backend's record, not checked here.
func (i *Issuer) VerifyLANCredential(o lancred.Signed) (*lancred.Credential, error) {
	c, err := lancred.DecodeCredential(o.Body)
	if err != nil {
		return nil, err
	}
	pub, naf, ok := i.ownCertified(o.KID)
	if !ok {
		return nil, lancred.ErrUntrusted
	}
	if err := o.VerifyDomain(lancred.DomainCredential, pub); err != nil {
		return nil, lancred.ErrSignature
	}
	if err := c.Check(); err != nil {
		return nil, err
	}
	t := i.c.Now().Unix()
	if c.EXP > naf || t+lancred.Skew < c.NBF || t-lancred.Skew >= c.EXP {
		return nil, lancred.ErrExpired
	}
	return c, nil
}

// VerifyLANBinding is the backend's binding admission check (spec/lan.md
// section 7.3) minus the record lookup: the binding signature with its
// carried certificate's device_pub, and the certificate signed by one of
// this issuer's certified standard keys, including expired and revoked
// ones (the backend attributes bytes already carried). The caller checks
// the subject dev, cred_sha256 against edgewire_lan_credentials and
// cert.org == record.org.
func (i *Issuer) VerifyLANBinding(b meter.LANBinding) (*lancred.DeviceCert, error) {
	if _, err := meter.VerifyLANBinding(b); err != nil {
		return nil, err
	}
	return i.VerifyOwnDeviceCert(b.Cert)
}

// VerifyOwnDeviceCert checks that a device certificate was signed by one of
// this issuer's certified standard keys, including expired and revoked ones
// (records about sessions already carried), and that its body is valid. Time
// is not checked: admission of device records decides on that.
func (i *Issuer) VerifyOwnDeviceCert(o lancred.Signed) (*lancred.DeviceCert, error) {
	cert, err := lancred.DecodeDeviceCert(o.Body)
	if err != nil {
		return nil, err
	}
	pub, _, ok := i.ownCertified(o.KID)
	if !ok {
		return nil, lancred.ErrUntrusted
	}
	if err := o.VerifyDomain(lancred.DomainDeviceCert, pub); err != nil {
		return nil, lancred.ErrSignature
	}
	if err := cert.Check(); err != nil {
		return nil, err
	}
	return cert, nil
}
