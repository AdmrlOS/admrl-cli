// Package rescuelan implements the private rescue LAN objects: the rescue LAN
// credential (body v1), its verification against certified rescue-scope
// issuer entries only, device admission with the offline policy vetoes, the
// rescue LAN Auth message and the device-signed session record. It reuses the
// customer LAN envelope, device certificate and clock rules (lancred) but
// never their signing domains, scope or ALPN.
//
// Internal: it must never be copied into or imported by the public SDK or
// the customer path (internal/layering).
package rescuelan

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/internal/customer/lancred"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/customer/trustchain"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/identity"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/session"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/wirecodec"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/rescue"
	grant "github.com/AdmrlOS/admiral-edgewire-platform/internal/rescuegrant"
	"github.com/fxamacker/cbor/v2"
)

// Wire constants.
const (
	ALPN             = "admrl-rescue-lan"
	DomainCredential = "admrl-rescue-lan-cred"
	DomainAuth       = "admrl-rescue-lan-auth"
	DomainSession    = "admrl-rescue-lan-session"
	SIDLabel         = "admrl rescue lan sid"
	AuthLabel        = "admrl rescue lan auth"
	SIDPrefix        = "rl_"
	Scope            = grant.ScopeRescue
	Version          = 1
)

// Bounds (credential body section 2, lifetimes section 3).
const (
	MaxSignedBytes      = lancred.MaxSignedBytes // 32 KiB
	MaxDevs             = 64
	MaxFleets           = 4
	MaxServices         = 32
	MaxAdminLifetime    = 86400  // 24 h
	MaxLifetime         = 604800 // 7 d
	DefaultAdminTTL     = 12 * time.Hour
	DefaultTTL          = 24 * time.Hour
	Skew                = lancred.Skew
	SIDExportLen        = 10
	AuthExportLen       = 64
	MaxAuthMessage      = 96 << 10
	maxPrincipalLen     = 256
	principalUserPrefix = "user:"
)

// Applications (the cloud rescue set).
const (
	AppAdminSSH      = rescue.ApplicationAdminSSH
	AppAdminDebug    = rescue.ApplicationAdminDebug
	AppWorkloadExec  = rescue.ApplicationWorkloadExec
	AppWorkloadDev   = rescue.ApplicationWorkloadDev
	AppWorkloadFiles = rescue.ApplicationWorkloadFiles
)

// Signed is the envelope (spec/trust.md SignedObject).
type Signed = trustchain.SignedObject

// Errors. Every rejection wraps exactly one of these.
var (
	ErrMalformed   = errors.New("rescuelan: malformed object")
	ErrUntrusted   = errors.New("rescuelan: signer is not a certified rescue issuer")
	ErrSignature   = errors.New("rescuelan: bad signature")
	ErrBounds      = errors.New("rescuelan: field out of bounds")
	ErrNotYetValid = errors.New("rescuelan: not yet valid")
	ErrExpired     = errors.New("rescuelan: expired")
	ErrRevoked     = errors.New("rescuelan: revoked")
	ErrScope       = errors.New("rescuelan: device not covered")
	ErrDenied      = errors.New("rescuelan: application or service not covered")
	ErrVeto        = errors.New("rescuelan: refused by device policy")
)

// Code maps a rejection to the close code the device sends.
func Code(err error) session.ErrorCode {
	switch {
	case errors.Is(err, ErrExpired):
		return session.GrantExpired
	case errors.Is(err, ErrRevoked):
		return session.Revoked
	case errors.Is(err, ErrDenied):
		return session.TargetDenied
	case errors.Is(err, ErrVeto):
		return session.Disabled
	}
	return session.GrantInvalid
}

func fail(sentinel error, format string, a ...any) error {
	return fmt.Errorf("%w: %s", sentinel, fmt.Sprintf(format, a...))
}

// Credential is the rescue LAN credential body v1 (section 2).
type Credential struct {
	V          uint64             `cbor:"v" json:"v"`
	ID         string             `cbor:"id" json:"id"`
	Scope      string             `cbor:"scope" json:"scope"`
	Principal  string             `cbor:"principal" json:"principal"`
	Staff      bool               `cbor:"staff" json:"staff"`
	Org        string             `cbor:"org" json:"org"`
	HolderPub  identity.PublicKey `cbor:"holder_pub" json:"holder_pub"`
	Devs       []string           `cbor:"devs" json:"devs"`
	Fleets     []string           `cbor:"fleets" json:"fleets"`
	Apps       []string           `cbor:"apps" json:"apps"`
	Services   []string           `cbor:"services" json:"services"`
	DevMaxLife uint64             `cbor:"dev_max_life" json:"dev_max_life"`
	NBF        int64              `cbor:"nbf" json:"nbf"`
	EXP        int64              `cbor:"exp" json:"exp"`
}

var (
	credKeys = []string{"v", "id", "scope", "principal", "staff", "org", "holder_pub", "devs", "fleets", "apps", "services", "dev_max_life", "nbf", "exp"}
	credIDRe = regexp.MustCompile(`^rl_[0-9a-f]{20}$`)
	sidRe    = regexp.MustCompile(`^rl_[0-9a-f]{20}$`)
	apps     = map[string]bool{AppAdminSSH: true, AppAdminDebug: true, AppWorkloadExec: true, AppWorkloadDev: true, AppWorkloadFiles: true}
)

// IsAdmin reports whether app is a staff admin application.
func IsAdmin(app string) bool { return app == AppAdminSSH || app == AppAdminDebug }

// ValidID reports whether id is a rescue LAN credential id.
func ValidID(id string) bool { return credIDRe.MatchString(id) }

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
	for _, k := range []string{"devs", "fleets", "apps", "services"} {
		if v, ok := raw[k]; ok && (len(v) == 0 || v[0]>>5 != 4) {
			return nil, fail(ErrMalformed, "%s must be an array", k)
		}
	}
	if v, ok := raw["holder_pub"]; ok {
		var m map[string]cbor.RawMessage
		if err := wirecodec.Unmarshal(v, &m); err != nil || len(m) != 2 || m["ed25519"] == nil || m["mldsa65"] == nil {
			return nil, fail(ErrMalformed, "holder_pub must be {ed25519, mldsa65}")
		}
	}
	var c Credential
	if err := trustchain.StrictDecode(body, &c, credKeys...); err != nil {
		return nil, fail(ErrMalformed, "%v", err)
	}
	return &c, nil
}

func sortedUnique(name string, v []string, max int, valid func(string) bool) error {
	if len(v) > max {
		return fail(ErrBounds, "%d %s", len(v), name)
	}
	for i, s := range v {
		if !valid(s) || (i > 0 && v[i-1] >= s) {
			return fail(ErrBounds, "%s not sorted, unique and valid at %d", name, i)
		}
	}
	return nil
}

// HasApp reports whether app is in the credential.
func (c *Credential) HasApp(app string) bool { return contains(c.Apps, app) }

// Admin reports whether the credential carries an admin application.
func (c *Credential) Admin() bool { return c.HasApp(AppAdminSSH) || c.HasApp(AppAdminDebug) }

// MaxLifetime is the section 3 bound for this credential's applications.
func (c *Credential) MaxLifetime() int64 {
	if c.Admin() {
		return MaxAdminLifetime
	}
	return MaxLifetime
}

func contains(v []string, s string) bool {
	for _, x := range v {
		if x == s {
			return true
		}
	}
	return false
}

// Check is the body rules of section 2 and the lifetime bound of section 3
// (no signatures, no time).
func (c *Credential) Check() error {
	switch {
	case c.V != Version:
		return fail(ErrBounds, "v %d", c.V)
	case c.Scope != Scope:
		return fail(ErrBounds, "scope %q", c.Scope)
	case !credIDRe.MatchString(c.ID):
		return fail(ErrBounds, "bad id")
	case !strings.HasPrefix(c.Principal, principalUserPrefix) || len(c.Principal) <= len(principalUserPrefix) || len(c.Principal) >= maxPrincipalLen:
		return fail(ErrBounds, "principal must be user:<id>")
	case c.Org != "" && !grant.ValidUUID(c.Org):
		return fail(ErrBounds, "bad org")
	case c.HolderPub.Validate() != nil:
		return fail(ErrBounds, "bad holder_pub")
	case len(c.Devs) == 0 && len(c.Fleets) == 0:
		return fail(ErrBounds, "devs and fleets both empty")
	case len(c.Apps) == 0:
		return fail(ErrBounds, "no application")
	}
	if err := sortedUnique("devs", c.Devs, MaxDevs, grant.ValidUUID); err != nil {
		return err
	}
	if err := sortedUnique("fleets", c.Fleets, MaxFleets, grant.ValidUUID); err != nil {
		return err
	}
	if err := sortedUnique("apps", c.Apps, len(apps), func(a string) bool { return apps[a] }); err != nil {
		return err
	}
	if err := sortedUnique("services", c.Services, MaxServices, grant.ValidTargetName); err != nil {
		return err
	}
	workload := c.HasApp(AppWorkloadExec) || c.HasApp(AppWorkloadDev) || c.HasApp(AppWorkloadFiles)
	switch {
	case c.Staff && len(c.Fleets) > 0:
		return fail(ErrBounds, "staff credential with fleets")
	case c.Admin() && !c.Staff:
		return fail(ErrBounds, "admin application needs staff")
	case c.Admin() && len(c.Fleets) > 0:
		return fail(ErrBounds, "admin application needs device scope only")
	case c.Org == "" && (!c.Staff || len(c.Apps) != 1 || c.Apps[0] != AppAdminSSH):
		return fail(ErrBounds, "empty org is for staff admin-ssh only")
	case len(c.Services) > 0 && !workload:
		return fail(ErrBounds, "services without a workload application")
	case c.NBF <= 0 || c.EXP <= c.NBF || c.EXP-c.NBF > c.MaxLifetime():
		return fail(ErrBounds, "validity %d..%d", c.NBF, c.EXP)
	case c.DevMaxLife > uint64(MaxLifetime):
		return fail(ErrBounds, "dev_max_life %d", c.DevMaxLife)
	}
	return nil
}

func checkSize(o Signed) error {
	b, err := o.Encode()
	if err != nil || len(b) > MaxSignedBytes {
		return fail(ErrMalformed, "envelope too large or unencodable")
	}
	return nil
}

// Chain is the rescue-scope verifier view: the rescue trust chain
// (rescuegrant.Chain) satisfies it.
type Chain interface {
	VerifyCert(o trustchain.SignedObject, now time.Time) (*trustchain.IssuerCert, error)
	State() trustchain.State
	Store() *grant.TrustStore
}

// issuerKey resolves the signing key of o: the carried issuer certificate
// (verified against the rescue roots and rescue revocation state) or a
// certified, bounded rescue entry of the trust set. Standard-scope and
// legacy entries never count.
func issuerKey(ch Chain, o Signed, ic *trustchain.SignedObject, now time.Time) (identity.PublicKey, int64, error) {
	if ch == nil {
		return identity.PublicKey{}, 0, fail(ErrUntrusted, "no rescue trust chain")
	}
	if ic != nil && len(ic.Body) > 0 {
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
		if cert.Scope != Scope {
			return identity.PublicKey{}, 0, fail(ErrUntrusted, "scope %q", cert.Scope)
		}
		return cert.Pub, cert.EXP, nil
	}
	t := now.Unix()
	k, ok := ch.Store().Entries()[o.KID]
	if !ok || !k.Certified || k.Scope != Scope || k.NotAfter == 0 {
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

// Verify is section 5 steps 1 to 3 (time and body part): strict decoding,
// a certified rescue signer, both signatures under DomainCredential, body
// rules, exp <= IC.exp and validity at now with 30 s skew. It returns the
// credential and its issuer key. Revocation, scope, application and vetoes
// are Admit's.
func Verify(ch Chain, o Signed, ic *trustchain.SignedObject, now time.Time) (*Credential, identity.PublicKey, error) {
	if err := checkSize(o); err != nil {
		return nil, identity.PublicKey{}, err
	}
	c, err := DecodeCredential(o.Body)
	if err != nil {
		return nil, identity.PublicKey{}, err
	}
	pub, naf, err := issuerKey(ch, o, ic, now)
	if err != nil {
		return nil, identity.PublicKey{}, err
	}
	if err := o.VerifyDomain(DomainCredential, pub); err != nil {
		return nil, identity.PublicKey{}, fail(ErrSignature, "%v", err)
	}
	if err := c.Check(); err != nil {
		return nil, identity.PublicKey{}, err
	}
	if c.EXP > naf {
		return nil, identity.PublicKey{}, fail(ErrBounds, "exp %d beyond issuer certificate exp %d", c.EXP, naf)
	}
	t := now.Unix()
	if t+Skew < c.NBF {
		return nil, identity.PublicKey{}, fail(ErrNotYetValid, "nbf %d", c.NBF)
	}
	if t-Skew >= c.EXP {
		return nil, identity.PublicKey{}, fail(ErrExpired, "exp %d", c.EXP)
	}
	return c, pub, nil
}

// Sign signs a credential with a certified rescue key whose issuer
// certificate is ic; it refuses a non-rescue certificate, a key that is not
// the certificate's and exp > IC.exp. nil lists are encoded as empty arrays.
func Sign(k *identity.Keypair, ic trustchain.SignedObject, c Credential) (Signed, error) {
	cert, err := trustchain.DecodeCert(ic.Body)
	if err != nil {
		return Signed{}, err
	}
	if cert.Scope != Scope || cert.KID != grant.KID(k.Public()) || !cert.Pub.Equal(k.Public()) {
		return Signed{}, fail(ErrUntrusted, "certificate is not a rescue certificate of this key")
	}
	for _, p := range []*[]string{&c.Devs, &c.Fleets, &c.Apps, &c.Services} {
		if *p == nil {
			*p = []string{}
		}
	}
	if err := c.Check(); err != nil {
		return Signed{}, err
	}
	if c.EXP > cert.EXP {
		return Signed{}, fail(ErrBounds, "exp %d beyond issuer certificate exp %d", c.EXP, cert.EXP)
	}
	b, err := wirecodec.Marshal(c)
	if err != nil {
		return Signed{}, err
	}
	o, err := trustchain.SignObject(k, DomainCredential, b)
	if err != nil {
		return Signed{}, err
	}
	return o, checkSize(o)
}

// Policy is the last rescue_lan_policy the device received in a renew
// (section 4), applied as a veto only.
type Policy struct {
	SupportConsent     bool   `cbor:"support_consent" json:"support_consent"`
	DevSessionsAllowed bool   `cbor:"dev_sessions_allowed" json:"dev_sessions_allowed"`
	DevSessionMaxLife  uint64 `cbor:"dev_session_max_life" json:"dev_session_max_life"`
	Paired             bool   `cbor:"paired" json:"paired"`
	ServerTime         int64  `cbor:"server_time" json:"server_time"`
}

// DecodePolicy strictly decodes the renew field rescue_lan_policy.
func DecodePolicy(b []byte) (*Policy, error) {
	var p Policy
	if err := trustchain.StrictDecode(b, &p, "support_consent", "dev_sessions_allowed", "dev_session_max_life", "paired", "server_time"); err != nil {
		return nil, fail(ErrMalformed, "%v", err)
	}
	return &p, nil
}

// effective applies section 1: a policy that is missing or older than the
// device certificate means no consent, no dev sessions and paired.
func effective(p *Policy, cert *lancred.DeviceCert) Policy {
	if p == nil || p.ServerTime < cert.NBF {
		return Policy{Paired: true}
	}
	return *p
}

// Request is what the client asks for in its Auth plus the live device
// state the vetoes need.
type Request struct {
	App, Service string
	Policy       *Policy // nil = never received
	SSHDisabled  bool    // fleet SSH switch, live
	MinNBF       int64
	Revoked      func(id string) bool // nil = none
}

// Admit is section 5 steps 3 (revocation) to 5 for a credential that
// verified: not revoked, nbf >= min_nbf, device or fleet in scope, org equal
// to the device certificate's ("" only for an unpaired device), the
// application in apps and the service in services when listed, then the
// vetoes of section 1 against the effective policy and the live SSH switch.
func (c *Credential) Admit(cert *lancred.DeviceCert, r Request) error {
	if c.NBF < r.MinNBF {
		return fail(ErrRevoked, "nbf %d below min_nbf %d", c.NBF, r.MinNBF)
	}
	if r.Revoked != nil && r.Revoked(c.ID) {
		return fail(ErrRevoked, "credential %s", c.ID)
	}
	p := effective(r.Policy, cert)
	if !contains(c.Devs, cert.Dev) && (cert.Fleet == "" || !contains(c.Fleets, cert.Fleet)) {
		return fail(ErrScope, "credential does not cover device %s", cert.Dev)
	}
	if c.Org != cert.Org || (c.Org == "" && p.Paired) || (c.Org != "" && !p.Paired) {
		return fail(ErrScope, "organisation does not match the device")
	}
	if !apps[r.App] || !c.HasApp(r.App) {
		return fail(ErrDenied, "application %q", r.App)
	}
	workload := r.App == AppWorkloadExec || r.App == AppWorkloadDev || r.App == AppWorkloadFiles
	switch {
	case r.Service != "" && (!workload || !grant.ValidTargetName(r.Service)):
		return fail(ErrDenied, "service %q", r.Service)
	case r.Service != "" && len(c.Services) > 0 && !contains(c.Services, r.Service):
		return fail(ErrDenied, "service %q not in the credential", r.Service)
	case len(c.Services) > 0 && workload && r.Service == "":
		return fail(ErrDenied, "credential is restricted to named services")
	}
	switch r.App {
	case AppAdminSSH, AppAdminDebug:
		if r.SSHDisabled {
			return fail(ErrVeto, "ssh disabled")
		}
		if c.Org != "" && !p.SupportConsent {
			return fail(ErrVeto, "no support consent")
		}
	case AppWorkloadExec, AppWorkloadFiles:
		if r.SSHDisabled {
			return fail(ErrVeto, "ssh disabled")
		}
	case AppWorkloadDev:
		if !p.DevSessionsAllowed {
			return fail(ErrVeto, "developer sessions not allowed")
		}
	}
	return nil
}

// SessionEnd is when a session admitted at start must end: the credential
// exp and, for workload-dev, the earlier of dev_max_life and the policy's
// dev_session_max_life after start (0 = no cap).
func (c *Credential) SessionEnd(app string, p *Policy, cert *lancred.DeviceCert, start time.Time) int64 {
	end := c.EXP
	if app != AppWorkloadDev {
		return end
	}
	e := effective(p, cert)
	for _, life := range []uint64{c.DevMaxLife, e.DevSessionMaxLife} {
		if life > 0 && life <= uint64(MaxLifetime) {
			if t := start.Unix() + int64(life); t < end {
				end = t
			}
		}
	}
	return end
}
