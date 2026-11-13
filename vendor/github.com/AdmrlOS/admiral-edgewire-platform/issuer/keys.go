package issuer

import (
	"errors"
	"fmt"
	"math"
	"sort"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/internal/customer/grant"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/customer/trustchain"
)

// PublishDelay is how long a certificate must have been valid (and therefore,
// by the backend's obligation, published in trust bundles) before its key is
// preferred for signing (spec/trust.md section 7: devices refresh daily). It
// is modelled as cert nbf + PublishDelay <= now, so the backend MUST publish
// every certificate in its bundle as soon as the certificate is valid.
const PublishDelay = 48 * time.Hour

// MinClampedLifetime is the shortest lifetime an object may be clamped to
// when no key's trust bound covers the requested exp; below it signing is
// refused with ErrNoSigningKey.
const MinClampedLifetime = time.Minute

// ErrNoSigningKey means no configured key may sign the object at this time.
var ErrNoSigningKey = errors.New("issuer: no signing key covers the object")

// SigningKey is one issuer key with its certificates (spec/trust.md
// section 3). A key with Legacy set is also a directly trusted legacy issuer
// entry (spec/trust.md section 5.2) and keeps working without certificates,
// exactly as the single pre-chain key; LegacyNotAfter bounds it (0 = none).
// A key without Legacy is trusted only through its certificates. Every
// certificate must be for this key; re-certifications are listed together.
type SigningKey struct {
	Issuer         *grant.Issuer
	Certs          []trustchain.SignedObject
	Legacy         bool
	LegacyScope    string // scope of a legacy key without certificates; default standard
	LegacyNotAfter int64
}

type cert struct {
	obj  trustchain.SignedObject
	body *trustchain.IssuerCert
}

type key struct {
	SigningKey
	scope string
	certs []cert
	first int64 // earliest certificate nbf: the key's age for "newest"
}

// Signer is a key chosen to sign one object.
type Signer struct {
	Issuer *grant.Issuer
	// Cert is the certificate sent in band with the object, nil only for a
	// legacy key without a valid certificate.
	Cert *trustchain.SignedObject
	// EXP is the (possibly clamped) object exp; Bound is the key's trust
	// bound at signing time (0 = none).
	EXP, Bound int64
}

func newKeys(in []SigningKey) ([]*key, error) {
	var out []*key
	seen := map[string]bool{}
	for n, k := range in {
		if k.Issuer == nil || k.Issuer.Key == nil || k.Issuer.KID != grant.KID(k.Issuer.Key.Public()) {
			return nil, fmt.Errorf("issuer: key %d: missing or mislabelled signing key", n)
		}
		if seen[k.Issuer.KID] {
			return nil, fmt.Errorf("issuer: key %q listed twice", k.Issuer.KID)
		}
		seen[k.Issuer.KID] = true
		if !k.Legacy && len(k.Certs) == 0 {
			return nil, fmt.Errorf("issuer: key %q is neither legacy nor certified", k.Issuer.KID)
		}
		if k.LegacyNotAfter < 0 {
			return nil, fmt.Errorf("issuer: key %q: bad legacy not_after", k.Issuer.KID)
		}
		e := &key{SigningKey: k, scope: k.LegacyScope, first: math.MinInt64}
		for _, o := range k.Certs {
			if err := checkCert(o); err != nil {
				return nil, fmt.Errorf("issuer: key %q: %w", k.Issuer.KID, err)
			}
			c, err := trustchain.DecodeCert(o.Body)
			if err != nil {
				return nil, fmt.Errorf("issuer: key %q: %w", k.Issuer.KID, err)
			}
			if c.KID != k.Issuer.KID || !c.Pub.Equal(k.Issuer.Key.Public()) {
				return nil, fmt.Errorf("issuer: certificate for %q attached to key %q", c.KID, k.Issuer.KID)
			}
			if trustchain.MaxCert(c.Scope) == 0 || c.NBF >= c.EXP || c.EXP-c.NBF > trustchain.MaxCert(c.Scope) || (e.scope != "" && e.scope != c.Scope) {
				return nil, fmt.Errorf("issuer: key %q: certificate scope or bounds", k.Issuer.KID)
			}
			e.scope = c.Scope
			if len(e.certs) == 0 || c.NBF < e.first {
				e.first = c.NBF
			}
			e.certs = append(e.certs, cert{o, c})
		}
		if e.scope == "" {
			e.scope = grant.ScopeStandard
		}
		if e.scope != grant.ScopeStandard && e.scope != "rescue" {
			return nil, fmt.Errorf("issuer: key %q: bad scope %q", k.Issuer.KID, e.scope)
		}
		out = append(out, e)
	}
	return out, nil
}

// checkCert applies the envelope size cap; signatures are the verifiers'.
func checkCert(o trustchain.SignedObject) error {
	b, err := o.Encode()
	if err != nil {
		return err
	}
	if _, err := trustchain.DecodeSignedObject(b); err != nil {
		return err
	}
	return nil
}

// valid reports the certificates valid at now; published restricts them to
// those valid for at least PublishDelay.
func (k *key) valid(now time.Time, published bool) []cert {
	t := now.Unix()
	var out []cert
	for _, c := range k.certs {
		start := c.body.NBF
		if published {
			start += int64(PublishDelay / time.Second)
		}
		if start <= t && t < c.body.EXP {
			out = append(out, c)
		}
	}
	return out
}

// latest returns the certificate with the latest exp, or nil.
func latest(cs []cert) *cert {
	var best *cert
	for i := range cs {
		if best == nil || cs[i].body.EXP > best.body.EXP {
			best = &cs[i]
		}
	}
	return best
}

// candidate reports whether k may sign at now, its rank and trust bound.
// A certified key is eligible once one of its certificates is published
// (PublishDelay); its bound is that certificate's exp. A legacy key is
// always eligible (until LegacyNotAfter); its bound is the smaller of
// LegacyNotAfter and a published certificate's exp, because a verifier may
// hold either entry but not both. Legacy keys without a published
// certificate rank below every certified key.
func (k *key) candidate(now time.Time) (ok bool, rank, bound int64) {
	pub := latest(k.valid(now, true))
	rank = math.MinInt64
	if pub != nil {
		rank, bound = k.first, pub.body.EXP
	}
	if !k.Legacy {
		return pub != nil, rank, bound
	}
	if k.LegacyNotAfter != 0 {
		if now.Add(grant.MaxSkew).Unix() >= k.LegacyNotAfter {
			return false, 0, 0
		}
		if bound == 0 || k.LegacyNotAfter < bound {
			bound = k.LegacyNotAfter
		}
	}
	return true, rank, bound
}

// inband is the certificate sent with an object signed by k at now.
func (k *key) inband(now time.Time) *trustchain.SignedObject {
	if c := latest(k.valid(now, false)); c != nil {
		o := c.obj
		return &o
	}
	return nil
}

// selectKey picks the signer for an object of scope expiring at exp
// (spec/trust.md section 7): the newest eligible key whose bound covers exp;
// otherwise the eligible key with the latest bound, with exp clamped to it
// (refused if that leaves less than MinClampedLifetime). Revoked kids are
// never chosen.
func selectKey(keys []*key, revoked map[string]bool, scope string, now time.Time, exp int64) (Signer, error) {
	type cand struct {
		k           *key
		rank, bound int64
	}
	var cs []cand
	for _, k := range keys {
		if k.scope != scope || revoked[k.Issuer.KID] {
			continue
		}
		if ok, rank, bound := k.candidate(now); ok {
			cs = append(cs, cand{k, rank, bound})
		}
	}
	if len(cs) == 0 {
		return Signer{}, ErrNoSigningKey
	}
	sort.SliceStable(cs, func(i, j int) bool { return cs[i].rank > cs[j].rank })
	for _, c := range cs {
		if c.bound == 0 || exp <= c.bound {
			return Signer{Issuer: c.k.Issuer, Cert: c.k.inband(now), EXP: exp, Bound: c.bound}, nil
		}
	}
	best := cs[0]
	for _, c := range cs[1:] {
		if c.bound > best.bound {
			best = c
		}
	}
	if time.Unix(best.bound, 0).Sub(now) < MinClampedLifetime {
		return Signer{}, ErrNoSigningKey
	}
	return Signer{Issuer: best.k.Issuer, Cert: best.k.inband(now), EXP: best.bound, Bound: best.bound}, nil
}

// revokedKIDs returns the kids named by the configured revocation lists
// (their bodies are the backend's own configuration; verifiers check the
// signatures).
func revokedKIDs(lists []trustchain.SignedObject, now time.Time) (map[string]bool, error) {
	out := map[string]bool{}
	for _, o := range lists {
		l, err := trustchain.DecodeList(o.Body)
		if err != nil {
			return nil, err
		}
		for _, r := range l.Revoked {
			if now.Unix() < r.Until+trustchain.Skew {
				out[r.KID] = true
			}
		}
	}
	return out, nil
}

// latestLists keeps the highest-seq list per scope.
func latestLists(lists []trustchain.SignedObject) ([]trustchain.SignedObject, error) {
	best := map[string]trustchain.SignedObject{}
	seq := map[string]uint64{}
	var scopes []string
	for _, o := range lists {
		l, err := trustchain.DecodeList(o.Body)
		if err != nil {
			return nil, err
		}
		if _, ok := seq[l.Scope]; !ok {
			scopes = append(scopes, l.Scope)
		}
		if l.Seq >= seq[l.Scope] {
			best[l.Scope], seq[l.Scope] = o, l.Seq
		}
	}
	sort.Strings(scopes)
	out := []trustchain.SignedObject{}
	for _, s := range scopes {
		out = append(out, best[s])
	}
	return out, nil
}

// SignerFor selects the key for an object of scope (standard or rescue)
// expiring at exp; Signer.EXP is the exp to sign (clamped when no key
// covers exp). Customer sessions use it internally; the backend uses it for
// rescue grants and other issuer objects, building its rescue issuer from
// Signer.Issuer.Key, and sends Signer.Cert in band.
func (i *Issuer) SignerFor(scope string, now time.Time, exp int64) (Signer, error) {
	revoked, err := revokedKIDs(i.c.Revocations, now)
	if err != nil {
		return Signer{}, err
	}
	return selectKey(i.keys, revoked, scope, now, exp)
}

// TrustBundle returns the spec/trust.md section 7 bundle at now: every
// currently valid certificate of every non-revoked key (both scopes), the
// latest configured revocation list per scope, the legacy entries
// (PublicTrust) and server_time. Clients and devices verify everything in it
// against their own roots.
func (i *Issuer) TrustBundle(now time.Time) (trustchain.TrustBundle, error) {
	revoked, err := revokedKIDs(i.c.Revocations, now)
	if err != nil {
		return trustchain.TrustBundle{}, err
	}
	lists, err := latestLists(i.c.Revocations)
	if err != nil {
		return trustchain.TrustBundle{}, err
	}
	b := trustchain.TrustBundle{RootKIDs: []string{}, IssuerCerts: []trustchain.SignedObject{}, Revocations: lists,
		Legacy: append([]grant.TrustEntry{}, i.c.PublicTrust...), ServerTime: now.Unix()}
	roots := map[string]bool{}
	for _, r := range i.c.RootKIDs {
		roots[r] = true
	}
	for _, k := range i.keys {
		if revoked[k.Issuer.KID] {
			continue
		}
		for _, c := range k.valid(now, false) {
			b.IssuerCerts = append(b.IssuerCerts, c.obj)
			roots[c.obj.KID] = true
		}
	}
	for _, o := range lists {
		roots[o.KID] = true
	}
	for r := range roots {
		b.RootKIDs = append(b.RootKIDs, r)
	}
	sort.Strings(b.RootKIDs)
	if len(b.IssuerCerts) > trustchain.MaxBundleCerts {
		return trustchain.TrustBundle{}, fmt.Errorf("issuer: %d certificates exceed the bundle limit", len(b.IssuerCerts))
	}
	return b, nil
}
