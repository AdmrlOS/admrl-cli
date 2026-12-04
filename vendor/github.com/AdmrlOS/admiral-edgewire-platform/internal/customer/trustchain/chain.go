package trustchain

import (
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/internal/customer/grant"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/identity"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/sigalg"
)

// DefaultMaxCertified is the number of certified issuer entries kept per
// scope (spec/trust.md section 3.2 requires at least 16).
const DefaultMaxCertified = 32

// Options configures a Chain.
type Options struct {
	// Scopes restricts the verifier context. A customer verifier passes
	// []string{"standard"}: roots, legacy entries, certificates and lists of
	// any other scope are ignored. nil allows every known scope.
	Scopes []string
	// Now is the clock of the issuer trust store (grant verification); the
	// chain methods take now explicitly. nil uses time.Now.
	Now func() time.Time
	// MaxCertified bounds certified entries per scope; 0 = DefaultMaxCertified.
	MaxCertified int
	// BundleLegacy makes InstallBundle trust a bundle's legacy entries
	// directly. Only verifiers whose bundle arrives over an authenticated
	// issuer channel that they already trust for issuer keys (devices) set
	// it; for clients the bundle legacy list is informative.
	BundleLegacy bool
}

// Root is a configured root key.
type Root struct {
	Scope    string
	Pub      identity.PublicKey
	NotAfter int64 // 0 = no bound from the entry
	// Keys are the entry's further keys (grant.TrustEntry.Keys): a version 2
	// object needs a signature under each, and version 1 is refused.
	Keys []sigalg.Key
}

// State is the revocation state a verifier persists with its trust cache
// (spec/trust.md section 4.2). The zero value means nothing accepted.
type State struct {
	// Seq is the highest accepted list seq per scope.
	Seq map[string]uint64 `json:"seq"`
	// Revoked maps a revoked kid to the time (Unix s) until which it is refused.
	Revoked map[string]int64 `json:"revoked"`
	// ListBytes holds the CBOR envelope of the accepted list per scope.
	ListBytes map[string][]byte `json:"list_bytes"`
}

func (s State) clone() State {
	out := State{Seq: map[string]uint64{}, Revoked: map[string]int64{}, ListBytes: map[string][]byte{}}
	for k, v := range s.Seq {
		out.Seq[k] = v
	}
	for k, v := range s.Revoked {
		out.Revoked[k] = v
	}
	for k, v := range s.ListBytes {
		out.ListBytes[k] = append([]byte(nil), v...)
	}
	return out
}

// TrustBundle is spec/trust.md section 7 (JSON and CBOR share key names).
type TrustBundle struct {
	RootKIDs    []string           `cbor:"root_kids" json:"root_kids"`
	IssuerCerts []SignedObject     `cbor:"issuer_certs" json:"issuer_certs"`
	Revocations []SignedObject     `cbor:"revocations" json:"revocations"`
	Legacy      []grant.TrustEntry `cbor:"legacy" json:"legacy"`
	ServerTime  int64              `cbor:"server_time" json:"server_time"`
}

// Chain holds roots per scope, the issuer trust set and the revocation state.
// It is safe for concurrent use.
type Chain struct {
	mu       sync.Mutex
	opts     Options
	roots    map[string]Root   // usable roots by kid
	excluded map[string]string // roots of excluded scopes: kid -> scope
	config   map[string]bool   // configured legacy issuer kids
	bundle   map[string]bool   // legacy kids installed from a bundle
	store    *grant.TrustStore
	state    State
}

// New builds a chain from a parsed trust configuration. Entries of scopes
// outside opts.Scopes are ignored. A configuration that leaves neither a
// root nor a legacy issuer entry in scope is an error.
func New(cfg grant.TrustConfig, opts Options) (*Chain, error) {
	if opts.MaxCertified <= 0 {
		opts.MaxCertified = DefaultMaxCertified
	}
	c := &Chain{opts: opts, roots: map[string]Root{}, excluded: map[string]string{}, config: map[string]bool{}, bundle: map[string]bool{},
		store: grant.NewTrustStore(), state: State{}.clone()}
	c.store.Now = opts.Now
	for _, e := range cfg.Roots {
		pub, err := e.PublicKey()
		if err != nil || grant.KID(pub) != e.KID {
			return nil, fail(ErrMalformed, "root %q", e.KID)
		}
		extra, err := e.ExtraKeys()
		if err != nil {
			return nil, fail(ErrMalformed, "root %q: %v", e.KID, err)
		}
		if !c.inScope(e.Scope) {
			c.excluded[e.KID] = e.Scope
			continue
		}
		c.roots[e.KID] = Root{Scope: e.Scope, Pub: pub, NotAfter: e.NotAfter, Keys: extra}
	}
	for _, e := range cfg.Legacy {
		if !c.inScope(e.Scope) {
			continue
		}
		if err := c.addLegacy(e); err != nil {
			return nil, err
		}
		c.config[e.KID] = true
	}
	if len(c.roots) == 0 && len(c.config) == 0 {
		return nil, fail(ErrScopeExcluded, "configuration trusts nothing in this context")
	}
	return c, nil
}

func (c *Chain) addLegacy(e grant.TrustEntry) error {
	pub, err := e.PublicKey()
	if err != nil {
		return fail(ErrMalformed, "legacy %q: %v", e.KID, err)
	}
	if e.NotAfter < 0 {
		return fail(ErrMalformed, "legacy %q: bad not_after", e.KID)
	}
	if err := c.store.AddBounded(e.KID, e.Scope, pub, 0, e.NotAfter, false); err != nil {
		return fail(ErrCollision, "legacy %q: %v", e.KID, err)
	}
	return nil
}

func (c *Chain) inScope(scope string) bool {
	if scope != scopeStandard && scope != scopeInternal {
		return false
	}
	if c.opts.Scopes == nil {
		return true
	}
	for _, s := range c.opts.Scopes {
		if s == scope {
			return true
		}
	}
	return false
}

// Store is the issuer trust set used for grant verification. Root keys are
// never in it.
func (c *Chain) Store() *grant.TrustStore { return c.store }

// Roots returns the usable roots by kid.
func (c *Chain) Roots() map[string]Root {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[string]Root, len(c.roots))
	for k, r := range c.roots {
		out[k] = r
	}
	return out
}

// State returns a copy of the revocation state for persistence.
func (c *Chain) State() State {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.state.clone()
}

// Restore replaces the revocation state with a persisted one and removes
// every revoked kid from the trust set. It never lowers an accepted seq or
// shortens a revocation already in force.
func (c *Chain) Restore(s State) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for scope, seq := range s.Seq {
		if seq > c.state.Seq[scope] {
			c.state.Seq[scope] = seq
			if b, ok := s.ListBytes[scope]; ok {
				c.state.ListBytes[scope] = append([]byte(nil), b...)
			}
		}
	}
	for kid, until := range s.Revoked {
		if until > c.state.Revoked[kid] {
			c.state.Revoked[kid] = until
		}
		c.store.Remove(kid)
	}
}

// root is spec/trust.md 3.2 rule 2 (and 4.2 rule 1) up to the signatures.
func (c *Chain) root(o SignedObject, domain string, now int64) (Root, error) {
	if err := o.check(); err != nil {
		return Root{}, err
	}
	r, ok := c.roots[o.KID]
	if !ok {
		if s, ex := c.excluded[o.KID]; ex {
			return Root{}, fail(ErrScopeExcluded, "root %q is %s", o.KID, s)
		}
		return Root{}, fail(ErrUnknownSigner, "kid %q", o.KID)
	}
	if r.NotAfter != 0 && now-Skew >= r.NotAfter {
		return Root{}, fail(ErrExpired, "root %q past not_after", o.KID)
	}
	if err := o.verifyRoot(domain, r); err != nil {
		return Root{}, err
	}
	return r, nil
}

func (c *Chain) isRoot(kid string) bool {
	_, a := c.roots[kid]
	_, b := c.excluded[kid]
	return a || b
}

func (c *Chain) revoked(kid string, now int64) bool {
	until, ok := c.state.Revoked[kid]
	return ok && now-Skew < until
}

// VerifyCert verifies an issuer certificate (spec/trust.md section 3.2) at
// now without installing it.
func (c *Chain) VerifyCert(o SignedObject, now time.Time) (*IssuerCert, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.verifyCert(o, now.Unix())
}

func (c *Chain) verifyCert(o SignedObject, now int64) (*IssuerCert, error) {
	cert, err := DecodeCert(o.Body) // rule 1
	if err != nil {
		return nil, err
	}
	r, err := c.root(o, DomainCert, now) // rule 2
	if err != nil {
		return nil, err
	}
	if err := cert.check(r.Scope); err != nil { // rules 3, 4
		return nil, err
	}
	if now+Skew < cert.NBF { // rule 5
		return nil, fail(ErrNotYetValid, "certificate nbf %d", cert.NBF)
	}
	if now-Skew >= cert.EXP {
		return nil, fail(ErrExpired, "certificate exp %d", cert.EXP)
	}
	if c.isRoot(cert.KID) { // rule 6
		return nil, fail(ErrRootKID, "certificate for root %q", cert.KID)
	}
	if c.revoked(cert.KID, now) {
		return nil, fail(ErrRevoked, "kid %q", cert.KID)
	}
	return cert, nil
}

// InstallCert verifies a certificate and installs (or extends) its issuer
// entry.
func (c *Chain) InstallCert(o SignedObject, now time.Time) (*IssuerCert, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cert, err := c.verifyCert(o, now.Unix())
	if err != nil {
		return nil, err
	}
	if err := c.store.AddBounded(cert.KID, cert.Scope, cert.Pub, cert.NBF, cert.EXP, true); err != nil {
		return nil, fail(ErrCollision, "%v", err)
	}
	c.prune(now.Unix())
	return cert, nil
}

// prune removes expired entries and keeps at most MaxCertified certified
// entries per scope, dropping the earliest not_after first. Configured
// legacy entries are never dropped for the limit.
func (c *Chain) prune(now int64) {
	byScope := map[string][]string{}
	entries := c.store.Entries()
	for kid, e := range entries {
		if e.NotAfter != 0 && now-Skew >= e.NotAfter {
			c.store.Remove(kid)
			delete(c.bundle, kid)
			continue
		}
		if e.Certified && !c.config[kid] {
			byScope[e.Scope] = append(byScope[e.Scope], kid)
		}
	}
	for _, kids := range byScope {
		if len(kids) <= c.opts.MaxCertified {
			continue
		}
		sort.Slice(kids, func(i, j int) bool {
			a, b := entries[kids[i]], entries[kids[j]]
			if a.NotAfter != b.NotAfter {
				return a.NotAfter != 0 && (b.NotAfter == 0 || a.NotAfter < b.NotAfter)
			}
			return kids[i] < kids[j]
		})
		for _, kid := range kids[:len(kids)-c.opts.MaxCertified] {
			c.store.Remove(kid)
		}
	}
	for kid, until := range c.state.Revoked {
		if now-Skew >= until {
			delete(c.state.Revoked, kid)
		}
	}
}

// AcceptList verifies a revocation list (spec/trust.md section 4.2) and, if
// it is new, applies it. Re-presenting the accepted list is a no-op.
func (c *Chain) AcceptList(o SignedObject, now time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.acceptList(o, now.Unix())
}

func (c *Chain) acceptList(o SignedObject, now int64) error {
	l, err := DecodeList(o.Body)
	if err != nil {
		return err
	}
	r, err := c.root(o, DomainRevocation, now) // rule 1
	if err != nil {
		return err
	}
	if err := l.check(r.Scope); err != nil { // rule 2
		return err
	}
	for _, e := range l.Revoked {
		if c.isRoot(e.KID) {
			return fail(ErrRootKID, "list names root %q", e.KID)
		}
	}
	if now+Skew < l.IssuedAt {
		return fail(ErrNotYetValid, "list issued_at %d", l.IssuedAt)
	}
	if now-Skew >= l.EXP {
		return fail(ErrExpired, "list exp %d", l.EXP)
	}
	s := c.state.Seq[l.Scope] // rule 3
	switch {
	case l.Seq < s:
		return fail(ErrRollback, "seq %d below accepted %d", l.Seq, s)
	case l.Seq == s:
		prev, err := DecodeSignedObject(c.state.ListBytes[l.Scope])
		if err != nil || string(prev.Body) != string(o.Body) {
			return fail(ErrRootMisuse, "scope %s seq %d", l.Scope, l.Seq)
		}
		return nil
	}
	enc, err := o.Encode()
	if err != nil {
		return fail(ErrMalformed, "%v", err)
	}
	c.state.Seq[l.Scope] = l.Seq // rule 4
	c.state.ListBytes[l.Scope] = enc
	for _, e := range l.Revoked {
		if e.Until > c.state.Revoked[e.KID] {
			c.state.Revoked[e.KID] = e.Until
		}
		c.store.Remove(e.KID)
		delete(c.bundle, e.KID)
	}
	c.prune(now)
	return nil
}

// InstallBundle applies a trust bundle (spec/trust.md section 7): lists
// first, then certificates, then (with Options.BundleLegacy) legacy entries.
// Objects of excluded scopes are skipped. Every valid object is applied; the
// returned error joins the rejections.
func (c *Chain) InstallBundle(b TrustBundle, now time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := now.Unix()
	if len(b.IssuerCerts) > MaxBundleCerts {
		return fail(ErrBounds, "%d certificates in bundle", len(b.IssuerCerts))
	}
	var errs []error
	seen := map[string]bool{}
	for i, o := range b.Revocations {
		if l, err := DecodeList(o.Body); err == nil {
			if !c.inScope(l.Scope) {
				continue
			}
			if seen[l.Scope] {
				errs = append(errs, fail(ErrBounds, "second list for scope %s", l.Scope))
				continue
			}
			seen[l.Scope] = true
		}
		if err := c.acceptList(o, t); err != nil && !errors.Is(err, ErrScopeExcluded) {
			errs = append(errs, fmt.Errorf("revocations[%d]: %w", i, err))
		}
	}
	for i, o := range b.IssuerCerts {
		if cert, err := DecodeCert(o.Body); err == nil && !c.inScope(cert.Scope) {
			continue
		}
		cert, err := c.verifyCert(o, t)
		if err == nil {
			if e := c.store.AddBounded(cert.KID, cert.Scope, cert.Pub, cert.NBF, cert.EXP, true); e != nil {
				err = fail(ErrCollision, "%v", e)
			}
		}
		if err != nil && !errors.Is(err, ErrScopeExcluded) {
			errs = append(errs, fmt.Errorf("issuer_certs[%d]: %w", i, err))
		}
	}
	if c.opts.BundleLegacy {
		listed := map[string]bool{}
		for i, e := range b.Legacy {
			if !c.inScope(e.Scope) {
				continue
			}
			if c.isRoot(e.KID) || c.revoked(e.KID, t) {
				errs = append(errs, fmt.Errorf("legacy[%d]: %w", i, fail(ErrRevoked, "kid %q refused", e.KID)))
				continue
			}
			if err := c.addLegacy(e); err != nil {
				errs = append(errs, fmt.Errorf("legacy[%d]: %w", i, err))
				continue
			}
			listed[e.KID] = true
		}
		// Bundle-sourced legacy entries that are no longer listed and were
		// never certified are dropped (spec/trust.md section 3.2).
		entries := c.store.Entries()
		for kid := range c.bundle {
			if !listed[kid] && !c.config[kid] && !entries[kid].Certified {
				c.store.Remove(kid)
			}
		}
		c.bundle = listed
	}
	c.prune(t)
	return errors.Join(errs...)
}
