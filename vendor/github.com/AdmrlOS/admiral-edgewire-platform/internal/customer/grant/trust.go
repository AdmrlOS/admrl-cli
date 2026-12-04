package grant

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/identity"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/sigalg"
)

// TrustedKey is an issuer public key and the scope it may sign for.
// NotBefore and NotAfter bound the entry (Unix seconds, 0 = unbounded;
// spec/trust.md section 3.3). Certified reports that at least one issuer
// certificate for the key was accepted (spec/trust.md section 3.2).
type TrustedKey struct {
	Scope               string
	Pub                 identity.PublicKey
	NotBefore, NotAfter int64
	Certified           bool
}

// TrustStore maps kid to issuer keys. It is safe for concurrent use and can
// be updated while sessions are being accepted.
type TrustStore struct {
	mu   sync.RWMutex
	keys map[string]TrustedKey
	// Now is overridable for tests.
	Now func() time.Time
}

// NewTrustStore returns an empty store.
func NewTrustStore() *TrustStore { return &TrustStore{keys: map[string]TrustedKey{}} }

// Add registers a key under the kid derived from its public half; a kid that
// does not match the key is refused so a mislabelled key cannot be installed.
func (t *TrustStore) Add(kid, scope string, pub identity.PublicKey) error {
	if scope != ScopeStandard && scope != "rescue" {
		return fmt.Errorf("grant: bad trust scope %q", scope)
	}
	if err := pub.Validate(); err != nil {
		return err
	}
	if kid != KID(pub) {
		return fmt.Errorf("grant: kid does not match public key")
	}
	t.mu.Lock()
	t.keys[kid] = TrustedKey{Scope: scope, Pub: pub.Clone()}
	t.mu.Unlock()
	return nil
}

// AddBounded installs or merges a bounded issuer entry (spec/trust.md
// section 3.2). nbf and naf are Unix seconds, 0 meaning unbounded. When the
// kid is already present the entry keeps the earliest not_before and the
// latest not_after (an unbounded side stays unbounded) and stays certified
// once certified; a different public key under the same kid is rejected.
func (t *TrustStore) AddBounded(kid, scope string, pub identity.PublicKey, nbf, naf int64, certified bool) error {
	if scope != ScopeStandard && scope != "rescue" {
		return fmt.Errorf("grant: bad trust scope %q", scope)
	}
	if err := pub.Validate(); err != nil {
		return err
	}
	if kid != KID(pub) {
		return fmt.Errorf("grant: kid does not match public key")
	}
	if nbf < 0 || naf < 0 || (nbf != 0 && naf != 0 && naf <= nbf) {
		return fmt.Errorf("grant: bad trust entry bounds %d..%d", nbf, naf)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if old, ok := t.keys[kid]; ok {
		if !old.Pub.Equal(pub) || old.Scope != scope {
			return fmt.Errorf("grant: kid %q already trusted with another key or scope", kid)
		}
		if old.NotBefore == 0 || (nbf != 0 && old.NotBefore < nbf) {
			nbf = old.NotBefore
		}
		if old.NotAfter == 0 || naf == 0 {
			naf = 0
		} else if old.NotAfter > naf {
			naf = old.NotAfter
		}
		certified = certified || old.Certified
	}
	t.keys[kid] = TrustedKey{Scope: scope, Pub: pub.Clone(),
		NotBefore: nbf, NotAfter: naf, Certified: certified}
	return nil
}

// Entries returns a copy of every entry by kid.
func (t *TrustStore) Entries() map[string]TrustedKey {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make(map[string]TrustedKey, len(t.keys))
	for kid, k := range t.keys {
		k.Pub = k.Pub.Clone()
		out[kid] = k
	}
	return out
}

// Remove drops a kid (key rotation, compromise).
func (t *TrustStore) Remove(kid string) {
	t.mu.Lock()
	delete(t.keys, kid)
	t.mu.Unlock()
}

// Now returns the store's clock.
func (t *TrustStore) now() time.Time {
	if t.Now != nil {
		return t.Now()
	}
	return time.Now()
}

// Clock exposes the store's time source to verifiers that share it.
func (t *TrustStore) Clock() time.Time { return t.now() }

// VerifySignature looks the kid up and checks both signatures over the
// received bytes (spec/grant.md section 3 rule 2, first half). The caller
// compares the entry's scope with the grant's.
func (t *TrustStore) VerifySignature(s SignedGrant) (TrustedKey, error) {
	t.mu.RLock()
	k, ok := t.keys[s.KID]
	t.mu.RUnlock()
	if !ok {
		return TrustedKey{}, fmt.Errorf("%w: kid %q", ErrUnknown, s.KID)
	}
	sig := identity.Signature{Ed25519: s.SigEd, MLDSA65: s.SigMLDSA}
	if err := identity.Verify(k.Pub, SignedBytes(s.Grant), sig); err != nil {
		return TrustedKey{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	k.Pub = k.Pub.Clone()
	return k, nil
}

// Verify is spec/grant.md section 3 rules 1 to 7 in order and returns the
// decoded grant. Rules 8 (client) and 9 (device) are the caller's. A grant
// signed by a rescue-scope key, or whose scope is not standard, is invalid.
// Errors wrap ErrInvalid, ErrExpired or ErrUnknown.
func (t *TrustStore) Verify(s SignedGrant) (*Grant, error) {
	g, _, err := t.VerifyWithIssuer(s)
	return g, err
}

func (t *TrustStore) VerifyWithIssuer(s SignedGrant) (*Grant, TrustedKey, error) {
	g, err := DecodeStructure(s.Grant) // rule 1
	if err != nil {
		return nil, TrustedKey{}, err
	}
	now := t.now()
	t.mu.RLock()
	e, ok := t.keys[s.KID]
	t.mu.RUnlock()
	// rule 2 with spec/trust.md section 3.3: the entry is usable only inside
	// its own window (30 s skew).
	if ok && ((e.NotBefore != 0 && now.Add(MaxSkew).Unix() < e.NotBefore) || (e.NotAfter != 0 && now.Add(-MaxSkew).Unix() >= e.NotAfter)) {
		return nil, TrustedKey{}, fmt.Errorf("%w: kid %q outside its trust window", ErrUnknown, s.KID)
	}
	k, err := t.VerifySignature(s) // rule 2
	if err != nil {
		return nil, TrustedKey{}, err
	}
	if g.Scope != k.Scope {
		return nil, TrustedKey{}, bad("scope %q signed by %q key", g.Scope, k.Scope)
	}
	if k.NotAfter != 0 && g.EXP > k.NotAfter { // spec/trust.md section 3.3
		return nil, TrustedKey{}, bad("grant exp %d beyond issuer entry not_after %d", g.EXP, k.NotAfter)
	}
	if err := g.Validate(); err != nil { // rules 3, 4, 5, 7
		return nil, TrustedKey{}, err
	}
	// rule 6
	if now.Add(MaxSkew).Unix() < g.NBF {
		return nil, TrustedKey{}, bad("not yet valid")
	}
	if now.Add(-MaxSkew).Unix() >= g.EXP {
		return nil, TrustedKey{}, ErrExpired
	}
	return g, k, nil
}

// Trust entry roles (spec/trust.md section 5.1). An absent role means issuer.
const (
	RoleRoot   = "root"
	RoleIssuer = "issuer"
)

// TrustEntry is one key in the trust-file format (spec/trust.md section 5.3):
// {kid, scope, role?, ed25519, mldsa65, not_after?, keys?} with the key halves in
// padded URL-safe base64 (identity.ParseB64). Role absent means issuer. Keys
// (root entries only) are the root's further public keys, which version 2
// objects must also be signed with (spec/trust.md section 2.1).
type TrustEntry struct {
	KID      string     `json:"kid"`
	Scope    string     `json:"scope"`
	Role     string     `json:"role,omitempty"`
	Ed25519  string     `json:"ed25519"`
	MLDSA65  string     `json:"mldsa65"`
	NotAfter int64      `json:"not_after,omitempty"`
	Keys     []TrustKey `json:"keys,omitempty"`
}

// TrustKey is one further public key of a root entry: a registered
// algorithm (internal/sigalg) that is not Ed25519 or ML-DSA-65 (those are the
// entry's halves), the key in padded URL-safe base64 like the halves.
type TrustKey struct {
	Alg string `json:"alg"`
	Key string `json:"key"`
}

// ExtraKeys decodes and validates Keys: a known algorithm that is not
// Ed25519 or verify only, the exact key size, each algorithm at most once.
func (e TrustEntry) ExtraKeys() ([]sigalg.Key, error) {
	var out []sigalg.Key
	for _, k := range e.Keys {
		a, ok := sigalg.Lookup(k.Alg)
		if !ok || a.VerifyOnly || a.Name == sigalg.Ed25519 {
			return nil, fmt.Errorf("grant: key alg %q not allowed in keys", k.Alg)
		}
		b, err := base64.URLEncoding.DecodeString(k.Key)
		if err != nil || len(b) != a.PubSize {
			return nil, fmt.Errorf("grant: bad %s key", k.Alg)
		}
		for _, o := range out {
			if o.Alg == k.Alg {
				return nil, fmt.Errorf("grant: %s key listed twice", k.Alg)
			}
		}
		out = append(out, sigalg.Key{Alg: k.Alg, Key: b})
	}
	return out, nil
}

// NewTrustEntry encodes an issuer key for a trust file (legacy form: no role,
// no not_after, byte-identical to the pre-chain format).
func NewTrustEntry(scope string, pub identity.PublicKey) TrustEntry {
	ed, ml := pub.B64()
	return TrustEntry{KID: KID(pub), Scope: scope, Ed25519: ed, MLDSA65: ml}
}

// PublicKey decodes and validates the entry's key halves.
func (e TrustEntry) PublicKey() (identity.PublicKey, error) {
	return identity.ParseB64(e.Ed25519, e.MLDSA65)
}

// TrustConfig is a parsed trust file split by role.
type TrustConfig struct {
	Roots  []TrustEntry // role "root"
	Legacy []TrustEntry // role "issuer" or absent: legacy issuer entries
}

// MaxRootsPerScope is the root overlap allowed for rotation (spec/trust.md 5.1).
const MaxRootsPerScope = 2

// ParseTrustConfig strictly parses a trust file (spec/trust.md section 5.3):
// unknown members, an empty array, an unknown role, more than two roots in a
// scope, a kid listed twice, a key (or either half) listed twice, a bad scope,
// a non-positive not_after, kid != KID(pub), or keys on a non-root entry or
// failing ExtraKeys reject the file as a whole.
// Returned entries have Role set to RoleRoot or RoleIssuer.
func ParseTrustConfig(b []byte) (TrustConfig, error) {
	type raw struct {
		KID      string     `json:"kid"`
		Scope    string     `json:"scope"`
		Role     *string    `json:"role"`
		Ed25519  string     `json:"ed25519"`
		MLDSA65  string     `json:"mldsa65"`
		NotAfter *int64     `json:"not_after"`
		Keys     []TrustKey `json:"keys"`
	}
	var entries []raw
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&entries); err != nil {
		return TrustConfig{}, fmt.Errorf("grant: trust file: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return TrustConfig{}, fmt.Errorf("grant: trust file: trailing data")
	}
	if len(entries) == 0 {
		return TrustConfig{}, fmt.Errorf("grant: trust file lists no keys")
	}
	var cfg TrustConfig
	kids, halves, roots := map[string]bool{}, map[string]bool{}, map[string]int{}
	for i, r := range entries {
		e := TrustEntry{KID: r.KID, Scope: r.Scope, Role: RoleIssuer, Ed25519: r.Ed25519, MLDSA65: r.MLDSA65, Keys: r.Keys}
		if r.Role != nil {
			if *r.Role != RoleRoot && *r.Role != RoleIssuer {
				return TrustConfig{}, fmt.Errorf("grant: trust file entry %d: unknown role %q", i, *r.Role)
			}
			e.Role = *r.Role
		}
		if r.NotAfter != nil {
			if *r.NotAfter <= 0 {
				return TrustConfig{}, fmt.Errorf("grant: trust file entry %d: bad not_after", i)
			}
			e.NotAfter = *r.NotAfter
		}
		if e.Scope != ScopeStandard && e.Scope != "rescue" {
			return TrustConfig{}, fmt.Errorf("grant: trust file entry %d: bad scope %q", i, e.Scope)
		}
		pub, err := e.PublicKey()
		if err != nil {
			return TrustConfig{}, fmt.Errorf("grant: trust file entry %d: %w", i, err)
		}
		if e.KID != KID(pub) {
			return TrustConfig{}, fmt.Errorf("grant: trust file entry %d: kid does not match public key", i)
		}
		if kids[e.KID] || halves["e"+string(pub.Ed25519)] || halves["m"+string(pub.MLDSA65)] {
			return TrustConfig{}, fmt.Errorf("grant: trust file entry %d: key listed twice", i)
		}
		kids[e.KID], halves["e"+string(pub.Ed25519)], halves["m"+string(pub.MLDSA65)] = true, true, true
		if r.Keys != nil {
			extra, err := e.ExtraKeys()
			if err != nil || e.Role != RoleRoot || len(extra) == 0 {
				return TrustConfig{}, fmt.Errorf("grant: trust file entry %d: keys must be a non-empty list of valid keys on a root entry", i)
			}
			for _, k := range extra {
				if halves[k.Alg+string(k.Key)] {
					return TrustConfig{}, fmt.Errorf("grant: trust file entry %d: key listed twice", i)
				}
				halves[k.Alg+string(k.Key)] = true
			}
		}
		if e.Role == RoleRoot {
			if roots[e.Scope]++; roots[e.Scope] > MaxRootsPerScope {
				return TrustConfig{}, fmt.Errorf("grant: trust file has more than %d roots for scope %q", MaxRootsPerScope, e.Scope)
			}
			cfg.Roots = append(cfg.Roots, e)
		} else {
			cfg.Legacy = append(cfg.Legacy, e)
		}
	}
	return cfg, nil
}

// ParseTrustJSON builds a TrustStore from a legacy (pre-chain) trust file:
// every entry is a directly trusted issuer key. Decoding stays as lenient as
// before (unknown members ignored, a kid may repeat). An entry's not_after
// bounds it. A file containing root entries (or any role other than issuer)
// is rejected: roots need the certificate chain (internal/trustchain), and a
// store built without them would silently trust less than the file says.
// An empty list is an error. Each kid must match its key (see Add).
func ParseTrustJSON(b []byte) (*TrustStore, error) {
	var entries []TrustEntry
	if err := json.Unmarshal(b, &entries); err != nil {
		return nil, fmt.Errorf("grant: trust file: %w", err)
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("grant: trust file lists no issuer keys")
	}
	t := NewTrustStore()
	for i, e := range entries {
		if e.Role != "" && e.Role != RoleIssuer {
			return nil, fmt.Errorf("grant: trust file entry %d: role %q needs the trust chain (ParseTrustConfig)", i, e.Role)
		}
		if e.NotAfter < 0 {
			return nil, fmt.Errorf("grant: trust file entry %d: bad not_after", i)
		}
		pub, err := e.PublicKey()
		if err != nil {
			return nil, fmt.Errorf("grant: trust file entry %d: %w", i, err)
		}
		if e.NotAfter == 0 {
			err = t.Add(e.KID, e.Scope, pub)
		} else {
			t.Remove(e.KID) // a repeated kid replaces, as Add always did
			err = t.AddBounded(e.KID, e.Scope, pub, 0, e.NotAfter, false)
		}
		if err != nil {
			return nil, fmt.Errorf("grant: trust file entry %d: %w", i, err)
		}
	}
	return t, nil
}

// LoadTrustFile reads a trust file (see ParseTrustJSON).
func LoadTrustFile(path string) (*TrustStore, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- operator-supplied path
	if err != nil {
		return nil, err
	}
	return ParseTrustJSON(b)
}

// Lookup returns a copy of the entry for kid. It is read-only: verifiers of
// other signed objects (spec/lan.md) use it to resolve an issuer key and
// apply their own rules; VerifySignature is unaffected.
func (t *TrustStore) Lookup(kid string) (TrustedKey, bool) {
	t.mu.RLock()
	k, ok := t.keys[kid]
	t.mu.RUnlock()
	if ok {
		k.Pub = k.Pub.Clone()
	}
	return k, ok
}
