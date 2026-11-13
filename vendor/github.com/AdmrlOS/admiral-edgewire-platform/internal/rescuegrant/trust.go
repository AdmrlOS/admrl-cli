package grant

import (
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/identity"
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

// Usable reports whether the entry's window admits now (30 s skew).
func (k TrustedKey) Usable(now time.Time) bool {
	return (k.NotBefore == 0 || now.Add(MaxSkew).Unix() >= k.NotBefore) && (k.NotAfter == 0 || now.Add(-MaxSkew).Unix() < k.NotAfter)
}

// Covers reports whether an object expiring at exp stays inside the entry
// (spec/trust.md section 3.3: an issuer key cannot authorise beyond its own
// certificate).
func (k TrustedKey) Covers(exp int64) bool { return k.NotAfter == 0 || exp <= k.NotAfter }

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
	if scope != ScopeStandard && scope != ScopeRescue {
		return fmt.Errorf("grant: bad trust scope %q", scope)
	}
	if err := pub.Validate(); err != nil {
		return err
	}
	if kid != KID(pub) {
		return fmt.Errorf("grant: kid does not match public key")
	}
	t.mu.Lock()
	t.keys[kid] = TrustedKey{Scope: scope, Pub: pub}
	t.mu.Unlock()
	return nil
}

// AddBounded installs or merges a bounded issuer entry (spec/trust.md
// section 3.2). nbf and naf are Unix seconds, 0 meaning unbounded. When the
// kid is already present the entry keeps the earliest not_before and the
// latest not_after (an unbounded side stays unbounded) and stays certified
// once certified; a different public key or scope under the same kid is
// rejected. Same semantics as the customer grant.TrustStore.AddBounded.
func (t *TrustStore) AddBounded(kid, scope string, pub identity.PublicKey, nbf, naf int64, certified bool) error {
	k, err := boundedKey(kid, scope, pub, nbf, naf, certified)
	if err != nil {
		return err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if old, ok := t.keys[kid]; ok {
		if !old.Pub.Equal(pub) || old.Scope != scope {
			return fmt.Errorf("grant: kid %q already trusted with another key or scope", kid)
		}
		if old.NotBefore == 0 || (k.NotBefore != 0 && old.NotBefore < k.NotBefore) {
			k.NotBefore = old.NotBefore
		}
		if old.NotAfter == 0 || k.NotAfter == 0 {
			k.NotAfter = 0
		} else if old.NotAfter > k.NotAfter {
			k.NotAfter = old.NotAfter
		}
		k.Certified = k.Certified || old.Certified
	}
	t.keys[kid] = k
	return nil
}

func boundedKey(kid, scope string, pub identity.PublicKey, nbf, naf int64, certified bool) (TrustedKey, error) {
	if scope != ScopeStandard && scope != ScopeRescue {
		return TrustedKey{}, fmt.Errorf("grant: bad trust scope %q", scope)
	}
	if err := pub.Validate(); err != nil {
		return TrustedKey{}, err
	}
	if kid != KID(pub) {
		return TrustedKey{}, fmt.Errorf("grant: kid does not match public key")
	}
	if nbf < 0 || naf < 0 || (nbf != 0 && naf != 0 && naf <= nbf) {
		return TrustedKey{}, fmt.Errorf("grant: bad trust entry bounds %d..%d", nbf, naf)
	}
	return TrustedKey{Scope: scope, Pub: identity.PublicKey{Ed25519: append([]byte(nil), pub.Ed25519...), MLDSA65: append([]byte(nil), pub.MLDSA65...)},
		NotBefore: nbf, NotAfter: naf, Certified: certified}, nil
}

// replace atomically sets the store to exactly keys (trust chain sync).
func (t *TrustStore) replace(keys map[string]TrustedKey) {
	t.mu.Lock()
	t.keys = keys
	t.mu.Unlock()
}

// Entries returns a copy of every entry by kid.
func (t *TrustStore) Entries() map[string]TrustedKey {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make(map[string]TrustedKey, len(t.keys))
	for kid, k := range t.keys {
		k.Pub = identity.PublicKey{Ed25519: append([]byte(nil), k.Pub.Ed25519...), MLDSA65: append([]byte(nil), k.Pub.MLDSA65...)}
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
	return k, nil
}

// Verify is spec/grant.md section 3 rules 1 to 7 in order and returns the
// decoded grant. Rules 8 (client) and 9 (device) are the caller's. A grant
// signed by a rescue-scope key, or whose scope is not standard, is invalid.
// Errors wrap ErrInvalid, ErrExpired or ErrUnknown.
func (t *TrustStore) Verify(s SignedGrant) (*Grant, error) {
	g, err := DecodeStructure(s.Grant) // rule 1
	if err != nil {
		return nil, err
	}
	now := t.now()
	k, err := t.VerifySignature(s) // rule 2
	if err != nil {
		return nil, err
	}
	if !k.Usable(now) { // spec/trust.md section 3.3
		return nil, fmt.Errorf("%w: kid %q outside its trust window", ErrUnknown, s.KID)
	}
	if g.Scope != k.Scope {
		return nil, bad("scope %q signed by %q key", g.Scope, k.Scope)
	}
	if !k.Covers(g.EXP) {
		return nil, bad("grant exp %d beyond issuer entry not_after %d", g.EXP, k.NotAfter)
	}
	if err := g.Validate(); err != nil { // rules 3, 4, 5, 7
		return nil, err
	}
	// rule 6
	if now.Add(MaxSkew).Unix() < g.NBF {
		return nil, bad("not yet valid")
	}
	if now.Add(-MaxSkew).Unix() >= g.EXP {
		return nil, ErrExpired
	}
	return g, nil
}

// TrustEntry is one key in the trust-file format (spec/trust.md section 5.3):
// {kid, scope, role?, ed25519, mldsa65, not_after?} with the key halves in
// padded URL-safe base64 (identity.ParseB64). Role absent means issuer.
type TrustEntry struct {
	KID      string `json:"kid"`
	Scope    string `json:"scope"`
	Role     string `json:"role,omitempty"`
	Ed25519  string `json:"ed25519"`
	MLDSA65  string `json:"mldsa65"`
	NotAfter int64  `json:"not_after,omitempty"`
}

// NewTrustEntry encodes an issuer key for a trust file.
func NewTrustEntry(scope string, pub identity.PublicKey) TrustEntry {
	ed, ml := pub.B64()
	return TrustEntry{KID: KID(pub), Scope: scope, Ed25519: ed, MLDSA65: ml}
}

// ParseTrustJSON builds a TrustStore from a legacy (pre-chain) trust file:
// every entry is a directly trusted issuer key, bounded by its not_after.
// A file containing root entries (or any role other than issuer) is
// rejected: roots need the certificate chain (NewChain). An empty list is
// an error. Each kid must match its key (see Add).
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
		if e.Role != "" && e.Role != "issuer" {
			return nil, fmt.Errorf("grant: trust file entry %d: role %q needs the trust chain (NewChain)", i, e.Role)
		}
		if e.NotAfter < 0 {
			return nil, fmt.Errorf("grant: trust file entry %d: bad not_after", i)
		}
		pub, err := identity.ParseB64(e.Ed25519, e.MLDSA65)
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
