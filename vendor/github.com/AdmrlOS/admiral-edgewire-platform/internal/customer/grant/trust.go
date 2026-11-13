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
type TrustedKey struct {
	Scope string
	Pub   identity.PublicKey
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
	t.keys[kid] = TrustedKey{Scope: scope, Pub: identity.PublicKey{Ed25519: append([]byte(nil), pub.Ed25519...), MLDSA65: append([]byte(nil), pub.MLDSA65...)}}
	t.mu.Unlock()
	return nil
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
	k.Pub = identity.PublicKey{Ed25519: append([]byte(nil), k.Pub.Ed25519...), MLDSA65: append([]byte(nil), k.Pub.MLDSA65...)}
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
	k, err := t.VerifySignature(s) // rule 2
	if err != nil {
		return nil, TrustedKey{}, err
	}
	if g.Scope != k.Scope {
		return nil, TrustedKey{}, bad("scope %q signed by %q key", g.Scope, k.Scope)
	}
	if err := g.Validate(); err != nil { // rules 3, 4, 5, 7
		return nil, TrustedKey{}, err
	}
	now := t.now() // rule 6
	if now.Add(MaxSkew).Unix() < g.NBF {
		return nil, TrustedKey{}, bad("not yet valid")
	}
	if now.Add(-MaxSkew).Unix() >= g.EXP {
		return nil, TrustedKey{}, ErrExpired
	}
	return g, k, nil
}

// TrustEntry is one issuer key in the trust-file format, the same JSON the
// Admiral backend serves: a list of {kid, scope, ed25519, mldsa65} objects
// with the key halves in padded URL-safe base64 (identity.ParseB64).
type TrustEntry struct {
	KID     string `json:"kid"`
	Scope   string `json:"scope"`
	Ed25519 string `json:"ed25519"`
	MLDSA65 string `json:"mldsa65"`
}

// NewTrustEntry encodes an issuer key for a trust file.
func NewTrustEntry(scope string, pub identity.PublicKey) TrustEntry {
	ed, ml := pub.B64()
	return TrustEntry{KID: KID(pub), Scope: scope, Ed25519: ed, MLDSA65: ml}
}

// ParseTrustJSON builds a TrustStore from the trust-file JSON. An empty list
// is an error: a store that trusts nothing would fail every grant later with
// a less useful message. Each kid must match its key (see Add).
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
		pub, err := identity.ParseB64(e.Ed25519, e.MLDSA65)
		if err != nil {
			return nil, fmt.Errorf("grant: trust file entry %d: %w", i, err)
		}
		if err := t.Add(e.KID, e.Scope, pub); err != nil {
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
