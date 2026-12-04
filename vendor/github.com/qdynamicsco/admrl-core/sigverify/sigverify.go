// Package sigverify is the one place Admiral Go code verifies signatures on
// signed objects. A registry maps an algorithm name to its verify function,
// trust entries hold a signer's public keys, and a crypto policy says which
// algorithm families each purpose needs. Callers pass a purpose and the
// object's signatures and never name an algorithm.
//
// Contract: specs/signature-formats.md (Order step 2 of the post-RSA trust
// chain plan).
package sigverify

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"sync"

	"github.com/qdynamicsco/admrl-core/sigverify/slhdsa"
)

// Registered algorithm names (exact strings on the wire).
const (
	AlgEd25519       = "Ed25519"
	AlgMLDSA87       = "ML-DSA-87"
	AlgSLHDSASHA2192 = "SLH-DSA-SHA2-192s"
	AlgMLDSA65       = "ML-DSA-65" // verify only, legacy objects; never in a trust entry
)

// Algorithm families.
const (
	FamilyEC      = "ec"
	FamilyLattice = "lattice"
	FamilyHash    = "hash"
)

// Signer roles of a trust entry.
const (
	RoleBuild   = "build"
	RoleWitness = "witness"
	// RoleEnvelope is the envelope issuer entry, built in code from a
	// verified certificate (api/envelope). ParseEntries refuses it, and
	// Verify counts it only for PurposeEnvelope.
	RoleEnvelope = "envelope"
)

// Bounds on untrusted input.
const (
	// MaxSigs is the most signatures Verify accepts for one object.
	MaxSigs = 16
	// MaxEntriesSize bounds the JSON given to ParseEntries.
	MaxEntriesSize = 256 << 10
	// MaxEntries bounds the number of entries in one trust set.
	MaxEntries = 64
	maxKeyID   = 128
)

// Sig is one signature over an object: which algorithm, which signer, the bytes.
type Sig struct {
	Alg   string `json:"alg" cbor:"1,keyasint" bson:"alg"`
	KeyID string `json:"kid" cbor:"2,keyasint" bson:"kid"`
	Sig   []byte `json:"sig" cbor:"3,keyasint" bson:"sig"`
}

// Base64URL is bytes that encode in JSON as base64url without padding.
type Base64URL []byte

// MarshalJSON encodes b as an unpadded base64url string.
func (b Base64URL) MarshalJSON() ([]byte, error) {
	return json.Marshal(base64.RawURLEncoding.EncodeToString(b))
}

// UnmarshalJSON decodes an unpadded base64url string (canonical form only).
func (b *Base64URL) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		*b = nil
		return nil
	}
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	v, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return fmt.Errorf("sigverify: bad base64url: %w", err)
	}
	*b = v
	return nil
}

// Key is one public key of a trust entry.
type Key struct {
	Alg string    `json:"alg"`
	Key Base64URL `json:"key"`
}

// Entry is one signer in a trust set.
type Entry struct {
	KeyID string    `json:"kid"`
	Role  string    `json:"role,omitempty"` // RoleBuild (default when empty), RoleWitness or RoleEnvelope
	Pub   Base64URL `json:"pub,omitempty"`  // Ed25519; kept so today's {kid,pub} files parse unchanged
	Keys  []Key     `json:"keys,omitempty"` // every other algorithm
}

func (e *Entry) role() string {
	if e.Role == "" {
		return RoleBuild
	}
	return e.Role
}

// Alg is one registered algorithm.
type Alg struct {
	Name    string
	Family  string
	PubSize int
	SigSize int
	// VerifyOnly algorithms verify legacy objects but never count as a family
	// left after revocation, and ParseEntries refuses them in a trust entry.
	VerifyOnly bool
	// Verify reports whether sig is valid for msg under pub. Wrong sizes
	// return false.
	Verify func(pub, msg, sig []byte) bool
}

var (
	regMu    sync.RWMutex
	registry = map[string]Alg{}
)

func init() {
	register(Alg{Name: AlgEd25519, Family: FamilyEC, PubSize: ed25519.PublicKeySize, SigSize: ed25519.SignatureSize,
		Verify: func(pub, msg, sig []byte) bool { return ed25519.Verify(pub, msg, sig) }})
	register(Alg{Name: AlgMLDSA87, Family: FamilyLattice, PubSize: mldsa.MLDSA87PublicKeySize, SigSize: mldsa.MLDSA87SignatureSize,
		Verify: mldsaVerify(mldsa.MLDSA87())})
	register(Alg{Name: AlgSLHDSASHA2192, Family: FamilyHash, PubSize: slhdsa.PublicKeySize, SigSize: slhdsa.SignatureSize,
		Verify: slhdsa.Verify})
	register(Alg{Name: AlgMLDSA65, Family: FamilyLattice, PubSize: mldsa.MLDSA65PublicKeySize, SigSize: mldsa.MLDSA65SignatureSize,
		VerifyOnly: true, Verify: mldsaVerify(mldsa.MLDSA65())})
}

// mldsaVerify is pure ML-DSA with an empty context.
func mldsaVerify(p mldsa.Parameters) func(pub, msg, sig []byte) bool {
	return func(pub, msg, sig []byte) bool {
		pk, err := mldsa.NewPublicKey(p, pub)
		return err == nil && mldsa.Verify(pk, msg, sig, nil) == nil
	}
}

// Register adds an algorithm to the registry. It panics on an empty name or
// family, a non-positive size, a nil verify function or a duplicate name,
// like other registries; call it from init.
func Register(alg string, family string, pubSize, sigSize int, verify func(pub, msg, sig []byte) bool) {
	register(Alg{Name: alg, Family: family, PubSize: pubSize, SigSize: sigSize, Verify: verify})
}

func register(a Alg) {
	if a.Name == "" || a.Family == "" || a.PubSize <= 0 || a.SigSize <= 0 || a.Verify == nil {
		panic("sigverify: bad registration of " + a.Name)
	}
	regMu.Lock()
	defer regMu.Unlock()
	if _, dup := registry[a.Name]; dup {
		panic("sigverify: duplicate registration of " + a.Name)
	}
	inner := a.Verify
	a.Verify = func(pub, msg, sig []byte) bool {
		return len(pub) == a.PubSize && len(sig) == a.SigSize && inner(pub, msg, sig)
	}
	registry[a.Name] = a
}

// Lookup returns the registered algorithm named alg.
func Lookup(alg string) (Alg, bool) {
	regMu.RLock()
	defer regMu.RUnlock()
	a, ok := registry[alg]
	return a, ok
}

// Algs returns the registered algorithm names, sorted.
func Algs() []string {
	regMu.RLock()
	defer regMu.RUnlock()
	names := make([]string, 0, len(registry))
	for n := range registry {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

func snapshot() map[string]Alg {
	regMu.RLock()
	defer regMu.RUnlock()
	m := make(map[string]Alg, len(registry))
	for k, v := range registry {
		m[k] = v
	}
	return m
}

// decodeStrict decodes exactly one JSON value with no unknown fields and no
// trailing data.
func decodeStrict(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}

// plain reports whether s is 1..max printable ASCII bytes without spaces.
func plain(s string, max int) bool {
	if s == "" || len(s) > max {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] > '~' {
			return false
		}
	}
	return true
}

// ParseEntries parses a trust set: today's [{"kid","pub"}] files and the
// entry shape with role and keys. It refuses duplicate kids, an unknown or
// verify-only alg in keys, Ed25519 in keys (it belongs in pub), a duplicate
// alg in one entry, wrong key sizes, an unknown role, an entry without keys,
// one public key in two entries,
// unknown fields and inputs over MaxEntriesSize or MaxEntries.
func ParseEntries(data []byte) ([]Entry, error) {
	if len(data) > MaxEntriesSize {
		return nil, errors.New("sigverify: trust set too large")
	}
	var es []Entry
	if err := decodeStrict(data, &es); err != nil {
		return nil, fmt.Errorf("sigverify: trust set: %w", err)
	}
	if len(es) > MaxEntries {
		return nil, errors.New("sigverify: too many trust entries")
	}
	algs := snapshot()
	seen := make(map[string]bool, len(es))
	keys := map[string]bool{}
	for i := range es {
		e := &es[i]
		if !plain(e.KeyID, maxKeyID) || seen[e.KeyID] {
			return nil, fmt.Errorf("sigverify: trust entry %d: bad or duplicate kid", i)
		}
		seen[e.KeyID] = true
		if err := e.validate(algs); err != nil {
			return nil, fmt.Errorf("sigverify: trust entry %q: %w", e.KeyID, err)
		}
		// One key under two kids would let a single signer count as two
		// (build and witness).
		for _, k := range append([]Key{{Alg: AlgEd25519, Key: e.Pub}}, e.Keys...) {
			id := k.Alg + "\x00" + string(k.Key)
			if len(k.Key) > 0 && keys[id] {
				return nil, fmt.Errorf("sigverify: trust entry %q: %s key already used by another entry", e.KeyID, k.Alg)
			}
			keys[id] = true
		}
	}
	return es, nil
}

func (e *Entry) validate(algs map[string]Alg) error {
	if e.Role != "" && e.Role != RoleBuild && e.Role != RoleWitness {
		return fmt.Errorf("unknown role %q", e.Role)
	}
	if len(e.Pub) != 0 && len(e.Pub) != ed25519.PublicKeySize {
		return errors.New("pub is not an Ed25519 key")
	}
	if len(e.Pub) == 0 && len(e.Keys) == 0 {
		return errors.New("no keys")
	}
	have := map[string]bool{}
	for _, k := range e.Keys {
		a, ok := algs[k.Alg]
		switch {
		case !ok:
			return fmt.Errorf("unknown alg %q", k.Alg)
		case a.VerifyOnly:
			return fmt.Errorf("alg %q is verify only", k.Alg)
		case k.Alg == AlgEd25519:
			return errors.New("Ed25519 key belongs in pub")
		case have[k.Alg]:
			return fmt.Errorf("duplicate alg %q", k.Alg)
		case len(k.Key) != a.PubSize:
			return fmt.Errorf("%s key is %d bytes, want %d", k.Alg, len(k.Key), a.PubSize)
		}
		have[k.Alg] = true
	}
	return nil
}
