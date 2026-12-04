package identity

import (
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/sigalg"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/wirecodec"
	"github.com/fxamacker/cbor/v2"
)

// PQKey is the post-quantum half of a public key in the tagged form
// {"alg", "key"} (spec/grant.md section 1.3); alg is an internal/sigalg name.
type PQKey struct {
	Alg string `cbor:"alg" json:"alg"`
	Key []byte `cbor:"key" json:"key"`
}

// FingerprintDomain prefixes the second form of the identity hash
// (spec/grant.md section 1.3).
const FingerprintDomain = "admrl-identity/v2"

// pqParams are the algorithms an identity key may hold: ML-DSA-65 (the legacy
// half) and ML-DSA-87.
var pqParams = map[string]func() mldsa.Parameters{sigalg.MLDSA65: mldsa.MLDSA65, sigalg.MLDSA87: mldsa.MLDSA87}

// The wire shapes of a public key. legacyKey is the struct of before the
// tagged form, so a legacy key encodes to the same bytes as before.
type legacyKey struct {
	Ed25519 []byte `cbor:"ed25519" json:"ed25519"`
	MLDSA65 []byte `cbor:"mldsa65" json:"mldsa65"`
}

type taggedKey struct {
	Ed25519 []byte `cbor:"ed25519" json:"ed25519"`
	PQ      *PQKey `cbor:"pq" json:"pq"`
}

// mixedKey has no marshal methods: an invalid key holding both forms encodes
// whole, so nothing is silently dropped.
type mixedKey PublicKey

func (p PublicKey) shape() any {
	switch {
	case p.PQ == nil:
		return legacyKey{Ed25519: p.Ed25519, MLDSA65: p.MLDSA65}
	case p.MLDSA65 == nil:
		return taggedKey{Ed25519: p.Ed25519, PQ: p.PQ}
	}
	return mixedKey(p)
}

// MarshalCBOR encodes {ed25519, mldsa65} (legacy form) or {ed25519, pq}
// (tagged form).
func (p PublicKey) MarshalCBOR() ([]byte, error) { return wirecodec.Marshal(p.shape()) }

// MarshalJSON encodes the legacy or the tagged form.
func (p PublicKey) MarshalJSON() ([]byte, error) { return json.Marshal(p.shape()) }

// Tagged reports whether the key is in the tagged form.
func (p PublicKey) Tagged() bool { return p.PQ != nil }

// Alg is the algorithm of the post-quantum half: ML-DSA-65 for the legacy
// form, PQ.Alg for the tagged form, "" for a key holding both forms.
func (p PublicKey) Alg() string {
	switch {
	case p.PQ == nil:
		return sigalg.MLDSA65
	case p.MLDSA65 == nil:
		return p.PQ.Alg
	}
	return ""
}

// PQBytes is the post-quantum half in either form.
func (p PublicKey) PQBytes() []byte {
	if p.PQ != nil {
		return p.PQ.Key
	}
	return p.MLDSA65
}

// Clone returns a deep copy.
func (p PublicKey) Clone() PublicKey {
	c := PublicKey{Ed25519: append([]byte(nil), p.Ed25519...)}
	if p.MLDSA65 != nil {
		c.MLDSA65 = append([]byte(nil), p.MLDSA65...)
	}
	if p.PQ != nil {
		c.PQ = &PQKey{Alg: p.PQ.Alg, Key: append([]byte(nil), p.PQ.Key...)}
	}
	return c
}

// TaggedForm returns the same key in the tagged form (new object versions
// write every key in it, including an ML-DSA-65 key).
func (p PublicKey) TaggedForm() PublicKey {
	if p.PQ != nil {
		return p.Clone()
	}
	return PublicKey{Ed25519: append([]byte(nil), p.Ed25519...), PQ: &PQKey{Alg: sigalg.MLDSA65, Key: append([]byte(nil), p.MLDSA65...)}}
}

// LegacyForm returns an ML-DSA-65 key in the legacy form; ok is false for
// any other algorithm.
func (p PublicKey) LegacyForm() (PublicKey, bool) {
	if p.Alg() != sigalg.MLDSA65 {
		return PublicKey{}, false
	}
	return PublicKey{Ed25519: append([]byte(nil), p.Ed25519...), MLDSA65: append([]byte(nil), p.PQBytes()...)}, true
}

// Fingerprint is the second form of the identity hash, defined for every
// algorithm: SHA-256("admrl-identity/v2" 0x00 ed25519 alg 0x00 pq-key).
func Fingerprint(p PublicKey) [32]byte {
	h := sha256.New()
	h.Write([]byte(FingerprintDomain))
	h.Write([]byte{0})
	h.Write(p.Ed25519)
	h.Write([]byte(p.Alg()))
	h.Write([]byte{0})
	h.Write(p.PQBytes())
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// Hash is the identity hash of a key: SHA-256(ed25519 || mldsa65) for an
// ML-DSA-65 key in either form (the first form, unchanged), Fingerprint for
// every other algorithm.
func Hash(p PublicKey) [32]byte {
	if p.Alg() != sigalg.MLDSA65 && p.PQ != nil {
		return Fingerprint(p)
	}
	h := sha256.New()
	h.Write(p.Ed25519)
	h.Write(p.PQBytes())
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// KeyID is the lower-case hex of the first 8 bytes of Hash.
func KeyID(p PublicKey) string {
	h := Hash(p)
	return hex.EncodeToString(h[:8])
}

// validateTagged checks a tagged key: an identity algorithm and a key that
// parses (the Ed25519 half is checked by Validate).
func (p PublicKey) validateTagged() error {
	if p.MLDSA65 != nil {
		return errors.New("identity: key holds both the mldsa65 and the pq form")
	}
	params, ok := pqParams[p.PQ.Alg]
	if !ok {
		return fmt.Errorf("identity: unsupported pq algorithm %q", p.PQ.Alg)
	}
	if _, err := mldsa.NewPublicKey(params(), p.PQ.Key); err != nil {
		return fmt.Errorf("identity: bad %s public key: %w", p.PQ.Alg, err)
	}
	return nil
}

// CheckEncoding requires b to be a CBOR public key map with exactly the keys
// of its form: {ed25519, mldsa65}, or {ed25519, pq} with pq exactly
// {alg, key} when tagged. Types and sizes are checked by Validate.
func CheckEncoding(b []byte, tagged bool) error {
	var m map[string]cbor.RawMessage
	if err := wirecodec.Unmarshal(b, &m); err != nil {
		return err
	}
	want := []string{"ed25519", "mldsa65"}
	if tagged {
		want = []string{"ed25519", "pq"}
	}
	if err := exact(m, want); err != nil {
		return err
	}
	if !tagged {
		return nil
	}
	var pq map[string]cbor.RawMessage
	if err := wirecodec.Unmarshal(m["pq"], &pq); err != nil {
		return fmt.Errorf("pq: %w", err)
	}
	return exact(pq, []string{"alg", "key"})
}

func exact(m map[string]cbor.RawMessage, keys []string) error {
	if len(m) != len(keys) {
		return fmt.Errorf("key map has %d entries, want %v", len(m), keys)
	}
	for _, k := range keys {
		if _, ok := m[k]; !ok {
			return fmt.Errorf("key map lacks %q", k)
		}
	}
	return nil
}
