// Package sigalg is the signature algorithm registry of version 2 signed
// objects (spec/trust.md section 2.1): algorithm names, key and signature
// sizes and verify functions. It mirrors the registry of admrl-core
// sigverify (same names, sizes and rules; ML-DSA and SLH-DSA pure with an
// empty context) without importing it; both read the frozen vectors in
// spec/vectors/sigverify.
package sigalg

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"errors"
	"sort"

	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/sigalg/slhdsa"
)

// Registered algorithm names (exact strings on the wire).
const (
	Ed25519        = "Ed25519"
	MLDSA65        = "ML-DSA-65" // verify only: the mldsa65 half of today's keys
	MLDSA87        = "ML-DSA-87"
	SLHDSASHA2192s = "SLH-DSA-SHA2-192s"
)

// MaxSigs bounds the signatures of one object (as sigverify.MaxSigs).
const MaxSigs = 16

// Alg is one registered algorithm.
type Alg struct {
	Name    string
	PubSize int
	SigSize int
	// VerifyOnly algorithms verify objects but are never a trust entry's
	// extra key: ML-DSA-65 is already the entry's mldsa65 half.
	VerifyOnly bool
	verify     func(pub, msg, sig []byte) bool
}

// Verify reports whether sig is valid for msg under pub. Wrong sizes return
// false.
func (a Alg) Verify(pub, msg, sig []byte) bool {
	return len(pub) == a.PubSize && len(sig) == a.SigSize && a.verify(pub, msg, sig)
}

var registry = map[string]Alg{
	Ed25519: {Name: Ed25519, PubSize: ed25519.PublicKeySize, SigSize: ed25519.SignatureSize,
		verify: func(pub, msg, sig []byte) bool { return ed25519.Verify(pub, msg, sig) }},
	MLDSA65: {Name: MLDSA65, PubSize: mldsa.MLDSA65PublicKeySize, SigSize: mldsa.MLDSA65SignatureSize, VerifyOnly: true,
		verify: mldsaVerify(mldsa.MLDSA65())},
	MLDSA87: {Name: MLDSA87, PubSize: mldsa.MLDSA87PublicKeySize, SigSize: mldsa.MLDSA87SignatureSize,
		verify: mldsaVerify(mldsa.MLDSA87())},
	SLHDSASHA2192s: {Name: SLHDSASHA2192s, PubSize: slhdsa.PublicKeySize, SigSize: slhdsa.SignatureSize,
		verify: slhdsa.Verify},
}

// mldsaVerify is pure ML-DSA with an empty context.
func mldsaVerify(p mldsa.Parameters) func(pub, msg, sig []byte) bool {
	return func(pub, msg, sig []byte) bool {
		pk, err := mldsa.NewPublicKey(p, pub)
		return err == nil && mldsa.Verify(pk, msg, sig, nil) == nil
	}
}

// Lookup returns the registered algorithm named name.
func Lookup(name string) (Alg, bool) {
	a, ok := registry[name]
	return a, ok
}

// Algs returns the registered algorithm names, sorted.
func Algs() []string {
	names := make([]string, 0, len(registry))
	for n := range registry {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// Sig is one signature of a version 2 object: algorithm, signer kid, bytes.
// CBOR text keys; JSON byte strings in standard base64.
type Sig struct {
	Alg string `cbor:"alg" json:"alg"`
	KID string `cbor:"kid" json:"kid"`
	Sig []byte `cbor:"sig" json:"sig"`
}

// Key is one public key a signer holds.
type Key struct {
	Alg string
	Key []byte
}

// Errors of VerifyAll.
var (
	ErrTooManySigs = errors.New("sigalg: too many signatures")
	ErrMissing     = errors.New("sigalg: a key of the signer has no valid signature")
)

// VerifyAll checks sigs over msg for the signer kid holding keys: every key
// needs a valid signature by kid under its algorithm (a key present means its
// signature is required). Signatures by other kids, of unknown algorithms or
// of the wrong size are ignored. More than MaxSigs signatures, or no keys,
// fail.
func VerifyAll(keys []Key, kid string, msg []byte, sigs []Sig) error {
	if len(sigs) > MaxSigs {
		return ErrTooManySigs
	}
	if len(keys) == 0 {
		return ErrMissing
	}
	for _, k := range keys {
		a, ok := registry[k.Alg]
		if !ok || !signed(a, kid, k.Key, msg, sigs) {
			return ErrMissing
		}
	}
	return nil
}

func signed(a Alg, kid string, pub, msg []byte, sigs []Sig) bool {
	for _, s := range sigs {
		if s.KID == kid && s.Alg == a.Name && a.Verify(pub, msg, s.Sig) {
			return true
		}
	}
	return false
}
