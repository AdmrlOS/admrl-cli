// Package identity is private Admiral inter-repository plumbing.
package identity

import (
	impl "github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/identity"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/sigalg"
)

type PublicKey = impl.PublicKey
type Signature = impl.Signature
type Keypair = impl.Keypair

// PQKey is the post-quantum half of a tagged-form key {alg, key}.
type PQKey = impl.PQKey

var Generate = impl.Generate
var FromSeeds = impl.FromSeeds
var Verify = impl.Verify
var Unmarshal = impl.Unmarshal
var Load = impl.Load
var LoadOrCreate = impl.LoadOrCreate
var ParseB64 = impl.ParseB64
var VerifyEd25519 = impl.VerifyEd25519

// GenerateAlg and FromSeedsAlg make a keypair whose post-quantum half is
// ML-DSA-65 or ML-DSA-87.
var GenerateAlg = impl.GenerateAlg
var FromSeedsAlg = impl.FromSeedsAlg

// Hash is the identity hash (first form for ML-DSA-65 keys, Fingerprint
// otherwise), KeyID the hex of its first 8 bytes, Fingerprint the second
// form for every algorithm. Never hash key halves by hand.
var Hash = impl.Hash
var KeyID = impl.KeyID
var Fingerprint = impl.Fingerprint

const FingerprintDomain = impl.FingerprintDomain

// Algorithms of the post-quantum half (PublicKey.Alg, Keypair.Alg).
const (
	AlgMLDSA65 = sigalg.MLDSA65
	AlgMLDSA87 = sigalg.MLDSA87
)
