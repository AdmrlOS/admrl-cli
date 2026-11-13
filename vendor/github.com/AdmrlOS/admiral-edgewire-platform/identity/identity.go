// Package identity is private Admiral inter-repository plumbing.
package identity

import impl "github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/identity"

type PublicKey = impl.PublicKey
type Signature = impl.Signature
type Keypair = impl.Keypair

var Generate = impl.Generate
var FromSeeds = impl.FromSeeds
var Verify = impl.Verify
var Unmarshal = impl.Unmarshal
var Load = impl.Load
var LoadOrCreate = impl.LoadOrCreate
var ParseB64 = impl.ParseB64
var VerifyEd25519 = impl.VerifyEd25519
