// Package trust is private Admiral inter-repository plumbing for the issuer
// trust chain (SDK spec/trust.md): root-signed issuer certificates,
// revocation lists and trust bundles. Scope-generic: customer verifiers use
// device.NewTrust, rescue verifiers rescue.NewChain.
package trust

import impl "github.com/AdmrlOS/admiral-edgewire-platform/internal/customer/trustchain"

type SignedObject = impl.SignedObject
type IssuerCert = impl.IssuerCert
type RevocationList = impl.RevocationList
type Revoked = impl.Revoked
type TrustBundle = impl.TrustBundle
type State = impl.State
type Root = impl.Root
type Options = impl.Options
type Chain = impl.Chain

var (
	New                = impl.New
	DecodeSignedObject = impl.DecodeSignedObject
	DecodeCert         = impl.DecodeCert
	DecodeList         = impl.DecodeList
	MaxCert            = impl.MaxCert
	// SignCert and SignList are for tests and the offline ceremony tool only.
	SignCert = impl.SignCert
	SignList = impl.SignList
)

const (
	DomainCert          = impl.DomainCert
	DomainRevocation    = impl.DomainRevocation
	MaxBundleCerts      = impl.MaxBundleCerts
	MaxObjectBytes      = impl.MaxObjectBytes
	MaxListLifetime     = impl.MaxListLifetime
	MaxRevoked          = impl.MaxRevoked
	Skew                = impl.Skew
	DefaultMaxCertified = impl.DefaultMaxCertified
)

var (
	ErrMalformed     = impl.ErrMalformed
	ErrUnknownSigner = impl.ErrUnknownSigner
	ErrScopeExcluded = impl.ErrScopeExcluded
	ErrSignature     = impl.ErrSignature
	ErrBounds        = impl.ErrBounds
	ErrNotYetValid   = impl.ErrNotYetValid
	ErrExpired       = impl.ErrExpired
	ErrRootKID       = impl.ErrRootKID
	ErrRevoked       = impl.ErrRevoked
	ErrCollision     = impl.ErrCollision
	ErrRollback      = impl.ErrRollback
	ErrRootMisuse    = impl.ErrRootMisuse
)
