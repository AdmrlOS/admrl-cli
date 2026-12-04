package identity

import (
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/sigalg"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/wirecodec"
)

// AuthDomain, AuthExporterLabel and ExporterLen are fixed by the wire spec.
const (
	AuthDomain        = "edgewire-auth"
	AuthExporterLabel = "edgewire auth"
	ExporterLen       = 64
)

// Role names the side that signs an Auth message.
type Role string

const (
	RoleClient Role = "client"
	RoleDevice Role = "device"
)

// Auth is the first control-stream message from each side. Version 1
// {role, sig_ed25519, sig_mldsa65} is signed by an ML-DSA-65 key, version 2
// {role, sig_ed25519, sig_pq} by any other key (spec/wire.md section 6.3).
type Auth struct {
	Role Role `cbor:"role"`
	Signature
}

type authV1 struct {
	Role    Role   `cbor:"role"`
	Ed25519 []byte `cbor:"sig_ed25519"`
	MLDSA65 []byte `cbor:"sig_mldsa65"`
}

type authV2 struct {
	Role    Role        `cbor:"role"`
	Ed25519 []byte      `cbor:"sig_ed25519"`
	PQ      *sigalg.Sig `cbor:"sig_pq"`
}

// authAll has no marshal methods: an invalid Auth holding both signature
// forms encodes whole.
type authAll Auth

// MarshalCBOR encodes version 1 (the bytes of before version 2) when PQ is
// nil, else version 2.
func (a Auth) MarshalCBOR() ([]byte, error) {
	switch {
	case a.PQ == nil:
		return wirecodec.Marshal(authV1{a.Role, a.Ed25519, a.MLDSA65})
	case a.MLDSA65 == nil:
		return wirecodec.Marshal(authV2{a.Role, a.Ed25519, a.PQ})
	}
	return wirecodec.Marshal(authAll(a))
}

// AuthInput is what a signer binds itself to. Local and Peer are the raw
// certificate SPKI bytes as seen by the signer.
type AuthInput struct {
	Role      Role
	SID       string
	Grant     []byte
	LocalSPKI []byte
	PeerSPKI  []byte
	Exporter  []byte
}

// Bytes builds the signed message: domain || role || sid || H(grant) ||
// H(local SPKI) || H(peer SPKI) || exporter.
func (in AuthInput) Bytes() ([]byte, error) {
	if in.Role != RoleClient && in.Role != RoleDevice {
		return nil, errors.New("identity: bad auth role")
	}
	if len(in.Exporter) != ExporterLen {
		return nil, errors.New("identity: bad exporter length")
	}
	b := make([]byte, 0, len(AuthDomain)+len(in.Role)+len(in.SID)+96+ExporterLen)
	b = append(b, AuthDomain...)
	b = append(b, in.Role...)
	b = append(b, in.SID...)
	for _, v := range [][]byte{in.Grant, in.LocalSPKI, in.PeerSPKI} {
		h := sha256.Sum256(v)
		b = append(b, h[:]...)
	}
	return append(b, in.Exporter...), nil
}

// BuildAuth signs the Auth message for the local side.
func BuildAuth(k *Keypair, in AuthInput) (Auth, error) {
	msg, err := in.Bytes()
	if err != nil {
		return Auth{}, err
	}
	sig, err := k.Sign(msg)
	if err != nil {
		return Auth{}, err
	}
	return Auth{Role: in.Role, Signature: sig}, nil
}

// VerifyAuth checks a peer's Auth. in describes the verifier's view of the
// connection (its own local and peer SPKI); the peer signed the mirror image,
// so the two are swapped here. pub must be the key the grant names for role.
func VerifyAuth(a Auth, want Role, pub PublicKey, in AuthInput) error {
	if a.Role != want {
		return fmt.Errorf("identity: auth role %q, want %q", a.Role, want)
	}
	in.Role = want
	in.LocalSPKI, in.PeerSPKI = in.PeerSPKI, in.LocalSPKI
	msg, err := in.Bytes()
	if err != nil {
		return err
	}
	return Verify(pub, msg, a.Signature)
}
