// Package lanauth implements the LAN Auth exchange of spec/lan.md section
// 4.4: the lw_ session id derived from the TLS exporter and the LANAuth
// message signed under the edgewire-lan-auth domain. It is separate from the
// customer Auth transcript (internal/identity/auth.go), which is unchanged.
package lanauth

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/identity"
)

// Object is the signed envelope of spec/trust.md section 2 (field-for-field
// Object, converted with a plain type conversion). It is
// declared here so the session engine needs no trust-chain dependency.
type Object struct {
	KID        string `cbor:"kid" json:"kid"`
	Body       []byte `cbor:"body" json:"body"`
	SigEd25519 []byte `cbor:"sig_ed25519" json:"sig_ed25519"`
	SigMLDSA65 []byte `cbor:"sig_mldsa65" json:"sig_mldsa65"`
}

// Fixed strings of spec/lan.md section 4.4.
const (
	Domain        = "edgewire-lan-auth"
	SIDLabel      = "edgewire lan sid"
	AuthLabel     = "edgewire lan auth"
	SIDPrefix     = "lw_"
	SIDExportLen  = 10
	AuthExportLen = 64
	// MaxMessage bounds the framed lan_auth control message.
	MaxMessage = 32 << 10
)

// Exporter is the TLS keying material exporter of a connection.
type Exporter func(label string, context []byte, length int) ([]byte, error)

// SID derives sid = "lw_" || hex(EKM("edgewire lan sid", empty, 10)).
func SID(ekm Exporter) (string, error) {
	b, err := ekm(SIDLabel, nil, SIDExportLen)
	if err != nil {
		return "", err
	}
	if len(b) != SIDExportLen {
		return "", errors.New("lanauth: bad exporter length")
	}
	return SIDPrefix + hex.EncodeToString(b), nil
}

// LANAuth is the first control message of each side (spec/lan.md 4.4).
type LANAuth struct {
	Role       identity.Role `cbor:"role"`
	Cred       *Object       `cbor:"cred,omitempty"`
	Cert       *Object       `cbor:"cert,omitempty"`
	IC         Object        `cbor:"ic"`
	SigEd25519 []byte        `cbor:"sig_ed25519"`
	SigMLDSA65 []byte        `cbor:"sig_mldsa65"`
}

// Input is the signer's view of the connection. CredBody is the LAN
// credential body (both roles bind it), CertBody the device certificate body
// (device role only; nil for the client).
type Input struct {
	Role               identity.Role
	SID                string
	CredBody, CertBody []byte
	SignerSPKI         []byte
	PeerSPKI           []byte
	Exporter           []byte // EKM("edgewire lan auth", sid, 64)
}

// Bytes is domain || role || sid || H(cred body) || H(cert body or empty) ||
// H(signer SPKI) || H(peer SPKI) || exporter.
func (in Input) Bytes() ([]byte, error) {
	if in.Role != identity.RoleClient && in.Role != identity.RoleDevice {
		return nil, errors.New("lanauth: bad role")
	}
	if len(in.Exporter) != AuthExportLen {
		return nil, errors.New("lanauth: bad exporter length")
	}
	if in.Role == identity.RoleClient && in.CertBody != nil {
		return nil, errors.New("lanauth: client binds no certificate")
	}
	b := make([]byte, 0, len(Domain)+len(in.Role)+len(in.SID)+128+AuthExportLen)
	b = append(b, Domain...)
	b = append(b, in.Role...)
	b = append(b, in.SID...)
	for _, v := range [][]byte{in.CredBody, in.CertBody, in.SignerSPKI, in.PeerSPKI} {
		h := sha256.Sum256(v)
		b = append(b, h[:]...)
	}
	return append(b, in.Exporter...), nil
}

// AuthExporter returns EKM("edgewire lan auth", sid, 64).
func AuthExporter(ekm Exporter, sid string) ([]byte, error) {
	return ekm(AuthLabel, []byte(sid), AuthExportLen)
}

// Build signs the local side's message. cred and cert are attached according
// to the role: the client sends cred, the device sends cert.
func Build(k *identity.Keypair, in Input, cred, cert *Object, ic Object) (LANAuth, error) {
	msg, err := in.Bytes()
	if err != nil {
		return LANAuth{}, err
	}
	sig, err := k.Sign(msg)
	if err != nil {
		return LANAuth{}, err
	}
	a := LANAuth{Role: in.Role, IC: ic, SigEd25519: sig.Ed25519, SigMLDSA65: sig.MLDSA65}
	if in.Role == identity.RoleClient {
		a.Cred = cred
	} else {
		a.Cert = cert
	}
	return a, nil
}

// Verify checks a peer message. in is the verifier's own view (its SPKI as
// SignerSPKI); the peer signed the mirror image, so the SPKIs are swapped.
// pub is the holder key (peer = client) or device key (peer = device).
func Verify(a LANAuth, want identity.Role, pub identity.PublicKey, in Input) error {
	if a.Role != want {
		return fmt.Errorf("lanauth: role %q, want %q", a.Role, want)
	}
	if (want == identity.RoleClient && (a.Cred == nil || a.Cert != nil)) || (want == identity.RoleDevice && (a.Cert == nil || a.Cred != nil)) {
		return errors.New("lanauth: wrong objects for role")
	}
	in.Role = want
	in.SignerSPKI, in.PeerSPKI = in.PeerSPKI, in.SignerSPKI
	if want == identity.RoleClient {
		in.CertBody = nil
	}
	msg, err := in.Bytes()
	if err != nil {
		return err
	}
	return identity.Verify(pub, msg, identity.Signature{Ed25519: a.SigEd25519, MLDSA65: a.SigMLDSA65})
}
