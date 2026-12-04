package meter

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"

	"github.com/AdmrlOS/admiral-edgewire-platform/internal/customer/lancred"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/identity"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/sigalg"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/sigform"
)

// DomainLANBinding separates LAN binding signatures (spec/lan.md section
// 7.2) from every other signature the device identity makes.
const DomainLANBinding = "admrl-edgewire-lan-binding"

// LANBindingVersion is the binding version `v`.
const LANBindingVersion = 1

var lanSIDRe = regexp.MustCompile(`^lw_[0-9a-f]{20}$`)

// LANBinding is the device-signed attribution of a LAN session to its LAN
// credential, published to edge.<dev>.ew.lan with Nats-Msg-Id "<sid>:bind"
// ahead of the session's first usage record (spec/lan.md section 7.2).
// CredSHA256 and CertSHA256 are lower-case hex SHA-256 of the credential and
// device certificate bodies; StartedAt is the device's effective time.
type LANBinding struct {
	V          uint64         `json:"v"`
	SID        string         `json:"sid"`
	Dev        string         `json:"dev"`
	CredID     string         `json:"cred_id"`
	CredSHA256 string         `json:"cred_sha256"`
	CertSHA256 string         `json:"cert_sha256"`
	StartedAt  int64          `json:"started_at"`
	Cert       lancred.Signed `json:"cert"`
	SigEd25519 []byte         `json:"sig_ed25519"`
	SigMLDSA65 []byte         `json:"sig_mldsa65"`
	// SigPQ replaces SigMLDSA65 for a device key that is not ML-DSA-65.
	SigPQ *sigalg.Sig `json:"sig_pq,omitempty"`
}

// MarshalJSON is the default encoding, except that a sig_pq binding has no
// sig_mldsa65 member.
func (b LANBinding) MarshalJSON() ([]byte, error) {
	type plain LANBinding
	if b.SigPQ == nil || b.SigMLDSA65 != nil {
		return json.Marshal(plain(b))
	}
	return json.Marshal(struct {
		plain
		SigMLDSA65 []byte `json:"sig_mldsa65,omitempty"` // hides the empty member
	}{plain: plain(b)})
}

// lanBindingBody is exactly the signed map of spec/lan.md section 7.2.
type lanBindingBody struct {
	V          uint64 `cbor:"v"`
	SID        string `cbor:"sid"`
	Dev        string `cbor:"dev"`
	CredID     string `cbor:"cred_id"`
	CredSHA256 string `cbor:"cred_sha256"`
	CertSHA256 string `cbor:"cert_sha256"`
	StartedAt  int64  `cbor:"started_at"`
}

// BodySHA256 is the hex SHA-256 used for cred_sha256 and cert_sha256.
func BodySHA256(body []byte) string {
	s := sha256.Sum256(body)
	return hex.EncodeToString(s[:])
}

// SigningBytes is DomainLANBinding followed by the deterministic CBOR of
// {v, sid, dev, cred_id, cred_sha256, cert_sha256, started_at}.
func (b LANBinding) SigningBytes() ([]byte, error) {
	if b.V != LANBindingVersion {
		return nil, errors.New("meter: lan binding version is not 1")
	}
	raw, err := encMode.Marshal(lanBindingBody{b.V, b.SID, b.Dev, b.CredID, b.CredSHA256, b.CertSHA256, b.StartedAt})
	if err != nil {
		return nil, err
	}
	return append([]byte(DomainLANBinding), raw...), nil
}

// MsgID is the JetStream de-duplication id.
func (b LANBinding) MsgID() string { return b.SID + ":bind" }

// SignLANBinding signs b with the device identity (V defaults to 1).
func SignLANBinding(k *identity.Keypair, b *LANBinding) error {
	if b.V == 0 {
		b.V = LANBindingVersion
	}
	msg, err := b.SigningBytes()
	if err != nil {
		return err
	}
	sig, err := k.Sign(msg)
	if err != nil {
		return err
	}
	b.SigEd25519, b.SigMLDSA65, b.SigPQ = sig.Ed25519, sig.MLDSA65, sig.PQ
	return nil
}

// VerifyLANBinding checks the binding against its own carried device
// certificate: strict certificate body, cert.dev == dev, cert_sha256, the
// sid form and both signature halves with cert.device_pub. It does NOT
// verify the certificate's issuer signature: the backend does that against
// its own issuer-chain view (issuer.VerifyLANBinding), and must also check
// dev against the publishing subject and cred_sha256 against its record.
func VerifyLANBinding(b LANBinding) (*lancred.DeviceCert, error) {
	if b.V != LANBindingVersion || !lanSIDRe.MatchString(b.SID) || b.CredID == "" || b.StartedAt <= 0 {
		return nil, errors.New("meter: malformed lan binding")
	}
	cert, err := lancred.DecodeDeviceCert(b.Cert.Body)
	if err != nil {
		return nil, err
	}
	if cert.Dev != b.Dev || b.CertSHA256 != BodySHA256(b.Cert.Body) || len(b.CredSHA256) != 64 {
		return nil, errors.New("meter: lan binding does not match its certificate")
	}
	msg, err := b.SigningBytes()
	if err != nil {
		return nil, err
	}
	sig := identity.Signature{Ed25519: b.SigEd25519, MLDSA65: b.SigMLDSA65, PQ: b.SigPQ}
	if err := sigform.Check(cert.DevicePub, sig); err != nil {
		return nil, err
	}
	if err := identity.Verify(cert.DevicePub, msg, sig); err != nil {
		return nil, err
	}
	return cert, nil
}
