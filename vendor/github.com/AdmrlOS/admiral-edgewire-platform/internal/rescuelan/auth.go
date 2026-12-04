package rescuelan

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/internal/customer/trustchain"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/identity"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/session"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/sessionpolicy"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/sigalg"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/wirecodec"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/rescue"
	grant "github.com/AdmrlOS/admiral-edgewire-platform/internal/rescuegrant"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/sigform"
	"github.com/fxamacker/cbor/v2"
)

// Auth is the first control message of each side (section 6): the client
// sends cred, the device cert; both carry the issuer certificate of that
// object, the application and the service, and sign the transcript. An
// ML-DSA-65 signer fills sig_mldsa65 (the bytes of before sig_pq), any other
// signer sig_pq and no sig_mldsa65.
type Auth struct {
	Role       identity.Role `cbor:"role"`
	Cred       *Signed       `cbor:"cred,omitempty"`
	Cert       *Signed       `cbor:"cert,omitempty"`
	IC         Signed        `cbor:"ic"`
	App        string        `cbor:"app"`
	Service    string        `cbor:"service,omitempty"`
	SigEd25519 []byte        `cbor:"sig_ed25519"`
	SigMLDSA65 []byte        `cbor:"sig_mldsa65,omitempty"`
	SigPQ      *sigalg.Sig   `cbor:"sig_pq,omitempty"`
}

// Input is the signer's view of the connection. CredBody is the rescue LAN
// credential body (both roles), CertBody the device certificate body (device
// role only).
type Input struct {
	Role               identity.Role
	SID, App, Service  string
	CredBody, CertBody []byte
	SignerSPKI         []byte
	PeerSPKI           []byte
	Exporter           []byte // EKM(AuthLabel, sid, 64)
}

// Bytes is DomainAuth || role || sid || app || 0x00 || service ||
// H(cred body) || H(cert body or empty) || H(signer SPKI) || H(peer SPKI) ||
// exporter.
func (in Input) Bytes() ([]byte, error) {
	if in.Role != identity.RoleClient && in.Role != identity.RoleDevice {
		return nil, errors.New("rescuelan: bad role")
	}
	if len(in.Exporter) != AuthExportLen || !sidRe.MatchString(in.SID) {
		return nil, errors.New("rescuelan: bad exporter or sid")
	}
	if in.Role == identity.RoleClient && in.CertBody != nil {
		return nil, errors.New("rescuelan: client binds no certificate")
	}
	b := make([]byte, 0, 256+len(in.App)+len(in.Service))
	b = append(b, DomainAuth...)
	b = append(b, in.Role...)
	b = append(b, in.SID...)
	b = append(b, in.App...)
	b = append(b, 0)
	b = append(b, in.Service...)
	for _, v := range [][]byte{in.CredBody, in.CertBody, in.SignerSPKI, in.PeerSPKI} {
		h := sha256.Sum256(v)
		b = append(b, h[:]...)
	}
	return append(b, in.Exporter...), nil
}

// Exporter is the TLS keying material exporter of a connection.
type Exporter func(label string, context []byte, length int) ([]byte, error)

// SID derives "rl_" || hex(EKM("admrl rescue lan sid", empty, 10)) and the
// Auth exporter EKM("admrl rescue lan auth", sid, 64).
func SID(ekm Exporter) (sid string, exp []byte, err error) {
	b, err := ekm(SIDLabel, nil, SIDExportLen)
	if err != nil || len(b) != SIDExportLen {
		return "", nil, errors.New("rescuelan: exporter failed")
	}
	sid = SIDPrefix + hex.EncodeToString(b)
	exp, err = ekm(AuthLabel, []byte(sid), AuthExportLen)
	if err != nil || len(exp) != AuthExportLen {
		return "", nil, errors.New("rescuelan: exporter failed")
	}
	return sid, exp, nil
}

// BuildAuth signs the local side's message; cred is sent by the client,
// cert by the device.
func BuildAuth(k *identity.Keypair, in Input, cred, cert *Signed, ic Signed) (Auth, error) {
	msg, err := in.Bytes()
	if err != nil {
		return Auth{}, err
	}
	sig, err := k.Sign(msg)
	if err != nil {
		return Auth{}, err
	}
	a := Auth{Role: in.Role, IC: ic, App: in.App, Service: in.Service, SigEd25519: sig.Ed25519, SigMLDSA65: sig.MLDSA65, SigPQ: sig.PQ}
	if in.Role == identity.RoleClient {
		a.Cred = cred
	} else {
		a.Cert = cert
	}
	return a, nil
}

// VerifyAuth checks a peer message against the verifier's own view in (its
// own SPKI as SignerSPKI; the peer signed the mirror image). pub is the
// holder key (peer client) or the device key (peer device).
func VerifyAuth(a Auth, want identity.Role, pub identity.PublicKey, in Input) error {
	if a.Role != want {
		return fmt.Errorf("rescuelan: role %q, want %q", a.Role, want)
	}
	if (want == identity.RoleClient && (a.Cred == nil || a.Cert != nil)) || (want == identity.RoleDevice && (a.Cert == nil || a.Cred != nil)) {
		return errors.New("rescuelan: wrong objects for role")
	}
	if a.App != in.App || a.Service != in.Service {
		return errors.New("rescuelan: application or service differs")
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
	if err := sigform.Verify(pub, msg, identity.Signature{Ed25519: a.SigEd25519, MLDSA65: a.SigMLDSA65, PQ: a.SigPQ}); err != nil {
		return fail(ErrSignature, "%v", err)
	}
	return nil
}

// WriteAuth frames a message on the control stream.
func WriteAuth(w io.Writer, a Auth) error { return session.WriteFrame(w, a) }

// ReadAuth reads one framed message and decodes it strictly (unknown keys,
// such as a customer lan_auth message, reject).
func ReadAuth(r io.Reader) (*Auth, error) {
	var raw cbor.RawMessage
	if err := session.ReadFrame(r, &raw, MaxAuthMessage); err != nil {
		return nil, err
	}
	var a Auth
	if err := wirecodec.UnmarshalStrict(raw, &a); err != nil {
		return nil, fail(ErrMalformed, "auth message: %v", err)
	}
	return &a, nil
}

// SessionRecord is the device-signed record of one rescue LAN session
// (section 7), published to edge.<dev>.rescue.lan. Cert is the device
// certificate of the session, carried (not signed) so the backend can
// verify the signature with its device_pub.
type SessionRecord struct {
	V          uint64 `json:"v"`
	SID        string `json:"sid"`
	Dev        string `json:"dev"`
	CredID     string `json:"cred_id"`
	CredSHA256 string `json:"cred_sha256"`
	App        string `json:"app"`
	Service    string `json:"service"`
	StartedAt  int64  `json:"started_at"`
	EndedAt    int64  `json:"ended_at"`
	Cert       Signed `json:"cert"`
	SigEd25519 []byte `json:"sig_ed25519"`
	// SigMLDSA65 is set for an ML-DSA-65 device, SigPQ for any other.
	SigMLDSA65 []byte      `json:"sig_mldsa65,omitempty"`
	SigPQ      *sigalg.Sig `json:"sig_pq,omitempty"`
}

type recordBody struct {
	V          uint64 `cbor:"v"`
	SID        string `cbor:"sid"`
	Dev        string `cbor:"dev"`
	CredID     string `cbor:"cred_id"`
	CredSHA256 string `cbor:"cred_sha256"`
	App        string `cbor:"app"`
	Service    string `cbor:"service"`
	StartedAt  int64  `cbor:"started_at"`
	EndedAt    int64  `cbor:"ended_at"`
}

// BodySHA256 is the lower-case hex SHA-256 used for cred_sha256.
func BodySHA256(body []byte) string {
	s := sha256.Sum256(body)
	return hex.EncodeToString(s[:])
}

// MsgID is the JetStream de-duplication id.
func (r SessionRecord) MsgID() string { return r.SID + ":rescue" }

// SigningBytes is DomainSession || deterministic CBOR of the signed map.
func (r SessionRecord) SigningBytes() ([]byte, error) {
	if r.V != Version {
		return nil, errors.New("rescuelan: session record version is not 1")
	}
	raw, err := wirecodec.Marshal(recordBody{r.V, r.SID, r.Dev, r.CredID, r.CredSHA256, r.App, r.Service, r.StartedAt, r.EndedAt})
	if err != nil {
		return nil, err
	}
	return append([]byte(DomainSession), raw...), nil
}

// SignRecord signs r with the device identity (V defaults to 1).
func SignRecord(k *identity.Keypair, r *SessionRecord) error {
	if r.V == 0 {
		r.V = Version
	}
	msg, err := r.SigningBytes()
	if err != nil {
		return err
	}
	sig, err := k.Sign(msg)
	if err != nil {
		return err
	}
	r.SigEd25519, r.SigMLDSA65, r.SigPQ = sig.Ed25519, sig.MLDSA65, sig.PQ
	return nil
}

// VerifyRecord checks the record's form and signature with devicePub.
func VerifyRecord(r SessionRecord, devicePub identity.PublicKey) error {
	switch {
	case r.V != Version, !sidRe.MatchString(r.SID), !grant.ValidUUID(r.Dev), !credIDRe.MatchString(r.CredID), len(r.CredSHA256) != 64, !apps[r.App],
		r.Service != "" && !grant.ValidTargetName(r.Service), r.StartedAt <= 0, r.EndedAt < r.StartedAt:
		return fail(ErrMalformed, "session record")
	}
	msg, err := r.SigningBytes()
	if err != nil {
		return err
	}
	if err := sigform.Verify(devicePub, msg, identity.Signature{Ed25519: r.SigEd25519, MLDSA65: r.SigMLDSA65, PQ: r.SigPQ}); err != nil {
		return fail(ErrSignature, "%v", err)
	}
	return nil
}

// authority is the fixed sessionpolicy.Authority of a rescue LAN session:
// the initial snapshot only, no renewal (UNSUPPORTED).
type authority struct {
	snap sessionpolicy.Snapshot
	err  error
}

func newAuthority(sid, app string, c *Credential, credBody []byte, issuerKID string, issuerPub, devicePub identity.PublicKey, exp int64) *authority {
	target, ok := rescue.Target(app)
	if !ok {
		return &authority{err: fail(ErrDenied, "application %q", app)}
	}
	p, err := rescue.SessionParams(grant.Limits{})
	if err != nil {
		return &authority{err: err}
	}
	return &authority{snap: sessionpolicy.Snapshot{IssuerKID: issuerKID, IssuerPub: issuerPub, SID: sid, Rev: 1, ClientPub: c.HolderPub, DevicePub: devicePub,
		Transcript: append([]byte(nil), credBody...), Targets: []string{target}, NBF: c.NBF, EXP: exp,
		Params: sessionpolicy.Params{MaxIdleTimeout: p.MaxIdleTimeout, KeepAlive: p.KeepAlive, StreamWindowInit: p.StreamWindowInit,
			StreamWindowMax: p.StreamWindowMax, ConnWindowMax: p.ConnWindowMax, MaxIncomingStreams: p.MaxIncomingStreams, Mbps: p.Mbps}}}
}

func (a *authority) Initial() (sessionpolicy.Snapshot, error) { return a.snap, a.err }
func (a *authority) Check(sessionpolicy.Credential, time.Time) (sessionpolicy.Snapshot, error) {
	return sessionpolicy.Snapshot{}, sessionpolicy.ErrUnsupported
}
func (a *authority) Accept(sessionpolicy.Credential, time.Time) (sessionpolicy.Snapshot, sessionpolicy.Change, []string, error) {
	return sessionpolicy.Snapshot{}, "", nil, sessionpolicy.ErrUnsupported
}

// ic returns a pointer to o when it carries a body.
func icOf(o trustchain.SignedObject) *trustchain.SignedObject {
	if len(o.Body) == 0 {
		return nil
	}
	return &o
}
