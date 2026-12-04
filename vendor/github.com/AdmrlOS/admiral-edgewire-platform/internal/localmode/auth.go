package localmode

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/internal/customer/grant"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/identity"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/session"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/sessionpolicy"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/sigalg"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/wirecodec"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/sigform"
	"github.com/fxamacker/cbor/v2"
)

// Stream targets of a local session: the control channel (one CBOR op per
// stream) and the workload applications (admrl-core localmode App*).
const (
	TargetControl = "control"
	TargetExec    = "workload-exec"
	TargetFiles   = "workload-files"
	TargetDev     = "workload-dev"
	TargetForward = "forward"
)

// Targets is the fixed target set of every local session.
var Targets = []string{TargetControl, TargetDev, TargetExec, TargetFiles, TargetForward}

// IsTarget reports whether t is a local session target.
func IsTarget(t string) bool {
	for _, x := range Targets {
		if x == t {
			return true
		}
	}
	return false
}

// preset is the local transport preset (LAN only; not tunable).
var preset = grant.TransportParams{MaxIdleTimeoutMs: 30000, KeepAliveMs: 10000, StreamWindowInit: 512 << 10, StreamWindowMax: 16 << 20,
	ConnWindowMax: 64 << 20, MaxIncomingStream: 64}

// Auth is the first control message of each side: the client sends its
// credential, the device (only after verifying it) its certificate. Both
// sign the transcript. An ML-DSA-65 signer fills sig_mldsa65 (the bytes of
// before sig_pq), any other signer sig_pq and no sig_mldsa65.
type Auth struct {
	Role       identity.Role `cbor:"role"`
	Cred       *Signed       `cbor:"cred,omitempty"`
	Cert       *Signed       `cbor:"cert,omitempty"`
	SigEd25519 []byte        `cbor:"sig_ed25519"`
	SigMLDSA65 []byte        `cbor:"sig_mldsa65,omitempty"`
	SigPQ      *sigalg.Sig   `cbor:"sig_pq,omitempty"`
}

// Input is the signer's view of the connection.
type Input struct {
	Role               identity.Role
	SID                string
	CredBody, CertBody []byte
	SignerSPKI         []byte
	PeerSPKI           []byte
	Exporter           []byte // EKM(AuthLabel, sid, 64)
}

// Bytes is DomainAuth || role || sid || H(cred body) || H(cert body or
// empty) || H(signer SPKI) || H(peer SPKI) || exporter.
func (in Input) Bytes() ([]byte, error) {
	if in.Role != identity.RoleClient && in.Role != identity.RoleDevice {
		return nil, errors.New("localmode: bad role")
	}
	if len(in.Exporter) != AuthExportLen || !idRe.MatchString(in.SID) {
		return nil, errors.New("localmode: bad exporter or sid")
	}
	if in.Role == identity.RoleClient && in.CertBody != nil {
		return nil, errors.New("localmode: client binds no certificate")
	}
	b := make([]byte, 0, 256)
	b = append(b, DomainAuth...)
	b = append(b, in.Role...)
	b = append(b, in.SID...)
	for _, v := range [][]byte{in.CredBody, in.CertBody, in.SignerSPKI, in.PeerSPKI} {
		h := sha256.Sum256(v)
		b = append(b, h[:]...)
	}
	return append(b, in.Exporter...), nil
}

// Exporter is the TLS keying material exporter of a connection.
type Exporter func(label string, context []byte, length int) ([]byte, error)

// SID derives "ll_" || hex(EKM(SIDLabel, empty, 10)) and the Auth exporter
// EKM(AuthLabel, sid, 64).
func SID(ekm Exporter) (sid string, exp []byte, err error) {
	b, err := ekm(SIDLabel, nil, SIDExportLen)
	if err != nil || len(b) != SIDExportLen {
		return "", nil, errors.New("localmode: exporter failed")
	}
	sid = SIDPrefix + hex.EncodeToString(b)
	exp, err = ekm(AuthLabel, []byte(sid), AuthExportLen)
	if err != nil || len(exp) != AuthExportLen {
		return "", nil, errors.New("localmode: exporter failed")
	}
	return sid, exp, nil
}

// BuildAuth signs the local side's message.
func BuildAuth(k *identity.Keypair, in Input, cred, cert *Signed) (Auth, error) {
	msg, err := in.Bytes()
	if err != nil {
		return Auth{}, err
	}
	sig, err := k.Sign(msg)
	if err != nil {
		return Auth{}, err
	}
	a := Auth{Role: in.Role, SigEd25519: sig.Ed25519, SigMLDSA65: sig.MLDSA65, SigPQ: sig.PQ}
	if in.Role == identity.RoleClient {
		a.Cred = cred
	} else {
		a.Cert = cert
	}
	return a, nil
}

// VerifyAuth checks a peer message against the verifier's own view in
// (its own SPKI as SignerSPKI; the peer signed the mirror image). pub is
// the holder key (peer client) or the device key (peer device).
func VerifyAuth(a Auth, want identity.Role, pub identity.PublicKey, in Input) error {
	if a.Role != want {
		return fmt.Errorf("localmode: role %q, want %q", a.Role, want)
	}
	if (want == identity.RoleClient && (a.Cred == nil || a.Cert != nil)) || (want == identity.RoleDevice && (a.Cert == nil || a.Cred != nil)) {
		return errors.New("localmode: wrong objects for role")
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
// such as a customer lan_auth or a rescue LAN Auth, reject).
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

// authority is the fixed sessionpolicy.Authority of a local session: the
// initial snapshot only, no renewal (UNSUPPORTED).
type authority struct {
	snap sessionpolicy.Snapshot
	err  error
}

func newAuthority(sid string, c *Credential, credBody []byte, rootPub, devicePub identity.PublicKey) *authority {
	p, err := grant.ResolveWith(preset, grant.TransportParams{}, grant.Limits{})
	if err != nil {
		return &authority{err: err}
	}
	return &authority{snap: sessionpolicy.Snapshot{IssuerKID: c.RootKID, IssuerPub: rootPub, SID: sid, Rev: 1, ClientPub: c.HolderPub, DevicePub: devicePub,
		Transcript: append([]byte(nil), credBody...), Targets: append([]string(nil), Targets...), NBF: c.NBF, EXP: c.EXP, Params: p}}
}

func (a *authority) Initial() (sessionpolicy.Snapshot, error) { return a.snap, a.err }
func (a *authority) Check(sessionpolicy.Credential, time.Time) (sessionpolicy.Snapshot, error) {
	return sessionpolicy.Snapshot{}, sessionpolicy.ErrUnsupported
}
func (a *authority) Accept(sessionpolicy.Credential, time.Time) (sessionpolicy.Snapshot, sessionpolicy.Change, []string, error) {
	return sessionpolicy.Snapshot{}, "", nil, sessionpolicy.ErrUnsupported
}

// ClientAuthority is the client's initial authority: no session id and no
// device key yet (the exchange binds both).
func ClientAuthority(c *Credential, body []byte) sessionpolicy.Authority {
	return newAuthority("", c, body, identity.PublicKey{}, identity.PublicKey{})
}

// DeviceState is the device's view at admission.
type DeviceState struct {
	Root     identity.PublicKey // the pinned local root
	DeviceID string
	CertObj  Signed // this device's self-signed certificate
	MinNBF   int64
}

// Accepted is an admitted local session.
type Accepted struct {
	SID       string
	Cred      *Credential
	CredBody  []byte
	Start     time.Time
	Authority sessionpolicy.Authority
}

func refuse(err error) error {
	var e *session.Error
	if errors.As(err, &e) {
		return e
	}
	return &session.Error{Code: Code(err), Reason: err.Error()}
}

// DeviceExchange is the device half on the control stream: read the client
// Auth, verify its credential against the pinned root (signature, body,
// time), admit it (min_nbf, device coverage), verify the holder's
// transcript signature, run admit (returning its release) and only then
// write the device Auth. Nothing is written to ctrl before all of that
// succeeded. state is read once; it fails with DISABLED when local mode is
// off. On success the caller owns release.
func DeviceExchange(ctrl io.ReadWriter, ch session.LANChannel, key *identity.Keypair, state func() (*DeviceState, error), now time.Time,
	admit func(*Accepted) (release func(), err error)) (*Accepted, func(), error) {
	st, err := state()
	if err != nil {
		return nil, nil, refuse(err)
	}
	sid, exp, err := SID(ch.TLS.ExportKeyingMaterial)
	if err != nil {
		return nil, nil, &session.Error{Code: session.AuthFailed, Reason: err.Error()}
	}
	a, err := ReadAuth(ctrl)
	if err != nil {
		return nil, nil, &session.Error{Code: session.AuthFailed, Reason: err.Error()}
	}
	if a.Role != identity.RoleClient || a.Cred == nil || a.Cert != nil {
		return nil, nil, &session.Error{Code: session.AuthFailed, Reason: "not a client local auth"}
	}
	cred, err := VerifyCredential(st.Root, *a.Cred, now)
	if err != nil {
		return nil, nil, refuse(err)
	}
	if err := cred.Admit(st.DeviceID, st.MinNBF); err != nil {
		return nil, nil, refuse(err)
	}
	in := Input{Role: identity.RoleDevice, SID: sid, CredBody: a.Cred.Body, CertBody: st.CertObj.Body, SignerSPKI: ch.LocalSPKI, PeerSPKI: ch.PeerSPKI, Exporter: exp}
	if err := VerifyAuth(*a, identity.RoleClient, cred.HolderPub, in); err != nil {
		return nil, nil, &session.Error{Code: session.AuthFailed, Reason: err.Error()}
	}
	acc := &Accepted{SID: sid, Cred: cred, CredBody: append([]byte(nil), a.Cred.Body...), Start: now,
		Authority: newAuthority(sid, cred, a.Cred.Body, st.Root, key.Public())}
	release := func() {}
	if admit != nil {
		r, err := admit(acc)
		if err != nil {
			var e *session.Error
			if !errors.As(err, &e) {
				err = &session.Error{Code: session.Busy, Reason: err.Error()}
			}
			return nil, nil, err
		}
		if r != nil {
			release = r
		}
	}
	certObj := st.CertObj
	mine, err := BuildAuth(key, in, nil, &certObj)
	if err == nil {
		err = WriteAuth(ctrl, mine)
	}
	if err != nil {
		release()
		return nil, nil, &session.Error{Code: session.AuthFailed, Reason: err.Error()}
	}
	return acc, release, nil
}

// ClientParams is the client side of the exchange.
type ClientParams struct {
	Key     *identity.Keypair // holder key
	Cred    Signed
	RootKID string
	Device  string // "" accepts any device of the root
	// Pin decides whether the device key is trusted (TOFU store); an error
	// fails the exchange before the session starts.
	Pin func(dev string, pub identity.PublicKey) error
}

// ClientExchange is the client half: send the client Auth, read the
// device Auth, verify the self-signed device certificate (pinning RootKID,
// the requested device), the device's transcript signature, then Pin. It
// returns the session id and the device certificate.
func ClientExchange(ctrl io.ReadWriter, ch session.LANChannel, p ClientParams) (string, *DeviceCert, error) {
	sid, exp, err := SID(ch.TLS.ExportKeyingMaterial)
	if err != nil {
		return "", nil, &session.Error{Code: session.AuthFailed, Reason: err.Error()}
	}
	in := Input{Role: identity.RoleClient, SID: sid, CredBody: p.Cred.Body, SignerSPKI: ch.LocalSPKI, PeerSPKI: ch.PeerSPKI, Exporter: exp}
	cred := p.Cred
	mine, err := BuildAuth(p.Key, in, &cred, nil)
	if err != nil {
		return "", nil, &session.Error{Code: session.AuthFailed, Reason: err.Error()}
	}
	if err := WriteAuth(ctrl, mine); err != nil {
		return "", nil, &session.Error{Code: session.AuthFailed, Reason: err.Error()}
	}
	a, err := ReadAuth(ctrl)
	if err != nil {
		return "", nil, err // the engine reports the device's close code
	}
	if a.Role != identity.RoleDevice || a.Cert == nil || a.Cred != nil {
		return "", nil, &session.Error{Code: session.AuthFailed, Reason: "not a device local auth"}
	}
	cert, err := VerifyDeviceCert(*a.Cert, p.RootKID)
	if err != nil {
		return "", nil, &session.Error{Code: session.AuthFailed, Reason: "device certificate: " + err.Error()}
	}
	if p.Device != "" && cert.Dev != p.Device {
		return "", nil, &session.Error{Code: session.AuthFailed, Reason: "device certificate is not the requested device's"}
	}
	in.CertBody = a.Cert.Body
	if err := VerifyAuth(*a, identity.RoleDevice, cert.DevicePub, in); err != nil {
		return "", nil, &session.Error{Code: session.AuthFailed, Reason: err.Error()}
	}
	if p.Pin == nil {
		return "", nil, &session.Error{Code: session.AuthFailed, Reason: "no pin decision"}
	}
	if err := p.Pin(cert.Dev, cert.DevicePub); err != nil {
		return "", nil, &session.Error{Code: session.AuthFailed, Reason: "device key not trusted: " + err.Error()}
	}
	return sid, cert, nil
}
