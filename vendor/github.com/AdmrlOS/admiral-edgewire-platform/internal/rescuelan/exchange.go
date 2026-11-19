package rescuelan

import (
	"errors"
	"io"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/internal/customer/lancred"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/customer/trustchain"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/identity"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/session"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/sessionpolicy"
)

// DeviceState is the device's view at admission: its verified certificate
// and the objects it sends, the cached policy and the live vetoes.
type DeviceState struct {
	Cert        *lancred.DeviceCert
	CertObj, IC Signed
	Policy      *Policy
	SSHDisabled bool
	MinNBF      int64
	Revoked     func(id string) bool
}

// Accepted is an admitted rescue LAN session.
type Accepted struct {
	SID, App, Service string
	Cred              *Credential
	CredBody          []byte
	CredKID           string
	Start             time.Time
	// End is the Unix time the session must end (SessionEnd).
	End       int64
	Authority sessionpolicy.Authority
}

func refuse(err error) error {
	var e *session.Error
	if errors.As(err, &e) {
		return e
	}
	return &session.Error{Code: Code(err), Reason: err.Error()}
}

// DeviceExchange is the device half of section 5 and 6 on the control
// stream: read the client Auth, verify the credential (Verify), admit it
// (Admit, with the application and service the Auth names), verify the
// holder signature, run admit (slot admission, returning its release) and
// only then send the device Auth. Nothing is written before the credential
// and the holder signature verified. state is read once (step 0 is the
// caller's: state fails with DISABLED when rescue LAN is off or the device
// certificate is invalid). On success the caller owns release.
func DeviceExchange(ctrl io.ReadWriter, ch session.LANChannel, key *identity.Keypair, chain Chain, state func() (*DeviceState, error), now time.Time,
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
		return nil, nil, &session.Error{Code: session.AuthFailed, Reason: "not a client rescue lan auth"}
	}
	cred, issuerPub, err := Verify(chain, *a.Cred, icOf(a.IC), now) // steps 1-3
	if err != nil {
		return nil, nil, refuse(err)
	}
	if err := cred.Admit(st.Cert, Request{App: a.App, Service: a.Service, Policy: st.Policy, SSHDisabled: st.SSHDisabled, MinNBF: st.MinNBF, Revoked: st.Revoked}); err != nil {
		return nil, nil, refuse(err) // steps 3-5
	}
	in := Input{Role: identity.RoleDevice, SID: sid, App: a.App, Service: a.Service, CredBody: a.Cred.Body, CertBody: st.CertObj.Body,
		SignerSPKI: ch.LocalSPKI, PeerSPKI: ch.PeerSPKI, Exporter: exp}
	if err := VerifyAuth(*a, identity.RoleClient, cred.HolderPub, in); err != nil { // step 6
		return nil, nil, &session.Error{Code: session.AuthFailed, Reason: err.Error()}
	}
	end := cred.SessionEnd(a.App, st.Policy, st.Cert, now)
	acc := &Accepted{SID: sid, App: a.App, Service: a.Service, Cred: cred, CredBody: append([]byte(nil), a.Cred.Body...), CredKID: a.Cred.KID, Start: now, End: end,
		Authority: newAuthority(sid, a.App, cred, a.Cred.Body, a.Cred.KID, issuerPub, key.Public(), end)}
	release := func() {}
	if admit != nil { // step 7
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
	mine, err := BuildAuth(key, in, nil, &certObj, st.IC)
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
	CredIC  Signed // issuer certificate of Cred's kid (may be empty)
	App     string
	Service string
	Device  string
	Org     string
	Disc    []byte // when the address came from the keyed name, the expected disc
	Std     *trustchain.Chain
	Now     func() time.Time
	OnCert  func(cert Signed, ic Signed)
}

// ClientExchange is the client half of section 6: send the client Auth,
// read the device Auth, verify the device certificate as spec/lan.md 4.2
// (standard chain, requested device and organisation, discovery key when
// resolved by name) and the device signature. It returns the session id and
// the device key.
func ClientExchange(ctrl io.ReadWriter, ch session.LANChannel, p ClientParams) (string, identity.PublicKey, error) {
	sid, exp, err := SID(ch.TLS.ExportKeyingMaterial)
	if err != nil {
		return "", identity.PublicKey{}, &session.Error{Code: session.AuthFailed, Reason: err.Error()}
	}
	in := Input{Role: identity.RoleClient, SID: sid, App: p.App, Service: p.Service, CredBody: p.Cred.Body, SignerSPKI: ch.LocalSPKI, PeerSPKI: ch.PeerSPKI, Exporter: exp}
	cred := p.Cred
	mine, err := BuildAuth(p.Key, in, &cred, nil, p.CredIC)
	if err != nil {
		return "", identity.PublicKey{}, &session.Error{Code: session.AuthFailed, Reason: err.Error()}
	}
	if err := WriteAuth(ctrl, mine); err != nil {
		return "", identity.PublicKey{}, &session.Error{Code: session.AuthFailed, Reason: err.Error()}
	}
	a, err := ReadAuth(ctrl)
	if err != nil {
		return "", identity.PublicKey{}, err // the engine reports the device's close code
	}
	if a.Cert == nil {
		return "", identity.PublicKey{}, &session.Error{Code: session.AuthFailed, Reason: "no device certificate"}
	}
	now := time.Now()
	if p.Now != nil {
		now = p.Now()
	}
	cert, err := lancred.VerifyDeviceCert(p.Std, *a.Cert, icOf(a.IC), now)
	if err != nil {
		return "", identity.PublicKey{}, &session.Error{Code: session.AuthFailed, Reason: "device certificate: " + err.Error()}
	}
	if cert.Dev != p.Device || cert.Org != p.Org || (p.Disc != nil && string(cert.Disc) != string(p.Disc)) {
		return "", identity.PublicKey{}, &session.Error{Code: session.AuthFailed, Reason: "device certificate is not the requested device's"}
	}
	in.CertBody = a.Cert.Body
	if err := VerifyAuth(*a, identity.RoleDevice, cert.DevicePub, in); err != nil {
		return "", identity.PublicKey{}, &session.Error{Code: session.AuthFailed, Reason: err.Error()}
	}
	if p.OnCert != nil {
		p.OnCert(*a.Cert, a.IC)
	}
	return sid, cert.DevicePub, nil
}

// ClientAuthority is the client's initial authority: no session id and no
// device key yet (the exchange binds both).
func ClientAuthority(app string, c *Credential, body []byte, kid string) sessionpolicy.Authority {
	return newAuthority("", app, c, body, kid, identity.PublicKey{}, identity.PublicKey{}, c.EXP)
}
