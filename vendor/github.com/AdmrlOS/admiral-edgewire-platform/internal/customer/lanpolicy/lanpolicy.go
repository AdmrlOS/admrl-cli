// Package lanpolicy is the sessionpolicy.Authority of a LAN session
// (spec/lan.md section 6.2): the initial snapshot comes from a verified LAN
// credential and device certificate; there is no renewal, so Check and
// Accept always fail with UNSUPPORTED.
package lanpolicy

import (
	"errors"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/identity"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/customer/lancred"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/sessionpolicy"
)

// ErrUnsupported is returned by Check and Accept: LAN sessions never renew.
var ErrUnsupported = sessionpolicy.ErrUnsupported

// Policy is a fixed LAN authorisation.
type Policy struct {
	snap sessionpolicy.Snapshot
	err  error
}

// New builds the policy for session sid from a verified credential (its
// issuer key issuerKID/issuerPub) and the device certificate's key.
// Transcript is the credential body (spec/lan.md section 4.4). A client
// passes an empty sid and device key: the session binds both after the
// device's LAN Auth verified.
func New(sid string, cred *lancred.Credential, credBody []byte, issuerKID string, issuerPub, devicePub identity.PublicKey) *Policy {
	p := &Policy{}
	if cred == nil {
		p.err = errors.New("lanpolicy: credential required")
		return p
	}
	params, err := cred.Params()
	if err != nil {
		p.err = err
		return p
	}
	p.snap = sessionpolicy.Snapshot{IssuerKID: issuerKID, IssuerPub: issuerPub, SID: sid, Rev: 1,
		ClientPub: cred.HolderPub, DevicePub: devicePub, Transcript: append([]byte(nil), credBody...),
		Targets: append([]string(nil), cred.Targets...), NBF: cred.NBF, EXP: cred.EXP, Params: params}
	return p
}

// Initial returns the snapshot.
func (p *Policy) Initial() (sessionpolicy.Snapshot, error) {
	if p == nil {
		return sessionpolicy.Snapshot{}, errors.New("lanpolicy: policy required")
	}
	return p.snap, p.err
}

// Check always fails: LAN sessions have no successor credentials.
func (p *Policy) Check(sessionpolicy.Credential, time.Time) (sessionpolicy.Snapshot, error) {
	return sessionpolicy.Snapshot{}, ErrUnsupported
}

// Accept always fails: LAN sessions have no successor credentials.
func (p *Policy) Accept(sessionpolicy.Credential, time.Time) (sessionpolicy.Snapshot, sessionpolicy.Change, []string, error) {
	return sessionpolicy.Snapshot{}, "", nil, ErrUnsupported
}
