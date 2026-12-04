package envelope

import (
	"bytes"
	"errors"
	"fmt"
	"time"

	"github.com/qdynamicsco/admrl-core/sigverify"
)

// Errors of Open, one per check; every one means the envelope is invalid
// (condition EnvelopeInvalid). Returned errors wrap exactly one of them.
var (
	ErrNoIssuer  = errors.New("envelope: no issuer certificate")
	ErrMalformed = errors.New("envelope: malformed")
	ErrKID       = errors.New("envelope: kid is not the issuer's")
	ErrSignature = errors.New("envelope: signatures do not verify")
	ErrSubject   = errors.New("envelope: wrong subject")
	ErrDevice    = errors.New("envelope: wrong device")
	ErrPayload   = errors.New("envelope: payload hash does not match the body")
	ErrRequest   = errors.New("envelope: request hash does not match the request")
	ErrLifetime  = errors.New("envelope: lifetime over the maximum")
	ErrTime      = errors.New("envelope: outside its validity window")
	ErrReplay    = errors.New("envelope: nonce seen before")
)

// Open checks the CBOR envelope env (DecodeHeader of the NATS header, or
// Enveloped.Envelope) for one received message and returns its statement.
//
//   - iss is the held certificate, pol the crypto policy in force (nil:
//     sigverify.DefaultPolicy). Open does not check iss's validity time or
//     enforce flag: the caller decides whether an envelope is needed at all.
//   - subject is the subject the message arrived on; for a reply, the
//     subject the request was sent to; SubjectOnboard for the onboard reply.
//   - deviceID is this device, body the exact message bytes.
//   - request is nil for a push (the statement must carry no request hash)
//     and the exact request bytes for a reply (pass []byte{} for an empty
//     request).
//   - With clockTrusted false the time window is not applied; the lifetime
//     bound and every other check still are.
//
// The nonce is not checked here: on success, call NonceSet.Add.
func Open(env []byte, iss *Issuer, pol *sigverify.Policy, subject, deviceID string, body, request []byte, now time.Time, clockTrusted bool) (*Statement, error) {
	if iss == nil {
		return nil, ErrNoIssuer
	}
	e, err := Parse(env)
	if err != nil {
		return nil, err
	}
	if e.KID != iss.KID {
		return nil, ErrKID
	}
	st, err := ParseStatement(e.Statement)
	if err != nil {
		return nil, err
	}
	if _, err := sigverify.Verify([]sigverify.Entry{iss.Entry()}, pol, sigverify.PurposeEnvelope, SignedBytes(e.Statement), e.Signatures); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSignature, err)
	}
	switch {
	case st.Subject != subject:
		return nil, ErrSubject
	case st.DeviceID != deviceID:
		return nil, ErrDevice
	case !bytes.Equal(st.Payload, Hash(body)):
		return nil, ErrPayload
	case request == nil && st.Request != nil,
		request != nil && !bytes.Equal(st.Request, Hash(request)):
		return nil, ErrRequest
	}
	if clockTrusted {
		t := now.Unix()
		if t+Skew < st.IssuedAt || t-Skew > st.Expires {
			return nil, fmt.Errorf("%w: now %d, window [%d, %d]", ErrTime, t, st.IssuedAt, st.Expires)
		}
	}
	return st, nil
}
