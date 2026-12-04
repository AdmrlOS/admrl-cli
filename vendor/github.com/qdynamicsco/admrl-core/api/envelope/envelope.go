// Package envelope is the signed envelope the backend puts beside what it
// tells a Linux device to do: a statement binding the message to a subject,
// a device, a time window and (for replies) the request, signed by an issuer
// whose key a root-class certificate vouches for.
//
// This package verifies only; it holds no private-key code.
//
// Contract: specs/signed-envelopes.md (Order step 4, S5).
package envelope

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"

	"github.com/fxamacker/cbor/v2"
	"github.com/qdynamicsco/admrl-core/sigverify"
)

// Wire constants.
const (
	// HeaderName is the NATS message header carrying an envelope, and the
	// onboard request header asking for an enveloped reply.
	HeaderName = "Admrl-Envelope"
	// HeaderRequest is the value of HeaderName on the onboard request.
	HeaderRequest = "1"
	// ContentType is the Content-Type of an enveloped onboard reply
	// (CBOR Enveloped).
	ContentType = "application/vnd.admiral.enveloped+cbor"
	// SubjectOnboard is Statement.Subject of the v2 onboard reply.
	SubjectOnboard = "onboard:v2"
	// Domain is prefixed to the statement bytes to form the signed bytes.
	Domain = "admiral-envelope/v1\n"
)

// Lifetimes and clock tolerance, in seconds.
const (
	// PushLifetime is Expires - IssuedAt for pushes and requests.
	PushLifetime = 300
	// ReplyLifetime is Expires - IssuedAt for replies.
	ReplyLifetime = 120
	// MaxLifetime is the longest Expires - IssuedAt a verifier accepts.
	MaxLifetime = 600
	// Skew is the clock tolerance on both ends of the validity window.
	Skew = 120
)

// Bounds on untrusted input.
const (
	NonceSize = 16
	HashSize  = sha256.Size
	// MaxStatementSize bounds Envelope.Statement.
	MaxStatementSize = 1 << 10
	// MaxEnvelopeSize bounds the CBOR of an Envelope.
	MaxEnvelopeSize = 16 << 10
	// MaxHeaderSize bounds the HeaderName value (unpadded base64url of
	// MaxEnvelopeSize bytes).
	MaxHeaderSize = (MaxEnvelopeSize*8 + 5) / 6
	// MaxEnvelopedSize bounds the CBOR of an Enveloped onboard reply.
	MaxEnvelopedSize = 1 << 20
	// MaxSubject and MaxDeviceID bound the statement's strings.
	MaxSubject  = 256
	MaxDeviceID = 128
	// MaxKID bounds an issuer kid.
	MaxKID = 64
	// maxUnix is 9999-12-31T23:59:59Z.
	maxUnix = 253402300799
)

// Statement is what the issuer signs about one message.
type Statement struct {
	// Subject is the NATS subject the message is sent on; for a reply, the
	// request subject; SubjectOnboard for onboarding.
	Subject  string `cbor:"1,keyasint"`
	DeviceID string `cbor:"2,keyasint"`
	IssuedAt int64  `cbor:"3,keyasint"` // unix seconds
	Expires  int64  `cbor:"4,keyasint"` // unix seconds
	Nonce    []byte `cbor:"5,keyasint"` // NonceSize random bytes
	Payload  []byte `cbor:"6,keyasint"` // sha256 of the exact message bytes
	// Request is set on replies only: sha256 of the exact request bytes.
	Request []byte `cbor:"7,keyasint,omitempty"`
}

// Envelope travels beside the message.
type Envelope struct {
	Statement  []byte          `cbor:"1,keyasint"` // CBOR of Statement, core deterministic
	Signatures []sigverify.Sig `cbor:"2,keyasint"`
	KID        string          `cbor:"3,keyasint"` // issuer certificate kid
}

// Enveloped is the v2 onboard reply body when the agent asked for an
// envelope: the reply it would have had otherwise, byte for byte, and the
// CBOR of its Envelope.
type Enveloped struct {
	Body     []byte `cbor:"1,keyasint"`
	Envelope []byte `cbor:"2,keyasint"`
}

var (
	encMode = func() cbor.EncMode {
		m, err := cbor.CoreDetEncOptions().EncMode()
		if err != nil {
			panic(err)
		}
		return m
	}()
	decMode = func() cbor.DecMode {
		m, err := cbor.DecOptions{
			DupMapKey:         cbor.DupMapKeyEnforcedAPF,
			IndefLength:       cbor.IndefLengthForbidden,
			TagsMd:            cbor.TagsForbidden,
			ExtraReturnErrors: cbor.ExtraDecErrorUnknownField,
			MaxArrayElements:  sigverify.MaxSigs,
			MaxMapPairs:       16,
			MaxNestedLevels:   4,
		}.DecMode()
		if err != nil {
			panic(err)
		}
		return m
	}()
)

// Hash is the sha256 of b, as Statement.Payload and Statement.Request hold it.
func Hash(b []byte) []byte {
	h := sha256.Sum256(b)
	return h[:]
}

// SignedBytes is what the issuer signs: Domain followed by the statement
// CBOR (Envelope.Statement).
func SignedBytes(statement []byte) []byte {
	return append([]byte(Domain), statement...)
}

// EncodeStatement checks s and encodes it as core deterministic CBOR.
func EncodeStatement(s *Statement) ([]byte, error) {
	if err := s.validate(); err != nil {
		return nil, err
	}
	return encMode.Marshal(s)
}

// ParseStatement decodes a statement strictly: unknown or duplicate keys,
// trailing bytes, a form other than core deterministic, wrong nonce or hash
// lengths, bad strings or times and inputs over MaxStatementSize are
// refused. Errors wrap ErrMalformed, or ErrLifetime for a bad window.
func ParseStatement(b []byte) (*Statement, error) {
	if len(b) == 0 || len(b) > MaxStatementSize {
		return nil, fmt.Errorf("%w: statement size %d", ErrMalformed, len(b))
	}
	var s Statement
	if err := decMode.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("%w: statement: %v", ErrMalformed, err)
	}
	if err := s.validate(); err != nil {
		return nil, err
	}
	if again, err := encMode.Marshal(&s); err != nil || !bytes.Equal(again, b) {
		return nil, fmt.Errorf("%w: statement is not core deterministic", ErrMalformed)
	}
	return &s, nil
}

func (s *Statement) validate() error {
	bad := func(what string) error { return fmt.Errorf("%w: statement %s", ErrMalformed, what) }
	switch {
	case !plain(s.Subject, MaxSubject):
		return bad("subject")
	case !plain(s.DeviceID, MaxDeviceID):
		return bad("device id")
	case s.IssuedAt <= 0 || s.IssuedAt > maxUnix || s.Expires <= 0 || s.Expires > maxUnix:
		return bad("time")
	case len(s.Nonce) != NonceSize:
		return bad("nonce")
	case len(s.Payload) != HashSize:
		return bad("payload hash")
	case s.Request != nil && len(s.Request) != HashSize:
		return bad("request hash")
	case s.Expires < s.IssuedAt || s.Expires-s.IssuedAt > MaxLifetime:
		return fmt.Errorf("%w: %d s", ErrLifetime, s.Expires-s.IssuedAt)
	}
	return nil
}

// Encode checks e's shape and encodes it as core deterministic CBOR.
func Encode(e *Envelope) ([]byte, error) {
	if err := e.validate(); err != nil {
		return nil, err
	}
	b, err := encMode.Marshal(e)
	if err == nil && len(b) > MaxEnvelopeSize {
		err = fmt.Errorf("%w: envelope is %d bytes", ErrMalformed, len(b))
	}
	return b, err
}

// Parse decodes the CBOR of an Envelope strictly (unknown or duplicate keys,
// trailing bytes, over MaxEnvelopeSize). It does not parse the statement.
// Errors wrap ErrMalformed.
func Parse(b []byte) (*Envelope, error) {
	if len(b) > MaxEnvelopeSize {
		return nil, fmt.Errorf("%w: envelope too large", ErrMalformed)
	}
	var e Envelope
	if err := decMode.Unmarshal(b, &e); err != nil {
		return nil, fmt.Errorf("%w: envelope: %v", ErrMalformed, err)
	}
	if err := e.validate(); err != nil {
		return nil, err
	}
	return &e, nil
}

func (e *Envelope) validate() error {
	switch {
	case len(e.Statement) == 0 || len(e.Statement) > MaxStatementSize:
		return fmt.Errorf("%w: envelope statement size", ErrMalformed)
	case len(e.Signatures) == 0 || len(e.Signatures) > sigverify.MaxSigs:
		return fmt.Errorf("%w: envelope signature count", ErrMalformed)
	case !plain(e.KID, MaxKID):
		return fmt.Errorf("%w: envelope kid", ErrMalformed)
	}
	return nil
}

// EncodeHeader is the HeaderName value for the envelope CBOR env: unpadded
// base64url.
func EncodeHeader(env []byte) string {
	return base64.RawURLEncoding.EncodeToString(env)
}

// DecodeHeader returns the envelope CBOR of a HeaderName value. It accepts
// only canonical unpadded base64url of at most MaxHeaderSize characters.
// Errors wrap ErrMalformed.
func DecodeHeader(v string) ([]byte, error) {
	if v == "" || len(v) > MaxHeaderSize {
		return nil, fmt.Errorf("%w: header size %d", ErrMalformed, len(v))
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(v)
	if err != nil {
		return nil, fmt.Errorf("%w: header: %v", ErrMalformed, err)
	}
	// The decoder skips CR and LF even in strict mode.
	if EncodeHeader(b) != v {
		return nil, fmt.Errorf("%w: header is not canonical base64url", ErrMalformed)
	}
	return b, nil
}

// EncodeEnveloped encodes an enveloped onboard reply as core deterministic
// CBOR.
func EncodeEnveloped(e *Enveloped) ([]byte, error) {
	if err := e.validate(); err != nil {
		return nil, err
	}
	b, err := encMode.Marshal(e)
	if err == nil && len(b) > MaxEnvelopedSize {
		err = fmt.Errorf("%w: enveloped reply is %d bytes", ErrMalformed, len(b))
	}
	return b, err
}

// ParseEnveloped decodes an enveloped onboard reply strictly. It does not
// parse the envelope. Errors wrap ErrMalformed.
func ParseEnveloped(b []byte) (*Enveloped, error) {
	if len(b) > MaxEnvelopedSize {
		return nil, fmt.Errorf("%w: enveloped reply too large", ErrMalformed)
	}
	var e Enveloped
	if err := decMode.Unmarshal(b, &e); err != nil {
		return nil, fmt.Errorf("%w: enveloped reply: %v", ErrMalformed, err)
	}
	if err := e.validate(); err != nil {
		return nil, err
	}
	return &e, nil
}

func (e *Enveloped) validate() error {
	if len(e.Envelope) == 0 || len(e.Envelope) > MaxEnvelopeSize {
		return fmt.Errorf("%w: enveloped reply envelope size", ErrMalformed)
	}
	if len(e.Body) == 0 {
		return fmt.Errorf("%w: enveloped reply has no body", ErrMalformed)
	}
	return nil
}

// plain reports whether s is 1..max printable ASCII bytes without spaces.
func plain(s string, max int) bool {
	if s == "" || len(s) > max {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] > '~' {
			return false
		}
	}
	return true
}
