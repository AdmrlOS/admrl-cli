package orgcontrol

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"time"

	"github.com/qdynamicsco/admrl-core/sigverify"
	"github.com/qdynamicsco/admrl-core/sigverify/translog"
)

// Approval wire constants.
const (
	// HeaderName is the message header that carries the approval header, as
	// EncodeHeaderText of its CBOR.
	HeaderName = "Admrl-Approval"
	// MaxHeaderTextSize bounds the HeaderName value (unpadded base64url of
	// MaxHeaderSize bytes).
	MaxHeaderTextSize = (MaxHeaderSize*8 + 5) / 6
	// ApprovalDomain is prefixed to the statement bytes to form the signed
	// bytes of an approval.
	ApprovalDomain = "admiral-approval/v1\n"
)

// Statement is what an approval signs: the organisation allows the items of
// the tree with root Root, of one class, until Expires. Core deterministic
// CBOR with integer keys 1..7.
type Statement struct {
	Org        string `cbor:"1,keyasint"`
	SetVersion uint64 `cbor:"2,keyasint"`
	Class      string `cbor:"3,keyasint"`
	Root       []byte `cbor:"4,keyasint"` // 32 bytes: RFC 6962 tree hash of the leaves
	Issued     int64  `cbor:"5,keyasint"` // unix seconds
	Expires    int64  `cbor:"6,keyasint"` // unix seconds
	Nonce      []byte `cbor:"7,keyasint"` // NonceSize random bytes
}

func (s *Statement) validate() error {
	switch {
	case !ident(s.Org, MaxID):
		return malformed("statement org")
	case s.SetVersion == 0:
		return malformed("statement set version")
	case !knownClass(s.Class):
		return malformed("statement class %q", s.Class)
	case len(s.Root) != sha256.Size:
		return malformed("statement root")
	case s.Issued <= 0 || s.Issued > maxUnix || s.Expires <= s.Issued || s.Expires > maxUnix:
		return malformed("statement times")
	case len(s.Nonce) != NonceSize:
		return malformed("statement nonce")
	}
	return nil
}

func (s *Statement) checkLifetime() error {
	max, _ := MaxLifetime(s.Class)
	if life := time.Duration(s.Expires-s.Issued) * time.Second; life > max {
		return fmt.Errorf("%w: %s for %s, maximum %s", ErrLifetime, life, s.Class, max)
	}
	return nil
}

// EncodeStatement checks s (shape and class lifetime) and encodes it as core
// deterministic CBOR.
func EncodeStatement(s *Statement) ([]byte, error) {
	if err := s.validate(); err != nil {
		return nil, err
	}
	if err := s.checkLifetime(); err != nil {
		return nil, err
	}
	return encMode.Marshal(s)
}

func decodeStatement(b []byte) (*Statement, error) {
	if len(b) == 0 || len(b) > MaxStatementSize {
		return nil, malformed("statement size %d", len(b))
	}
	var s Statement
	if err := parseCBOR(b, &s); err != nil {
		return nil, fmt.Errorf("statement: %w", err)
	}
	if err := s.validate(); err != nil {
		return nil, err
	}
	return &s, nil
}

// ParseStatement decodes a statement strictly (unknown or duplicate keys,
// trailing bytes, a form other than core deterministic, bad fields) and
// checks the class lifetime. Errors wrap ErrMalformed or ErrLifetime.
func ParseStatement(b []byte) (*Statement, error) {
	s, err := decodeStatement(b)
	if err != nil {
		return nil, err
	}
	if err := s.checkLifetime(); err != nil {
		return nil, err
	}
	return s, nil
}

// ApprovalSignedBytes is what is signed for an approval statement.
func ApprovalSignedBytes(statement []byte) []byte {
	return append([]byte(ApprovalDomain), statement...)
}

// Leaf is the tree leaf of one item:
//
//	sha256(0x00 || class || 0x00 || deviceID || 0x00 || subjectClass || 0x00 || contentHash)
//
// where the strings are their ASCII bytes. They cannot contain 0x00 and the
// last field is 32 bytes, so the encoding is unambiguous. contentHash is the
// sha256 of the item's content. The leaf enters the tree as translog.Root
// takes a leaf (RFC 6962: hashed again with prefix 0x00).
func Leaf(class, deviceID, subjectClass string, contentHash [32]byte) ([32]byte, error) {
	if !knownClass(class) || !plain(deviceID, MaxDeviceID) || !plain(subjectClass, MaxSubjectClass) {
		return [32]byte{}, ErrQuery
	}
	h := sha256.New()
	for _, f := range []string{class, deviceID, subjectClass} {
		h.Write([]byte{0})
		h.Write([]byte(f))
	}
	h.Write([]byte{0})
	h.Write(contentHash[:])
	var out [32]byte
	h.Sum(out[:0])
	return out, nil
}

// SignedDelegation is a delegation document with its signatures.
type SignedDelegation struct {
	Doc        []byte          `cbor:"1,keyasint"`
	Signatures []sigverify.Sig `cbor:"2,keyasint"`
}

// Header is the value of HeaderName (core deterministic CBOR): an approval
// statement, its signatures and the inclusion proof of one item. With
// Delegation set, Signatures are the delegate's pair; without, they are the
// pairs of at least the threshold of the key set's signers.
type Header struct {
	Statement  []byte            `cbor:"1,keyasint"`
	Signatures []sigverify.Sig   `cbor:"2,keyasint"`
	Delegation *SignedDelegation `cbor:"3,keyasint,omitempty"`
	LeafIndex  uint64            `cbor:"4,keyasint"`
	TreeSize   uint64            `cbor:"5,keyasint"`
	Path       [][]byte          `cbor:"6,keyasint,omitempty"` // RFC 6962 audit path, 32 bytes each
}

func (h *Header) validate() error {
	switch {
	case len(h.Statement) == 0 || len(h.Statement) > MaxStatementSize:
		return malformed("header statement size")
	case h.TreeSize == 0 || h.LeafIndex >= h.TreeSize:
		return malformed("leaf index outside the tree")
	case len(h.Path) > MaxPath:
		return malformed("path too long")
	}
	if err := sigShape(h.Signatures, MaxSigs); err != nil {
		return err
	}
	for _, p := range h.Path {
		if len(p) != sha256.Size {
			return malformed("path hash is not 32 bytes")
		}
	}
	if d := h.Delegation; d != nil {
		if len(d.Doc) == 0 || len(d.Doc) > MaxDelegationSize {
			return malformed("delegation size")
		}
		return sigShape(d.Signatures, MaxSigs)
	}
	return nil
}

// EncodeHeader checks h's shape and encodes it as core deterministic CBOR.
func EncodeHeader(h *Header) ([]byte, error) {
	if err := h.validate(); err != nil {
		return nil, err
	}
	b, err := encMode.Marshal(h)
	if err == nil && len(b) > MaxHeaderSize {
		err = malformed("header is %d bytes", len(b))
	}
	return b, err
}

// EncodeHeaderText is the HeaderName value for the header CBOR hdr: unpadded
// base64url, as api/envelope encodes its header.
func EncodeHeaderText(hdr []byte) string {
	return base64.RawURLEncoding.EncodeToString(hdr)
}

// DecodeHeaderText returns the header CBOR of a HeaderName value. It accepts
// only canonical unpadded base64url of 1..MaxHeaderTextSize characters (the
// size is checked before decoding): no padding, no whitespace, no standard
// alphabet, no non-zero trailing bits. Errors wrap ErrMalformed.
func DecodeHeaderText(s string) ([]byte, error) {
	if s == "" || len(s) > MaxHeaderTextSize {
		return nil, malformed("header text size %d", len(s))
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, malformed("header text: %v", err)
	}
	// The decoder skips CR and LF even in strict mode.
	if EncodeHeaderText(b) != s {
		return nil, malformed("header text is not canonical base64url")
	}
	return b, nil
}

// ParseHeader decodes a header strictly: over MaxHeaderSize, unknown or
// duplicate keys, trailing bytes, a form other than core deterministic and
// bad shapes are refused. It does not parse the statement or the delegation.
// Errors wrap ErrMalformed.
func ParseHeader(b []byte) (*Header, error) {
	if len(b) == 0 || len(b) > MaxHeaderSize {
		return nil, malformed("header size %d", len(b))
	}
	var h Header
	if err := parseCBOR(b, &h); err != nil {
		return nil, fmt.Errorf("header: %w", err)
	}
	if err := h.validate(); err != nil {
		return nil, err
	}
	return &h, nil
}

// Query is what the verifier knows about the item it holds.
type Query struct {
	DeviceID string
	// FleetID is the device's fleet; checked against a delegation's scope.
	FleetID string
	Class   string
	// SubjectClass names the kind of message within the class (for example
	// the desired-state section or the command subject); part of the leaf.
	SubjectClass string
	// ContentHash is the sha256 of the item's content as received.
	ContentHash [32]byte
	Now         time.Time
	// ClockTrusted false skips every time window; nothing else changes.
	ClockTrusted bool
}

// Accepted describes a verified approval, for the replay store and the logs.
type Accepted struct {
	// Leaf is the item's leaf.
	Leaf [32]byte
	// Statement is the sha256 of the statement bytes. The replay key is
	// (Statement, Leaf): one approval of one item. The leaf alone would refuse
	// a second approval of identical content (the same command twice).
	Statement [32]byte
	// Expires is when the approval stops verifying (a replay store keeps the
	// leaf until then).
	Expires time.Time
	// Signers are the kids that signed the statement: the delegate, or the
	// key set signers that met the threshold.
	Signers []string
	// Delegation is the delegation id when a delegate signed.
	Delegation string
	// TimeChecked is false when the clock was not trusted and no validity
	// window was applied.
	TimeChecked bool
}

// Verify is the one check of an approval header, for devices and the
// backend. In order, each failure wrapping one sentinel:
//
//  1. set present (ErrNoKeySet), query fields valid (ErrQuery);
//  2. header and statement decode within their caps in canonical form
//     (ErrMalformed);
//  3. statement org equal to the pinned set's (ErrOrg) and set version not
//     above it (ErrSetVersion); an older version is fine, signatures are
//     counted against the pinned set (C-D17);
//  4. statement class equals q.Class (ErrClass);
//  5. statement lifetime within the class maximum (ErrLifetime);
//  6. with a trusted clock, now within [Issued-Skew, Expires) (ErrNotYet,
//     ErrExpired);
//  7. signatures: with a delegation, VerifyDelegation (ErrMalformed, ErrOrg,
//     ErrSetVersion, ErrRevoked, ErrDelegThreshold against the pinned
//     set), then Covers for the class and q.FleetID (ErrDelegClass,
//     ErrScope, ErrDelegNotYet, ErrDelegExpired), then the delegate's pair
//     over the statement (ErrDelegate); without one, the pinned set's
//     threshold of its signers (ErrThreshold);
//  8. the leaf recomputed from q is in the tree at the header's index and
//     size with the statement's root (ErrProof).
//
// Replay is the caller's: see Accepted.
func Verify(set *KeySet, hdr []byte, q Query) (Accepted, error) {
	if set == nil {
		return Accepted{}, ErrNoKeySet
	}
	leaf, err := Leaf(q.Class, q.DeviceID, q.SubjectClass, q.ContentHash)
	if err != nil {
		return Accepted{}, err
	}
	h, err := ParseHeader(hdr)
	if err != nil {
		return Accepted{}, err
	}
	st, err := decodeStatement(h.Statement)
	if err != nil {
		return Accepted{}, err
	}
	switch {
	case st.Org != set.Org:
		return Accepted{}, ErrOrg
	case st.SetVersion > set.Version:
		return Accepted{}, fmt.Errorf("%w: statement for %d, set is %d", ErrSetVersion, st.SetVersion, set.Version)
	case st.Class != q.Class:
		return Accepted{}, ErrClass
	}
	if err := st.checkLifetime(); err != nil {
		return Accepted{}, err
	}
	now := q.Now.Unix()
	if q.ClockTrusted {
		if now+int64(Skew/time.Second) < st.Issued {
			return Accepted{}, ErrNotYet
		}
		if now >= st.Expires {
			return Accepted{}, ErrExpired
		}
	}
	acc := Accepted{Leaf: leaf, Statement: sha256.Sum256(h.Statement), Expires: time.Unix(st.Expires, 0).UTC(), TimeChecked: q.ClockTrusted}
	msg := ApprovalSignedBytes(h.Statement)
	if h.Delegation != nil {
		d, err := VerifyDelegation(set, h.Delegation.Doc, h.Delegation.Signatures)
		if err != nil {
			return Accepted{}, err
		}
		if err := d.Covers(q.Class, q.FleetID, q.Now, q.ClockTrusted); err != nil {
			return Accepted{}, err
		}
		if acc.Signers = signedBy([]Signer{d.Delegate}, msg, h.Signatures); len(acc.Signers) == 0 {
			return Accepted{}, ErrDelegate
		}
		acc.Delegation = d.ID
	} else {
		var ok bool
		if acc.Signers, ok = set.threshold(msg, h.Signatures); !ok {
			return Accepted{}, ErrThreshold
		}
	}
	if !bytes.Equal(translog.InclusionRoot(leaf[:], h.LeafIndex, h.TreeSize, h.Path), st.Root) {
		return Accepted{}, ErrProof
	}
	return acc, nil
}
