package orgcontrol

import (
	"crypto/sha256"

	"github.com/fxamacker/cbor/v2"
)

// Session approval (class session, C-D9).
//
// The EdgeWire open request (cmd.<device>.ew.open) is the platform's signed
// grant, core deterministic CBOR with text keys {kid, grant, sig_ed25519,
// sig_mldsa65}; grant holds the exact bytes the issuer signed. The approval
// travels in the same map under ApprovalField (a byte string holding one
// approval header), beside the grant:
//
//	{"kid": tstr, "grant": bstr, "sig_ed25519": bstr, "sig_mldsa65": bstr,
//	 ? "org_approval": bstr}
//
// Content: SessionContent(grant), the sha256 of the signed grant bytes; kid
// and signatures are not content. Subject class: SessionSubjectClass of the
// grant's application. Replay: Accepted's (Statement, Leaf) until
// Accepted.Expires (C-D17); a grant is minted per open with a fresh session
// id, so an approval opens one session.
//
// Devices decode the open request strictly today and refuse an unknown key,
// so a sender adds ApprovalField only for an agent that reports support. A
// device splits the field off with SplitSessionOpen and hands the rest, the
// open request as it is today (byte for byte when the sender's map was core
// deterministic), to the grant verifier.

// Session bounds.
const (
	// MaxSessionGrantSize bounds an open request without the approval (the
	// agent's bound today).
	MaxSessionGrantSize = 64 << 10
	// MaxSessionOpenSize bounds an open request with the approval: the
	// grant part, the header and the key with its byte string head.
	MaxSessionOpenSize = MaxSessionGrantSize + MaxHeaderSize + 32
)

var sessionDec = func() cbor.DecMode {
	m, err := cbor.DecOptions{
		DupMapKey:   cbor.DupMapKeyEnforcedAPF,
		IndefLength: cbor.IndefLengthForbidden,
		TagsMd:      cbor.TagsForbidden,
		MaxMapPairs: 64,
	}.DecMode()
	if err != nil {
		panic(err)
	}
	return m
}()

// SessionSubjectClass is the subject class of a grant for application (the
// grant's "application"): "ew." followed by it, for example
// "ew.workload-forward" (customer grants) or "ew.admin-ssh" (rescue grants).
func SessionSubjectClass(application string) (string, error) {
	s := "ew." + application
	if application == "" || !plain(s, MaxSubjectClass) {
		return "", ErrQuery
	}
	return s, nil
}

// SessionContent is the content hash of a session item: sha256 of the signed
// grant bytes (the open request's "grant").
func SessionContent(grant []byte) [32]byte {
	return sha256.Sum256(grant)
}

// SplitSessionOpen splits an open request into the open request without
// ApprovalField (core deterministic CBOR of the remaining keys; req itself
// when the field is absent), the approval header (nil when absent) and the
// signed grant bytes. The request must be one CBOR map with text keys, no
// duplicates, at most MaxSessionOpenSize bytes; without the field at most
// MaxSessionGrantSize. Errors wrap ErrMalformed.
func SplitSessionOpen(req []byte) (open, approval, grant []byte, err error) {
	m, err := decodeOpen(req, MaxSessionOpenSize)
	if err != nil {
		return nil, nil, nil, err
	}
	if g, ok := m["grant"]; !ok || sessionDec.Unmarshal(g, &grant) != nil || len(g) == 0 || g[0]>>5 != 2 || len(grant) == 0 {
		return nil, nil, nil, malformed("open request without a grant byte string")
	}
	open = req
	if raw, ok := m[ApprovalField]; ok {
		if approval, err = ParseApproval(raw); err != nil {
			return nil, nil, nil, err
		}
		delete(m, ApprovalField)
		if open, err = encMode.Marshal(m); err != nil {
			return nil, nil, nil, malformed("open request: %v", err)
		}
	}
	if len(open) > MaxSessionGrantSize {
		return nil, nil, nil, malformed("open request of %d bytes", len(open))
	}
	return open, approval, grant, nil
}

// AttachSessionApproval adds hdr (an approval header, 1..MaxHeaderSize
// bytes) to the open request open under ApprovalField and returns core
// deterministic CBOR. open must not carry the field already.
func AttachSessionApproval(open, hdr []byte) ([]byte, error) {
	if len(hdr) == 0 || len(hdr) > MaxHeaderSize {
		return nil, malformed("approval header of %d bytes", len(hdr))
	}
	m, err := decodeOpen(open, MaxSessionGrantSize)
	if err != nil {
		return nil, err
	}
	if _, ok := m[ApprovalField]; ok {
		return nil, malformed("open request already carries an approval")
	}
	if m[ApprovalField], err = encMode.Marshal(hdr); err != nil {
		return nil, malformed("approval: %v", err)
	}
	b, err := encMode.Marshal(m)
	if err != nil {
		return nil, malformed("open request: %v", err)
	}
	return b, nil
}

func decodeOpen(b []byte, max int) (map[string]cbor.RawMessage, error) {
	if len(b) == 0 || len(b) > max {
		return nil, malformed("open request of %d bytes", len(b))
	}
	var m map[string]cbor.RawMessage
	if err := sessionDec.Unmarshal(b, &m); err != nil || m == nil {
		return nil, malformed("open request: %v", err)
	}
	return m, nil
}
