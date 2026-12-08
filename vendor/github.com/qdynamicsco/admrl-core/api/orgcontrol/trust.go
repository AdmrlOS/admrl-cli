package orgcontrol

import (
	"crypto/sha256"
	"reflect"

	"github.com/fxamacker/cbor/v2"
)

// Trust approval content (class trust).
//
// The onboard and renew replies (POST /device-auth/v2/onboard and
// /device-auth/v2/renew) are CBOR maps with text keys. Their trust content is
// a projection of the reply bytes, as desired.ApprovalView is of a bundle: the
// device, the backend and the CLI must compute it from the bytes with the same
// result on any library version, so it is never taken from a reply struct (a
// decoder drops keys it does not know). TrustView decodes the reply
// generically, keeps every key, removes the fixed keys below and re-encodes
// core deterministic CBOR. TrustContent is sha256(TrustDomain || TrustView),
// the Query.ContentHash of the reply's item: class ClassTrust, subject class
// SubjectOnboard (onboard and renew replies alike: their kept keys are the
// same, so one approval covers both and every re-send).
//
// Removed keys (every other key, known or not, at any depth, stays):
//
//	key                              why
//	device_id                        identity; bound by the leaf
//	jwt                              transport credential
//	pairing_key                      claim code the device shows; grants nothing on it
//	device_secret                    transport secret
//	identity_version, identity_fp,   the device's own identity key binding
//	identity_algs
//	assigned_target,                 update selection; releases are class release
//	system_target_bootstrap_needed,
//	update_required, manifest
//	crypto_policy, envelope_issuer   root-signed, taken on their own signatures (C-D7)
//	org_control                      key set chain, taken on its own signatures (C-D7)
//	edgewire_device_cert             the device's own short-lived LAN certificate (Q7)
//	edgewire_lan, rescue_lan,        revocation state and the rescue veto policy: they
//	rescue_lan_policy                only restrict, and carry server time
//	org_approval                     the carrier of the approval itself (ApprovalField)
//	edgewire_trust_bundle.server_time        time of sending
//	edgewire_trust_bundle.issuer_certs       certificates under the roots, 31 to 90 days (Q7)
//	edgewire_trust_bundle.revocations        root-signed, only restrict, re-signed within 180 days
//
// Kept today: hub_urls, endpoints, access_keys (Bluetooth access and
// WebAssembly module signing keys), edgewire_trust (directly trusted grant
// issuer keys), edgewire_trust_bundle's root_kids and legacy, and seal_key
// (SealKeyField, the device seal key the backend holds; seal.go).
//
// A device in enforce takes the removed keys from any reply the envelope check
// accepts, and the kept keys only with a verifying approval; issuer_certs and
// revocations it verifies against the roots it holds.
//
// Strictness is desired.ApprovalView's: input at most MaxTrustReplySize bytes;
// one CBOR map with no trailing bytes; duplicate map keys, indefinite lengths
// and tags refused; nesting at most 32; map keys integers or text only.

// Trust content constants.
const (
	// TrustDomain prefixes the view in TrustContent.
	TrustDomain = "admiral-trust-content/v1\n"
	// SubjectOnboard is the subject class of the trust content of an onboard
	// or renew reply.
	SubjectOnboard = "onboard"
	// ApprovalField is the text key of the approval in the onboard and renew
	// replies and in the EdgeWire open request: a CBOR byte string holding
	// one approval header (EncodeHeader, at most MaxHeaderSize bytes).
	// Omitted when there is none.
	ApprovalField = "org_approval"
	// MaxTrustReplySize bounds the reply given to TrustView (the key set
	// chain alone may be MaxChainSize).
	MaxTrustReplySize = 4 << 20
	// SealPubField is the text key of the device's SealPub (byte string) in
	// the onboard and renew requests.
	SealPubField = "seal_pub"
	// SealKeyField is the text key of the backend's echo of the stored
	// SealPub (byte string) in the onboard and renew replies, sent only when
	// the request carried SealPubField. It is kept in the trust content.
	SealKeyField = "seal_key"
	// FeatureSecret is the agent feature (desired.PullRequest.Features) of
	// an agent that opens sealed secret files (desired.Push.Sealed). Not a
	// service feature, so not in desired.KnownFeatures.
	FeatureSecret = "orgcontrol.secret" // #nosec G101 -- a feature name, not a credential
)

var (
	trustDropTop = []string{
		"device_id", "jwt", "pairing_key", "device_secret",
		"identity_version", "identity_fp", "identity_algs",
		"assigned_target", "system_target_bootstrap_needed", "update_required", "manifest",
		"crypto_policy", "envelope_issuer", "org_control",
		"edgewire_device_cert", "edgewire_lan", "rescue_lan", "rescue_lan_policy",
		ApprovalField,
	}
	trustDropBundle = []string{"server_time", "issuer_certs", "revocations"} // under edgewire_trust_bundle
)

var (
	viewDec = func() cbor.DecMode {
		m, err := cbor.DecOptions{
			DupMapKey:        cbor.DupMapKeyEnforcedAPF,
			IndefLength:      cbor.IndefLengthForbidden,
			TagsMd:           cbor.TagsForbidden,
			MaxNestedLevels:  32,
			MaxArrayElements: 1 << 16,
			MaxMapPairs:      1 << 16,
			DefaultMapType:   reflect.TypeOf(map[any]any(nil)),
			UTF8:             cbor.UTF8RejectInvalid,
		}.DecMode()
		if err != nil {
			panic(err)
		}
		return m
	}()
)

// TrustView returns the reply's trust content: core deterministic CBOR of
// the reply map without the removed keys (see the table above). This is what
// a signer shows and what TrustContent hashes. Errors wrap ErrMalformed.
func TrustView(reply []byte) ([]byte, error) {
	if len(reply) == 0 || len(reply) > MaxTrustReplySize {
		return nil, malformed("trust reply size %d", len(reply))
	}
	var v any
	if err := viewDec.Unmarshal(reply, &v); err != nil {
		return nil, malformed("trust reply: %v", err)
	}
	top, ok := v.(map[any]any)
	if !ok {
		return nil, malformed("trust reply is not a map")
	}
	if err := viewKeys(top); err != nil {
		return nil, err
	}
	for _, k := range trustDropTop {
		delete(top, k)
	}
	if b, ok := top["edgewire_trust_bundle"].(map[any]any); ok {
		for _, k := range trustDropBundle {
			delete(b, k)
		}
	}
	b, err := encMode.Marshal(top)
	if err != nil {
		return nil, malformed("trust view: %v", err)
	}
	return b, nil
}

// TrustContent is sha256(TrustDomain || TrustView(reply)).
func TrustContent(reply []byte) ([32]byte, error) {
	view, err := TrustView(reply)
	if err != nil {
		return [32]byte{}, err
	}
	h := sha256.New()
	h.Write([]byte(TrustDomain))
	h.Write(view)
	var out [32]byte
	h.Sum(out[:0])
	return out, nil
}

// viewKeys refuses map keys other than integers and text anywhere in v (two
// NaN float keys, for one, would collapse into a duplicate on re-encoding).
// The decoder bounds the depth.
func viewKeys(v any) error {
	switch x := v.(type) {
	case map[any]any:
		for k, val := range x {
			switch k.(type) {
			case uint64, int64, string:
			default:
				return malformed("map key of type %T", k)
			}
			if err := viewKeys(val); err != nil {
				return err
			}
		}
	case []any:
		for _, e := range x {
			if err := viewKeys(e); err != nil {
				return err
			}
		}
	}
	return nil
}

// ParseApproval returns the approval header CBOR carried under
// ApprovalField: the raw CBOR of that field (decode it with cbor.RawMessage,
// so a wrong type cannot fail the whole reply). It must be one byte string of
// 1..MaxHeaderSize bytes. The header itself is checked by Verify.
func ParseApproval(raw []byte) ([]byte, error) {
	if len(raw) == 0 || len(raw) > MaxHeaderSize+9 {
		return nil, malformed("approval field size %d", len(raw))
	}
	var hdr []byte
	if err := viewDec.Unmarshal(raw, &hdr); err != nil || raw[0]>>5 != 2 {
		return nil, malformed("approval field is not a byte string: %v", err)
	}
	if len(hdr) == 0 || len(hdr) > MaxHeaderSize {
		return nil, malformed("approval field of %d bytes", len(hdr))
	}
	return hdr, nil
}
