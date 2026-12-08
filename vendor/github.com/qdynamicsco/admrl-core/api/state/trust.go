package state

import (
	"time"
)

// The types in this file report the connectivity lists and trust material the
// device is actually using. Public identifiers only: never key material.
// Values change only when the underlying data changes (FetchedAt moves on
// refetch only), so an unchanged device republishes byte-identical CBOR.

// Trust is the device's trust anchors in use.
type Trust struct {
	// HubURLs are the hub endpoints in use.
	HubURLs []string `json:"hubUrls,omitempty" cbor:"1,keyasint,omitempty"`
	// TrustStoreVersion / TrustStoreETag identify the CA trust store held.
	TrustStoreVersion int64  `json:"trustStoreVersion,omitempty" cbor:"2,keyasint,omitempty"`
	TrustStoreETag    string `json:"trustStoreEtag,omitempty" cbor:"3,keyasint,omitempty"`
	// EdgeWireTrust lists the EdgeWire trust keys held, by identifier.
	EdgeWireTrust []TrustKey `json:"edgewireTrust,omitempty" cbor:"4,keyasint,omitempty"`
	// CryptoPolicy is the stored signed crypto policy in force; nil when the
	// device runs on the compiled default.
	CryptoPolicy *CryptoPolicy `json:"cryptoPolicy,omitempty" cbor:"5,keyasint,omitempty"`
	// Envelope is the envelope issuer certificate held; nil when none.
	Envelope *EnvelopeTrust `json:"envelope,omitempty" cbor:"6,keyasint,omitempty"`
	// Secret summarises the per-device secret held; nil when none.
	Secret *SecretTrust `json:"secret,omitempty" cbor:"7,keyasint,omitempty"`
	// Identity is the hybrid identity key in use; nil when none.
	Identity *IdentityTrust `json:"identity,omitempty" cbor:"8,keyasint,omitempty"`
	// Hub is how the hub connection is authenticated; nil when the pinned
	// hub certificate is off.
	Hub *HubTrust `json:"hub,omitempty" cbor:"9,keyasint,omitempty"`
	// Control is the customer-held control key set pinned; nil when none.
	Control *ControlTrust `json:"control,omitempty" cbor:"10,keyasint,omitempty"`
	// Seal is the device seal key for sealed secret files; nil when none.
	Seal *SealTrust `json:"seal,omitempty" cbor:"11,keyasint,omitempty"`
}

// SealTrust identifies the device seal key (api/orgcontrol seal.go). Never
// the key itself.
type SealTrust struct {
	// Fingerprint is orgcontrol.SealKey.Fingerprint, sha256 of the public
	// key (32 bytes).
	Fingerprint []byte `json:"fingerprint" cbor:"1,keyasint"`
}

// ControlTrust summarises the pinned organisation key set (api/orgcontrol)
// and the approvals refused since the agent started.
type ControlTrust struct {
	Org        string `json:"org" cbor:"1,keyasint"`
	SetVersion uint64 `json:"setVersion" cbor:"2,keyasint"`
	// Fingerprint is orgcontrol.KeySet.Fingerprint (32 bytes).
	Fingerprint []byte `json:"fingerprint" cbor:"3,keyasint"`
	// Mode is the set's mode: "observe" or "enforce".
	Mode string `json:"mode" cbor:"4,keyasint"`
	// Refused counts acting messages without a valid approval, by class.
	// Encode with sorted map keys, or the report churns.
	Refused map[string]uint64 `json:"refused,omitempty" cbor:"5,keyasint,omitempty"`
}

// HubTrust summarises the pinned hub certificate (desired.NetworkPolicy.HubPQ).
type HubTrust struct {
	// Mode is the mode in force: "prefer" or "require".
	Mode string `json:"mode" cbor:"1,keyasint"`
	// Pinned: the live hub connection verified the pinned certificate.
	Pinned bool `json:"pinned,omitempty" cbor:"2,keyasint,omitempty"`
	// Group is the key-exchange group the live connection negotiated.
	Group string `json:"group,omitempty" cbor:"3,keyasint,omitempty"`
	// EverPinned: some earlier connection of this device was pinned.
	EverPinned bool `json:"everPinned,omitempty" cbor:"4,keyasint,omitempty"`
}

// IdentityTrust summarises the identity key in use (api/identity). Never the
// key itself.
type IdentityTrust struct {
	// Alg is the post-quantum algorithm of the key in use (ML-DSA-65 or
	// ML-DSA-87).
	Alg string `json:"alg" cbor:"1,keyasint"`
	// Fingerprint is identity.FingerprintV2 of the key in use (32 bytes).
	Fingerprint []byte `json:"fingerprint,omitempty" cbor:"2,keyasint,omitempty"`
	// RekeyPending: a new key is stored and not yet bound.
	RekeyPending bool `json:"rekeyPending,omitempty" cbor:"3,keyasint,omitempty"`
}

// SecretTrust summarises the per-device secret held (api/devsecret). Never
// the secret itself.
type SecretTrust struct {
	Epoch uint64 `json:"epoch" cbor:"1,keyasint"`
	// Proven: the backend has accepted a proof of this epoch.
	Proven bool `json:"proven,omitempty" cbor:"2,keyasint,omitempty"`
	// GatewaySession is the gateway session version last used (1 or 2); 0
	// when the device has not used the gateway.
	GatewaySession uint8 `json:"gatewaySession,omitempty" cbor:"3,keyasint,omitempty"`
	// Fallback: the device fell back to gateway v1 this boot.
	Fallback bool `json:"fallback,omitempty" cbor:"4,keyasint,omitempty"`
}

// EnvelopeTrust summarises the envelope issuer certificate held and the
// envelope checks since the agent started.
type EnvelopeTrust struct {
	KID      string    `json:"kid" cbor:"1,keyasint"`
	Serial   uint64    `json:"serial" cbor:"2,keyasint"`
	NotAfter time.Time `json:"notAfter" cbor:"3,keyasint"`
	Enforce  bool      `json:"enforce,omitempty" cbor:"4,keyasint,omitempty"`
	// Missing counts covered messages that arrived without an envelope,
	// Invalid those whose envelope did not verify.
	Missing uint64 `json:"missing,omitempty" cbor:"5,keyasint,omitempty"`
	Invalid uint64 `json:"invalid,omitempty" cbor:"6,keyasint,omitempty"`
}

// CryptoPolicy summarises the crypto policy in force (sigverify.Policy).
type CryptoPolicy struct {
	Sequence    uint64   `json:"sequence" cbor:"1,keyasint"`
	RevokedAlgs []string `json:"revokedAlgs,omitempty" cbor:"2,keyasint,omitempty"`
	RevokedKids []string `json:"revokedKids,omitempty" cbor:"3,keyasint,omitempty"`
}

// TrustKey identifies one trusted key without carrying it.
type TrustKey struct {
	KID       string    `json:"kid" cbor:"1,keyasint"`
	Scope     string    `json:"scope,omitempty" cbor:"2,keyasint,omitempty"`
	FetchedAt time.Time `json:"fetchedAt,omitempty" cbor:"3,keyasint,omitempty"`
	// NotAfter is when the device stops trusting the key: the latest
	// certificate exp of a certified key, or the legacy bound. Zero: none.
	NotAfter time.Time `json:"notAfter,omitempty" cbor:"4,keyasint,omitempty"`
	// Certified: trusted through a root-signed issuer certificate.
	Certified bool `json:"certified,omitempty" cbor:"5,keyasint,omitempty"`
}
