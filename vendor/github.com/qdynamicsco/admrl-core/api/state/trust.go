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
