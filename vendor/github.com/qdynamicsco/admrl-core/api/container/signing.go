package container

import "time"

// SignaturePolicy decides whether a workload image must carry a trusted
// signature before the device unpacks and runs it. It is enforced on the
// device; the backend merges org, fleet and configuration levels first
// (Required is the OR of the levels, trust roots come from the most specific
// level that defines any).
//
// Two signature formats are understood, behind one verifier:
//   - Cosign keyed signatures (the legacy "<digest>.sig" tag layout), checked
//     against CosignKeys.
//   - Notation (Notary v2) signatures stored as OCI referrers, checked against
//     the Notation trust store.
//
// A signature from ANY configured root is accepted. New CBOR keys only; never
// renumber.
type SignaturePolicy struct {
	// Require a trusted image signature before running; cannot relax an organisation or fleet requirement.
	Required bool `json:"required,omitempty"   cbor:"1,keyasint,omitempty,omitzero"`
	// Trusted Cosign public keys; a signature from any configured key is accepted.
	CosignKeys []CosignKey `json:"cosignKeys,omitempty" cbor:"2,keyasint,omitempty,omitzero"`
	// Trusted Notation certificates and allowed signer identities.
	Notation *NotationTrust `json:"notation,omitempty"   cbor:"3,keyasint,omitempty,omitzero"`
}

// CosignKey is a trusted cosign public key.
type CosignKey struct {
	// Optional label for this trusted key, up to 128 characters.
	Name string `json:"name,omitempty" cbor:"1,keyasint,omitempty,omitzero"`
	// PEM-encoded PKIX public key for ECDSA, Ed25519, or RSA signatures.
	PublicKey string `json:"publicKey"      cbor:"2,keyasint,omitempty,omitzero"`
}

// NotationTrust is a Notation trust store plus the signer identities allowed
// to sign with it.
type NotationTrust struct {
	// Optional label for this trust store, up to 128 characters.
	Name string `json:"name,omitempty" cbor:"1,keyasint,omitempty,omitzero"`
	// PEM-encoded root or intermediate certificates trusted for Notation signatures.
	CACerts []string `json:"caCerts"        cbor:"2,keyasint,omitempty,omitzero"`
	// Allowed certificate subjects in RFC 2253 form, or * for any signer trusted by these certificates.
	TrustedIdentities []string `json:"trustedIdentities" cbor:"3,keyasint,omitempty,omitzero"`
}

// SignatureStatus is the device-reported verification outcome for an image.
type SignatureStatus struct {
	Required   bool      `json:"required,omitempty"   cbor:"1,keyasint,omitempty,omitzero"`
	Verified   bool      `json:"verified,omitempty"   cbor:"2,keyasint,omitempty,omitzero"`
	Format     string    `json:"format,omitempty"     cbor:"3,keyasint,omitempty,omitzero"` // "cosign" | "notation"
	Signer     string    `json:"signer,omitempty"     cbor:"4,keyasint,omitempty,omitzero"` // cosign key name or notation leaf subject
	Digest     string    `json:"digest,omitempty"     cbor:"5,keyasint,omitempty,omitzero"`
	VerifiedAt time.Time `json:"verifiedAt,omitempty" cbor:"6,keyasint,omitempty,omitzero"`
	Error      string    `json:"error,omitempty"      cbor:"7,keyasint,omitempty,omitzero"`
}
