package updates

import "github.com/qdynamicsco/admrl-core/sigverify"

// CryptoPolicyDelivery carries a signed crypto policy to a device: the policy
// JSON exactly as signed and its tagged signatures (sigverify.PurposePolicy).
// It is the same shape as the agent's stored policy file.
type CryptoPolicyDelivery struct {
	Policy     []byte          `json:"policy" cbor:"1,keyasint"`
	Signatures []sigverify.Sig `json:"signatures" cbor:"2,keyasint"`
}

// Validate checks the delivery's shape: a policy of 1..sigverify.MaxPolicySize
// bytes and 1..sigverify.MaxSigs signatures. It verifies nothing.
func (d *CryptoPolicyDelivery) Validate() error {
	switch {
	case len(d.Policy) == 0 || len(d.Policy) > sigverify.MaxPolicySize:
		return badField("policy")
	case len(d.Signatures) == 0 || len(d.Signatures) > sigverify.MaxSigs:
		return badField("signatures")
	}
	return nil
}
