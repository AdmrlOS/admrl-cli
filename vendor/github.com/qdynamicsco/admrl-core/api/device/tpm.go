package device

// TPM identity.
//
// A device with a TPM (or TPM-like firmware environment) reports the public
// part of its Endorsement Key at onboarding. The EK is derived from a seed
// burned into the TPM, so it survives an OS reinstall or factory reset and
// gives the control plane a stable identifier to link successive installs of
// the same hardware. The identity is informational: it is stored and
// reported, never used to authenticate or authorise a device.
//
// The onboarding claim is unsigned. It becomes "attested" once the device
// completes a credential-activation exchange, which proves an Attestation Key
// and the claimed EK live in the same TPM:
//
//  1. backend.<id>.tpm.challenge  TPMChallengeRequest  -> TPMChallengeResponse
//  2. backend.<id>.tpm.attest     TPMAttestRequest     -> TPMAttestResponse

// TPMClaim is carried in the onboarding request (cbor key "tpm").
type TPMClaim struct {
	// EKPublic is the TPMT_PUBLIC of the RSA-2048 EK (default TCG template).
	EKPublic []byte `json:"ekPublic" cbor:"1,keyasint"`
	// EKCert is the DER manufacturer EK certificate, when the TPM has one.
	EKCert []byte `json:"ekCert,omitempty" cbor:"2,keyasint,omitempty"`
}

// TPMChallengeRequest asks for a credential-activation challenge.
type TPMChallengeRequest struct {
	// AKPublic is the TPMT_PUBLIC of a fresh restricted signing key created
	// under the EK's TPM. Its name is bound into the challenge.
	AKPublic []byte `json:"akPublic" cbor:"1,keyasint"`
}

// TPMChallengeResponse carries the TPM2B_ID_OBJECT and TPM2B_ENCRYPTED_SECRET
// (each with its 2-byte size prefix) for TPM2_ActivateCredential.
type TPMChallengeResponse struct {
	CredentialBlob  []byte `json:"credentialBlob,omitempty" cbor:"1,keyasint,omitempty"`
	EncryptedSecret []byte `json:"encryptedSecret,omitempty" cbor:"2,keyasint,omitempty"`
	Error           string `json:"error,omitempty" cbor:"3,keyasint,omitempty"`
}

// TPMAttestRequest returns the secret recovered by ActivateCredential.
type TPMAttestRequest struct {
	Secret []byte `json:"secret" cbor:"1,keyasint"`
}

// TPMAttestResponse reports the outcome of the exchange.
type TPMAttestResponse struct {
	Attested bool   `json:"attested" cbor:"1,keyasint"`
	Error    string `json:"error,omitempty" cbor:"2,keyasint,omitempty"`
}
