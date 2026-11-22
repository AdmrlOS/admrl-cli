package device

// Secure boot mechanisms reported in SecureBootState.Mechanism.
const (
	SecureBootMechanismUEFI        = "uefi"         // efivars SecureBoot/SetupMode
	SecureBootMechanismFIT         = "fit"          // U-Boot verified FIT signature
	SecureBootMechanismNVIDIAFuse  = "nvidia-fuse"  // Jetson PKC/SBK fuses
	SecureBootMechanismRockchipOTP = "rockchip-otp" // Rockchip BootROM OTP
	SecureBootMechanismNone        = "none"         // no readable mechanism
)

// Platform Key owners reported in SecureBootState.PKOwner.
const (
	PKOwnerAdmiral     = "admiral"       // PK is a known Admiral root
	PKOwnerKnownTestPK = "known_test_pk" // "DO NOT TRUST" / AMI test PK (PKfail, CVE-2024-8105)
	PKOwnerVendor      = "vendor"        // any other PK: factory or vendor keys
	PKOwnerNone        = "none"          // no PK enrolled
)

// TPM kinds reported in TPMState.Kind.
const (
	TPMKindDiscrete = "discrete" // dTPM on SPI/I2C/LPC
	TPMKindFirmware = "firmware" // fTPM: Intel PTT, AMD fTPM, OP-TEE, NVIDIA TOS
	TPMKindVirtual  = "virtual"  // hypervisor vTPM / swtpm
)

// TPM interfaces reported in TPMState.Interface (the kernel driver family).
const (
	TPMInterfaceCRB     = "crb"      // tpm_crb (PTT, AMD fTPM, many vTPMs)
	TPMInterfaceTIS     = "tis"      // tpm_tis / tpm_tis_spi / tpm_tis_i2c
	TPMInterfaceFTPMTEE = "ftpm-tee" // tpm_ftpm_tee (OP-TEE / NVIDIA fTPM TA)
	TPMInterfaceOther   = "other"
)

// Encryption key protectors reported in EncryptionState.KeyProtector.
const (
	KeyProtectorTPM        = "tpm"        // sealed to TPM policy
	KeyProtectorPassphrase = "passphrase" // operator passphrase only
	KeyProtectorNone       = "none"
)

// SecurityPosture is the device's hardware trust and disk encryption state,
// reported in Specification.Security.
type SecurityPosture struct {
	TPM        *TPMState        `json:"tpm,omitempty" cbor:"1,keyasint,omitempty"`
	Encryption *EncryptionState `json:"encryption,omitempty" cbor:"2,keyasint,omitempty"`
}

// TPMState describes the TPM the agent found.
type TPMState struct {
	// Present is true when the kernel registered a TPM 2.0 device.
	Present bool `json:"present" cbor:"1,keyasint"`
	// Usable is true when the agent can talk to it (resource manager node and
	// tooling available). A present but unusable TPM cannot seal keys.
	Usable    bool   `json:"usable" cbor:"2,keyasint"`
	Kind      string `json:"kind,omitempty" cbor:"3,keyasint,omitempty"`
	Interface string `json:"interface,omitempty" cbor:"4,keyasint,omitempty"`
	// Manufacturer is the TPM2_PT_MANUFACTURER vendor ID, e.g. "INTC", "IFX", "NTC".
	Manufacturer    string `json:"manufacturer,omitempty" cbor:"5,keyasint,omitempty"`
	FirmwareVersion string `json:"firmwareVersion,omitempty" cbor:"6,keyasint,omitempty"`
	SpecVersion     string `json:"specVersion,omitempty" cbor:"7,keyasint,omitempty"`
}

// EncryptionState describes the main (ADMRL-MAIN) partition encryption.
type EncryptionState struct {
	Enabled bool `json:"enabled" cbor:"1,keyasint"`
	// Scheme is the container format, e.g. "luks2".
	Scheme string `json:"scheme,omitempty" cbor:"2,keyasint,omitempty"`
	Cipher string `json:"cipher,omitempty" cbor:"3,keyasint,omitempty"`
	// KeyProtector is how the volume opens unattended. See KeyProtector*.
	KeyProtector string `json:"keyProtector,omitempty" cbor:"4,keyasint,omitempty"`
	// SealedPCRs are the PCR indices the TPM policy binds to.
	SealedPCRs []int `json:"sealedPcrs,omitempty" cbor:"5,keyasint,omitempty"`
	// RecoveryKeyPending is true while a staged recovery key has not yet been
	// acknowledged by the backend. Escrow itself is confirmed backend-side.
	RecoveryKeyPending bool `json:"recoveryKeyPending,omitempty" cbor:"6,keyasint,omitempty"`
}
