package device

// Rollback components.
const (
	RollbackRootfs  = "rootfs"  // the A/B system slot: kernel, initramfs and rootfs
	RollbackInitram = "initram" // the admrl agent binary in /app
)

// RollbackOptions selects what an OperationRollback rolls back.
type RollbackOptions struct {
	Component string `json:"component" cbor:"1,keyasint,omitempty"`
	// ExpectVersion is the version the operator expects to land on. The
	// device refuses when its rollback target differs. Empty accepts any.
	ExpectVersion string `json:"expectVersion,omitempty" cbor:"2,keyasint,omitempty"`
	// Force rolls back although a service holds updates (ReasonWorkloadHold).
	Force bool `json:"force,omitempty" cbor:"3,keyasint,omitempty"`
}

// Rollback reply statuses.
const (
	RollbackAccepted = "accepted"
	RollbackRefused  = "refused"
)

// Rollback refusal reasons.
const (
	RollbackReasonUnsupported     = "unsupported"      // agent or board cannot roll this component back
	RollbackReasonNoTarget        = "no_target"        // nothing to roll back to
	RollbackReasonVersionMismatch = "version_mismatch" // target differs from ExpectVersion
	RollbackReasonTrialPending    = "trial_pending"    // running slot or agent not yet confirmed healthy
	RollbackReasonBusy            = "busy"             // install, repair or rollback already running
	RollbackReasonTargetInvalid   = "target_invalid"   // target failed integrity verification
	RollbackReasonIncompatible    = "incompatible"     // target cannot run with current bootloader or data
	RollbackReasonError           = "error"
)

// RollbackReply is the device's JSON reply to an OperationRollback request.
// Accepted means the switch is armed; the device restarts (rootfs) or the
// agent restarts (initram) shortly after replying.
type RollbackReply struct {
	Status      string `json:"status"`
	Reason      string `json:"reason,omitempty"`
	Detail      string `json:"detail,omitempty"`
	Component   string `json:"component,omitempty"`
	FromVersion string `json:"fromVersion,omitempty"`
	ToVersion   string `json:"toVersion,omitempty"`
}
