package state

import "time"

// Progress is the live view of long-running operations on the device:
// image pulls, OTA downloads, slot writes, verification, container start.
//
// Subject: backend.<deviceID>.progress (device -> backend, core publish,
// CBOR Progress). Published at most once per second per operation, or on
// every 2 % / 1 MiB step, plus on start and on finish. The backend merges it
// into DeviceState.Progress and fans it out on the state event bus, so the
// full document is not republished at that rate. DeviceState.Progress also
// carries the current set so a fresh subscriber has it immediately.
//
// Legacy projection: ContainerTransition.Message is rendered from the active
// operation ("Downloading layer 3/5 · 41 % · 12 MB/s"), so old backends and
// dashboards see better text and nothing else changes.
type Progress struct {
	// Operations in flight or finished within the last 60 s (finished ones
	// carry Phase done|failed so a subscriber sees the terminal state once).
	Operations []Operation `json:"operations" cbor:"1,keyasint,omitempty"`
	// Generation/Revision the operations are working towards (0/"" for a
	// legacy push or an operation unrelated to desired state).
	TargetGeneration int64     `json:"targetGeneration" cbor:"2,keyasint,omitempty"`
	TargetRevision   string    `json:"targetRevision,omitempty" cbor:"3,keyasint,omitempty"`
	UpdatedAt        time.Time `json:"updatedAt" cbor:"4,keyasint,omitempty"`
}

// Operation kinds.
const (
	OpImagePull       = "image_pull"
	OpImageExtract    = "image_extract"
	OpRootfsDownload  = "rootfs_download"
	OpRootfsInstall   = "rootfs_install" // slot write
	OpVerityVerify    = "verity_verify"
	OpModulesInstall  = "modules_install"
	OpInitInstall     = "init_install"
	OpSecretsApply    = "secrets_apply"
	OpContainerCreate = "container_create"
	OpContainerStart  = "container_start"
	OpStagedWaiting   = "staged_waiting_window" // prepared, waiting for the update window
	OpRebootPending   = "reboot_pending"
	OpSlotRepair      = "slot_repair"
	OpScrub           = "scrub"
)

// Operation phases.
const (
	PhaseQueued  = "queued"
	PhaseRunning = "running"
	PhaseDone    = "done"
	PhaseFailed  = "failed"
	PhasePaused  = "paused" // e.g. waiting for the update window or a retry backoff
)

// Operation is one unit of work with measurable progress.
type Operation struct {
	// ID is stable for the life of the operation (device-generated).
	ID   string `json:"id" cbor:"1,keyasint,omitempty"`
	Kind string `json:"kind" cbor:"2,keyasint,omitempty"`
	// Target names what is being worked on: image reference, component
	// version ("rootfs 1.4.2"), configuration name/version.
	Target string `json:"target,omitempty" cbor:"3,keyasint,omitempty"`
	Phase  string `json:"phase" cbor:"4,keyasint,omitempty"`
	// Byte progress when known (downloads, slot writes). Total 0 = unknown.
	BytesDone  int64 `json:"bytesDone" cbor:"5,keyasint,omitempty"`
	BytesTotal int64 `json:"bytesTotal" cbor:"6,keyasint,omitempty"`
	// Item progress when the work is discrete (layers, files, secrets).
	ItemsDone  int `json:"itemsDone" cbor:"7,keyasint,omitempty"`
	ItemsTotal int `json:"itemsTotal" cbor:"8,keyasint,omitempty"`
	// RateBps is the recent throughput; EtaSeconds the device's estimate.
	RateBps    int64     `json:"rateBps" cbor:"9,keyasint,omitempty"`
	EtaSeconds int64     `json:"etaSeconds" cbor:"10,keyasint,omitempty"`
	StartedAt  time.Time `json:"startedAt" cbor:"11,keyasint,omitempty"`
	UpdatedAt  time.Time `json:"updatedAt" cbor:"12,keyasint,omitempty"`
	FinishedAt time.Time `json:"finishedAt,omitempty" cbor:"13,keyasint,omitempty"`
	// Message is a short human line ("layer 3/5", "waiting for 01:00 window").
	Message string `json:"message,omitempty" cbor:"14,keyasint,omitempty"`
	Error   string `json:"error,omitempty" cbor:"15,keyasint,omitempty"`
	// Attempt counts retries of this operation (1 = first try).
	Attempt int `json:"attempt" cbor:"16,keyasint,omitempty"`
	// Parent links a sub-operation (one layer) to its parent (the pull);
	// the device normally reports only the parent.
	Parent string `json:"parent,omitempty" cbor:"17,keyasint,omitempty"`
}
