package state

import (
	"time"

	"github.com/qdynamicsco/admrl-core/api/services"
)

// The types in this file are the device-health additions to DeviceState.
// They are built from cached, read-only sources on the device, and hold only
// values that change when health changes: no collection timestamps and no
// ticking counters (uptime, temperature, power-on hours), so an unchanged
// device republishes byte-identical CBOR.

// ServicesSummary is the s6 supervision tree in brief.
type ServicesSummary struct {
	// Counts are the per-health totals (api/services.Summary).
	Counts services.Summary `json:"counts" cbor:"1,keyasint"`
	// Unhealthy lists services that need attention (flapping, unstable,
	// restarting, unsupervised, or stopped though normally up), by name,
	// capped; Counts carries the full totals.
	Unhealthy []ServiceIssue `json:"unhealthy,omitempty" cbor:"2,keyasint,omitempty"`
}

// ServiceIssue is one service that is not healthy.
type ServiceIssue struct {
	Name   string `json:"name" cbor:"1,keyasint"`
	Health string `json:"health" cbor:"2,keyasint"` // services.Health*
	// RecentCrashes is the unclean exits in the services collector's recent
	// window (5 minutes); it only moves when the service crashes.
	RecentCrashes int `json:"recentCrashes,omitempty" cbor:"3,keyasint,omitempty"`
}

// HardwareSummary is the cached hardware inventory, not a fresh probe.
type HardwareSummary struct {
	Product     string       `json:"product,omitempty" cbor:"1,keyasint,omitempty"` // vendor + name
	CPU         string       `json:"cpu,omitempty" cbor:"2,keyasint,omitempty"`     // model of the first CPU
	CPUs        int          `json:"cpus,omitempty" cbor:"3,keyasint,omitempty"`    // sockets
	Cores       uint32       `json:"cores,omitempty" cbor:"4,keyasint,omitempty"`   // total over sockets
	Threads     uint32       `json:"threads,omitempty" cbor:"5,keyasint,omitempty"`
	MemoryBytes uint64       `json:"memoryBytes,omitempty" cbor:"6,keyasint,omitempty"`
	GPUs        int          `json:"gpus,omitempty" cbor:"7,keyasint,omitempty"`
	Disks       []DiskHealth `json:"disks,omitempty" cbor:"8,keyasint,omitempty"`
}

// DiskHealth is one physical disk with its last SMART verdict.
type DiskHealth struct {
	Name      string `json:"name" cbor:"1,keyasint"`                      // kernel name: nvme0n1, mmcblk0
	Media     string `json:"media,omitempty" cbor:"2,keyasint,omitempty"` // nvme | emmc | sd | usb | sata | ...
	Model     string `json:"model,omitempty" cbor:"3,keyasint,omitempty"`
	SizeBytes uint64 `json:"sizeBytes,omitempty" cbor:"4,keyasint,omitempty"`
	// SmartPassed is the overall SMART self-assessment; nil when no SMART
	// data is available for the disk.
	SmartPassed *bool `json:"smartPassed,omitempty" cbor:"5,keyasint,omitempty"`
	// WearPercent is the SSD/eMMC life used (0-100); nil when unknown.
	WearPercent *int64 `json:"wearPercent,omitempty" cbor:"6,keyasint,omitempty"`
	// MediaErrors is reallocated sectors (ATA) or media errors (NVMe).
	MediaErrors     int64 `json:"mediaErrors,omitempty" cbor:"7,keyasint,omitempty"`
	CriticalWarning int64 `json:"criticalWarning,omitempty" cbor:"8,keyasint,omitempty"`
}

// Integrity target results.
const (
	IntegrityOK     = "ok"
	IntegrityFailed = "failed"
)

// Integrity is the last background scrub result per target. A nil target has
// not been scrubbed since the agent started (the first pass runs shortly
// after boot).
type Integrity struct {
	Active   *ScrubResult `json:"active,omitempty" cbor:"1,keyasint,omitempty"`
	Inactive *ScrubResult `json:"inactive,omitempty" cbor:"2,keyasint,omitempty"`
	ESP      *ScrubResult `json:"esp,omitempty" cbor:"3,keyasint,omitempty"`
}

// ScrubResult is the outcome of the last scrub of one target.
type ScrubResult struct {
	Status  string    `json:"status" cbor:"1,keyasint"` // IntegrityOK | IntegrityFailed
	LastRun time.Time `json:"lastRun" cbor:"2,keyasint"`
	// LastOK is the last time the target passed; zero if it never has.
	LastOK time.Time `json:"lastOk,omitzero" cbor:"3,keyasint,omitzero"`
	// Error is the failure of the last run (capped), empty when it passed.
	Error string `json:"error,omitempty" cbor:"4,keyasint,omitempty"`
}

// InitHealth is the init binary crash-loop view kept by the s6 run script on
// /app (init-attempts, init-quarantine).
type InitHealth struct {
	// Running is the init binary the supervisor started, e.g.
	// admrl-amd64-v1.2.3.
	Running string `json:"running,omitempty" cbor:"1,keyasint,omitempty"`
	// Attempts are the start counts not yet cleared by boot-health.
	Attempts []InitAttempt `json:"attempts,omitempty" cbor:"2,keyasint,omitempty"`
	// Quarantined are the binaries the run script refuses to start.
	Quarantined []string `json:"quarantined,omitempty" cbor:"3,keyasint,omitempty"`
}

// InitAttempt is one init-attempts line.
type InitAttempt struct {
	Binary string `json:"binary" cbor:"1,keyasint"`
	Count  int    `json:"count" cbor:"2,keyasint"`
}

// CertExpiry is one X.509 certificate. No countdown is carried: the reader
// computes it, and a countdown would change on every collection.
type CertExpiry struct {
	Name     string    `json:"name" cbor:"1,keyasint"` // subject common name or file name
	NotAfter time.Time `json:"notAfter" cbor:"2,keyasint"`
}

// Panic backends and sources.
const (
	PanicSourcePstore  = "pstore"  // read from the live pstore filesystem
	PanicSourceArchive = "archive" // read from the archive the agent kept after shipping
)

// PanicRecord is the newest dmesg (panic or oops) record from pstore.
type PanicRecord struct {
	// Backend is the pstore backend from the file name: ramoops, efi, ...
	Backend string `json:"backend" cbor:"1,keyasint"`
	// Source is PanicSource*.
	Source string `json:"source" cbor:"2,keyasint"`
	// Time is the record file's modification time (for archived records,
	// the time the agent archived it, the dead boot's clock being unknown).
	Time time.Time `json:"time,omitzero" cbor:"3,keyasint,omitzero"`
	// Summary is the capped head of the record: the first 40 lines or 2 KB,
	// starting at the Oops/panic line when there is one.
	Summary string `json:"summary,omitempty" cbor:"4,keyasint,omitempty"`
}

// Rollback event kinds.
const (
	RollbackManual = "manual" // operator-requested
	RollbackTrial  = "trial"  // an update trial did not confirm; bootloader rolled back
	RollbackAuto   = "auto"   // any other rollback the device decided on its own
)

// RollbackEvent is one rollback.
type RollbackEvent struct {
	At   time.Time `json:"at" cbor:"1,keyasint"`
	Kind string    `json:"kind" cbor:"2,keyasint"` // RollbackManual | RollbackTrial | RollbackAuto
	From string    `json:"from,omitempty" cbor:"3,keyasint,omitempty"`
	To   string    `json:"to,omitempty" cbor:"4,keyasint,omitempty"`
	// Reason is the journal detail (capped).
	Reason string `json:"reason,omitempty" cbor:"5,keyasint,omitempty"`
}
