// Package memtest defines the wire contract for on-device RAM testing.
//
// Subjects:
//
//	cmd.<id>.memtest             request Request, reply Reply (backend -> device)
//	backend.<id>.memtest.result  Result (device -> backend), acked with {"ok":true}
//	backend.<id>.progress        state.Operation with Kind ProgressKind
//
// Scope: types, constants, Plan.Validate and Plan.Normalized only; the single
// source of truth for plan rules on both device and backend. Payloads are CBOR
// with integer keys assigned in field order starting at 1 per struct (never
// renumber; append only) and JSON with camelCase keys. This module has no CBOR
// dependency: round-trip tests live in the consuming repos.
package memtest

import (
	"fmt"
	"time"
)

// Subject formats and identifiers.
const (
	// SubjectFmtCommand is the backend -> device request/reply subject; arg: device ID.
	SubjectFmtCommand = "cmd.%s.memtest"
	// SubjectFmtResult is the device -> backend Result publish subject; arg: device ID.
	SubjectFmtResult = "backend.%s.memtest.result"
	// ProgressKind is the state.Operation.Kind used in backend.<id>.progress.
	ProgressKind = "memory_test"

	// ConditionMemoryTest is True while a stopped-impact test holds the
	// workload. Reason: "online_stopped" or "offline".
	ConditionMemoryTest = "MemoryTest"
	// ConditionMemoryFault is True when the fault threshold is crossed.
	// Reason is the Verdict.
	ConditionMemoryFault = "MemoryFault"
	// BootReasonMemoryTest is the boot-reason kind for the reboot into and out of a test boot.
	BootReasonMemoryTest = "memory_test"
)

// Condition reasons for ConditionMemoryTest.
const (
	ReasonOnlineStopped = "online_stopped"
	ReasonOffline       = "offline"
)

// Request ops.
const (
	OpStart  = "start"
	OpCancel = "cancel"
	OpStatus = "status"
)

// Reply codes (Reply.Code).
const (
	CodeBusy               = "busy"
	CodeInvalid            = "invalid"
	CodeUnsupported        = "unsupported"
	CodeWorkloadStopFailed = "workload_stop_failed"
	CodeNotRunning         = "not_running"
	CodeOperatorRequired   = "operator_required"
	CodeInternal           = "internal"
)

// Plan limits and defaults.
const (
	MaxPasses            = 20
	DefaultKernelPasses  = 4
	MaxKernelPasses      = 17
	DefaultTimeBudget    = 7200
	MinTimeBudget        = 60
	MaxTimeBudget        = 43200
	DefaultPassesRunning = 1
	DefaultPassesStopped = 2
	MaxResultErrors      = 256
	MaxHistory           = 10
	MaxKernelRaw         = 32
	MaxKmsgHits          = 32
	QuickMaxBytes        = 512 << 20
)

// Impact is what the test does to the workload.
type Impact string

const (
	ImpactRunning Impact = "running"
	ImpactStopped Impact = "stopped"
)

// Placement is where the test runs.
type Placement string

const (
	PlacementOnline  Placement = "online"
	PlacementOffline Placement = "offline"
)

// Phase is the run phase.
type Phase string

const (
	PhaseIdle             Phase = "idle"
	PhasePreparing        Phase = "preparing"
	PhaseStoppingWorkload Phase = "stopping_workload"
	PhaseRebooting        Phase = "rebooting"
	PhaseKernelSweep      Phase = "kernel_sweep"
	PhaseTesting          Phase = "testing"
	PhaseConfirming       Phase = "confirming"
	PhaseRetiring         Phase = "retiring"
	PhaseRestoring        Phase = "restoring"
	PhaseDone             Phase = "done"
	PhaseFailed           Phase = "failed"
	PhaseCancelled        Phase = "cancelled"
	PhaseInterrupted      Phase = "interrupted"
)

// Outcome is the final outcome of a run.
type Outcome string

const (
	OutcomePass        Outcome = "pass"
	OutcomeFail        Outcome = "fail"
	OutcomeCancelled   Outcome = "cancelled"
	OutcomeInterrupted Outcome = "interrupted"
	OutcomeError       Outcome = "error"
)

// Verdict classifies the failure pattern.
type Verdict string

const (
	VerdictOK          Verdict = "ok"
	VerdictWeakCells   Verdict = "weak_cells"
	VerdictDataLine    Verdict = "data_line"
	VerdictAddressLine Verdict = "address_line"
	VerdictThermal     Verdict = "thermal"
	VerdictUnknown     Verdict = "unknown"
)

// Source says who started a run.
type Source string

const (
	SourceConsole Source = "console"
	SourceRemote  Source = "remote"
)

// Plan describes one memory test run. Zero values mean "mode default"; use
// Normalized to resolve them and Validate to reject malformed input.
type Plan struct {
	Impact        Impact    `cbor:"1,keyasint,omitempty" json:"impact,omitempty"`    // workload impact: running or stopped
	Placement     Placement `cbor:"2,keyasint,omitempty" json:"placement,omitempty"` // online or offline
	Quick         bool      `cbor:"3,keyasint,omitempty" json:"quick"`               // preset of online+running: min(25% MemAvailable, 512 MiB), 1 pass, no bit-fade
	Passes        int       `cbor:"4,keyasint,omitempty" json:"passes"`              // 0 = default (running 1, stopped 2, offline 2); clamp 1..20
	MaxBytes      uint64    `cbor:"5,keyasint,omitempty" json:"maxBytes"`            // optional cap in bytes, 0 = mode default
	BitFade       *bool     `cbor:"6,keyasint,omitempty" json:"bitFade,omitempty"`   // nil = default (true for stopped/offline, false otherwise)
	KernelPasses  int       `cbor:"7,keyasint,omitempty" json:"kernelPasses"`        // offline only; 0 = board default 4; clamp 1..17 (kernel memtest= value)
	HoldOnFailure bool      `cbor:"8,keyasint,omitempty" json:"holdOnFailure"`       // offline only: stay in maintenance (workload held) if the test fails
	TimeBudget    int64     `cbor:"9,keyasint,omitempty" json:"timeBudget"`          // seconds; 0 = default 7200; clamp 60..43200
}

// Request is the cmd.<id>.memtest request payload.
type Request struct {
	Op        string `cbor:"1,keyasint,omitempty" json:"op,omitempty"`        // start, cancel or status
	Plan      *Plan  `cbor:"2,keyasint,omitempty" json:"plan,omitempty"`      // start only
	RunID     string `cbor:"3,keyasint,omitempty" json:"runId,omitempty"`     // cancel: must match the active run (empty = active run)
	Requester string `cbor:"4,keyasint,omitempty" json:"requester,omitempty"` // audit only (backend user id or "console")
	Source    Source `cbor:"5,keyasint,omitempty" json:"source,omitempty"`    // console or remote
}

// Reply is the reply to a Request.
type Reply struct {
	OK      bool     `cbor:"1,keyasint,omitempty" json:"ok"`
	Code    string   `cbor:"2,keyasint,omitempty" json:"code,omitempty"` // empty, busy, invalid, unsupported, workload_stop_failed, not_running, operator_required, internal
	Message string   `cbor:"3,keyasint,omitempty" json:"message,omitempty"`
	Status  *Status  `cbor:"4,keyasint,omitempty" json:"status,omitempty"` // current or last run status
	Health  *Health  `cbor:"5,keyasint,omitempty" json:"health,omitempty"` // passive memory health and capabilities (always present on status)
	History []Result `cbor:"6,keyasint,omitempty" json:"history"`          // last 10 results, newest first (status only)
}

// Status is the live state of the current (or last) run.
type Status struct {
	RunID           string    `cbor:"1,keyasint,omitempty" json:"runId,omitempty"`
	Plan            Plan      `cbor:"2,keyasint,omitempty" json:"plan"`
	Source          Source    `cbor:"3,keyasint,omitempty" json:"source,omitempty"`
	Phase           Phase     `cbor:"4,keyasint,omitempty" json:"phase,omitempty"`
	Pass            int       `cbor:"5,keyasint,omitempty" json:"pass"`
	Passes          int       `cbor:"6,keyasint,omitempty" json:"passes"`
	Pattern         string    `cbor:"7,keyasint,omitempty" json:"pattern,omitempty"`
	PatternIndex    int       `cbor:"8,keyasint,omitempty" json:"patternIndex"`
	PatternCount    int       `cbor:"9,keyasint,omitempty" json:"patternCount"`
	TestedBytes     uint64    `cbor:"10,keyasint,omitempty" json:"testedBytes"`   // this pass
	TargetBytes     uint64    `cbor:"11,keyasint,omitempty" json:"targetBytes"`   // this pass
	CoverageBytes   uint64    `cbor:"12,keyasint,omitempty" json:"coverageBytes"` // distinct physical bytes covered (pagemap) this run
	TotalBytes      uint64    `cbor:"13,keyasint,omitempty" json:"totalBytes"`    // MemTotal
	RateBps         int64     `cbor:"14,keyasint,omitempty" json:"rateBps"`
	EtaSeconds      int64     `cbor:"15,keyasint,omitempty" json:"etaSeconds"`
	Errors          int       `cbor:"16,keyasint,omitempty" json:"errors"` // raw mismatches seen
	ConfirmedErrors int       `cbor:"17,keyasint,omitempty" json:"confirmedErrors"`
	TempMilliC      int       `cbor:"18,keyasint,omitempty" json:"tempMilliC"` // hottest thermal zone now; 0 = unknown
	StartedAt       time.Time `cbor:"19,keyasint,omitempty" json:"startedAt"`
	UpdatedAt       time.Time `cbor:"20,keyasint,omitempty" json:"updatedAt"`
	Message         string    `cbor:"21,keyasint,omitempty" json:"message,omitempty"`
}

// MemError is one observed mismatch.
type MemError struct {
	PhysAddr   uint64    `cbor:"1,keyasint,omitempty" json:"physAddr"`
	Expected   uint64    `cbor:"2,keyasint,omitempty" json:"expected"`
	Actual     uint64    `cbor:"3,keyasint,omitempty" json:"actual"`
	Mask       uint64    `cbor:"4,keyasint,omitempty" json:"mask"` // Expected ^ Actual
	Pattern    string    `cbor:"5,keyasint,omitempty" json:"pattern,omitempty"`
	Pass       int       `cbor:"6,keyasint,omitempty" json:"pass"`
	TempMilliC int       `cbor:"7,keyasint,omitempty" json:"tempMilliC"`
	Confirmed  bool      `cbor:"8,keyasint,omitempty" json:"confirmed"`
	At         time.Time `cbor:"9,keyasint,omitempty" json:"at"`
}

// Range is a physical address range, [Start, End).
type Range struct {
	Start uint64 `cbor:"1,keyasint,omitempty" json:"start"`
	End   uint64 `cbor:"2,keyasint,omitempty" json:"end"`
}

// KernelSweep is the early kernel memtest= result.
type KernelSweep struct {
	Ran       bool     `cbor:"1,keyasint,omitempty" json:"ran"`
	Passes    int      `cbor:"2,keyasint,omitempty" json:"passes"`
	BadRanges []Range  `cbor:"3,keyasint,omitempty" json:"badRanges"`
	Raw       []string `cbor:"4,keyasint,omitempty" json:"raw"` // matching kmsg lines, max 32
	// SweptBytes is the physical memory the kernel sweep covered (sum of
	// the distinct ranges it reported for its first pattern); 0 = unknown.
	SweptBytes uint64 `cbor:"5,keyasint,omitempty" json:"sweptBytes"`
}

// Interrupted is the last checkpoint of a run cut short by a reset or crash.
type Interrupted struct {
	RunID   string    `cbor:"1,keyasint,omitempty" json:"runId,omitempty"`
	Phase   Phase     `cbor:"2,keyasint,omitempty" json:"phase,omitempty"`
	Pass    int       `cbor:"3,keyasint,omitempty" json:"pass"`
	Pattern string    `cbor:"4,keyasint,omitempty" json:"pattern,omitempty"`
	At      time.Time `cbor:"5,keyasint,omitempty" json:"at"`
}

// Result is the final record of a run.
type Result struct {
	RunID           string       `cbor:"1,keyasint,omitempty" json:"runId,omitempty"`
	DeviceID        string       `cbor:"2,keyasint,omitempty" json:"deviceId,omitempty"`
	Plan            Plan         `cbor:"3,keyasint,omitempty" json:"plan"`
	Source          Source       `cbor:"4,keyasint,omitempty" json:"source,omitempty"`
	Requester       string       `cbor:"5,keyasint,omitempty" json:"requester,omitempty"`
	StartedAt       time.Time    `cbor:"6,keyasint,omitempty" json:"startedAt"`
	FinishedAt      time.Time    `cbor:"7,keyasint,omitempty" json:"finishedAt"`
	Outcome         Outcome      `cbor:"8,keyasint,omitempty" json:"outcome,omitempty"`
	Verdict         Verdict      `cbor:"9,keyasint,omitempty" json:"verdict,omitempty"`
	Summary         string       `cbor:"10,keyasint,omitempty" json:"summary,omitempty"`
	PassesCompleted int          `cbor:"11,keyasint,omitempty" json:"passesCompleted"`
	PatternsRun     []string     `cbor:"12,keyasint,omitempty" json:"patternsRun"`
	TestedBytes     uint64       `cbor:"13,keyasint,omitempty" json:"testedBytes"`
	CoverageBytes   uint64       `cbor:"14,keyasint,omitempty" json:"coverageBytes"`
	TotalBytes      uint64       `cbor:"15,keyasint,omitempty" json:"totalBytes"`
	MaxTempMilliC   int          `cbor:"16,keyasint,omitempty" json:"maxTempMilliC"`
	Kernel          *KernelSweep `cbor:"17,keyasint,omitempty" json:"kernel,omitempty"`
	Errors          []MemError   `cbor:"18,keyasint,omitempty" json:"errors"`     // capped at 256
	ErrorCount      int          `cbor:"19,keyasint,omitempty" json:"errorCount"` // total, including beyond the cap
	Retired         []uint64     `cbor:"20,keyasint,omitempty" json:"retired"`    // physical page addresses retired by this run
	Fault           bool         `cbor:"21,keyasint,omitempty" json:"fault"`
	Interrupted     *Interrupted `cbor:"22,keyasint,omitempty" json:"interrupted,omitempty"` // set when the outcome is interrupted

	// Report evidence (additive). Pages summarises EVERY mismatch per
	// physical page (Errors keeps only the first 256 raw rows), capped at
	// MaxResultPages pages with PagesTruncated set beyond that.
	Pages          []PageSummary   `cbor:"23,keyasint,omitempty" json:"pages"`
	PagesTruncated bool            `cbor:"24,keyasint,omitempty" json:"pagesTruncated"`
	Hardware       *MemoryHardware `cbor:"25,keyasint,omitempty" json:"hardware,omitempty"`
	AgentVersion   string          `cbor:"26,keyasint,omitempty" json:"agentVersion,omitempty"`
	OSVersion      string          `cbor:"27,keyasint,omitempty" json:"osVersion,omitempty"`
	KernelVersion  string          `cbor:"28,keyasint,omitempty" json:"kernelVersion,omitempty"`
}

// MaxResultPages caps Result.Pages.
const MaxResultPages = 4096

// PageSummary aggregates every mismatch seen on one physical page.
type PageSummary struct {
	Page          uint64    `cbor:"1,keyasint,omitempty" json:"page"`   // physical page address (page-aligned)
	Errors        int       `cbor:"2,keyasint,omitempty" json:"errors"` // mismatches on this page
	Mask          uint64    `cbor:"3,keyasint,omitempty" json:"mask"`   // OR of every Expected^Actual on the page
	Words         int       `cbor:"4,keyasint,omitempty" json:"words"`  // distinct 64-bit words that failed
	Patterns      []string  `cbor:"5,keyasint,omitempty" json:"patterns"`
	Passes        []int     `cbor:"6,keyasint,omitempty" json:"passes"` // 1-based passes that saw an error here
	Confirmed     bool      `cbor:"7,keyasint,omitempty" json:"confirmed"`
	Retired       bool      `cbor:"8,keyasint,omitempty" json:"retired"`
	MinTempMilliC int       `cbor:"9,keyasint,omitempty" json:"minTempMilliC"`
	MaxTempMilliC int       `cbor:"10,keyasint,omitempty" json:"maxTempMilliC"`
	FirstAt       time.Time `cbor:"11,keyasint,omitempty" json:"firstAt"`
	LastAt        time.Time `cbor:"12,keyasint,omitempty" json:"lastAt"`
	Module        string    `cbor:"13,keyasint,omitempty" json:"module,omitempty"` // MemoryModule.Locator when the address maps to one
}

// MemoryHardware identifies the board and RAM the run tested.
type MemoryHardware struct {
	Source       string         `cbor:"1,keyasint,omitempty" json:"source,omitempty"` // "smbios" | "devicetree" | ""
	BoardVendor  string         `cbor:"2,keyasint,omitempty" json:"boardVendor,omitempty"`
	BoardModel   string         `cbor:"3,keyasint,omitempty" json:"boardModel,omitempty"`
	BoardSerial  string         `cbor:"4,keyasint,omitempty" json:"boardSerial,omitempty"`
	Soldered     bool           `cbor:"5,keyasint,omitempty" json:"soldered"` // RAM is not a replaceable module
	Modules      []MemoryModule `cbor:"6,keyasint,omitempty" json:"modules"`
	CPUModel     string         `cbor:"7,keyasint,omitempty" json:"cpuModel,omitempty"`
	FirmwareInfo string         `cbor:"8,keyasint,omitempty" json:"firmwareInfo,omitempty"` // BIOS vendor/version/date
}

// MemoryModule is one RAM device (SMBIOS type 17) and its mapped ranges (type 20).
type MemoryModule struct {
	Locator      string  `cbor:"1,keyasint,omitempty" json:"locator,omitempty"`
	Bank         string  `cbor:"2,keyasint,omitempty" json:"bank,omitempty"`
	Manufacturer string  `cbor:"3,keyasint,omitempty" json:"manufacturer,omitempty"`
	PartNumber   string  `cbor:"4,keyasint,omitempty" json:"partNumber,omitempty"`
	Serial       string  `cbor:"5,keyasint,omitempty" json:"serial,omitempty"`
	SizeBytes    uint64  `cbor:"6,keyasint,omitempty" json:"sizeBytes"`
	Type         string  `cbor:"7,keyasint,omitempty" json:"type,omitempty"` // DDR4, LPDDR5 ...
	SpeedMTs     int     `cbor:"8,keyasint,omitempty" json:"speedMTs"`
	DataWidth    int     `cbor:"9,keyasint,omitempty" json:"dataWidth"`
	Ranges       []Range `cbor:"10,keyasint,omitempty" json:"ranges"` // physical address ranges, when firmware reports them
}

// Capabilities says which modes this device can run.
type Capabilities struct {
	Online        bool   `cbor:"1,keyasint,omitempty" json:"online"`
	Offline       bool   `cbor:"2,keyasint,omitempty" json:"offline"`
	OfflineReason string `cbor:"3,keyasint,omitempty" json:"offlineReason,omitempty"` // why Offline is false
	KernelMemtest bool   `cbor:"4,keyasint,omitempty" json:"kernelMemtest"`
	SoftOffline   bool   `cbor:"5,keyasint,omitempty" json:"softOffline"`
	EDAC          bool   `cbor:"6,keyasint,omitempty" json:"edac"`
	Pagemap       bool   `cbor:"7,keyasint,omitempty" json:"pagemap"`
}

// Health is the passive memory health report.
type Health struct {
	Capabilities           Capabilities `cbor:"1,keyasint,omitempty" json:"capabilities"`
	HardwareCorruptedBytes uint64       `cbor:"2,keyasint,omitempty" json:"hardwareCorruptedBytes"`
	EDACCorrected          int64        `cbor:"3,keyasint,omitempty" json:"edacCorrected"`   // -1 = not available
	EDACUncorrected        int64        `cbor:"4,keyasint,omitempty" json:"edacUncorrected"` // -1 = not available
	RetiredPages           []uint64     `cbor:"5,keyasint,omitempty" json:"retiredPages"`
	RetiredApplied         int          `cbor:"6,keyasint,omitempty" json:"retiredApplied"`   // applied this boot
	Kernel                 *KernelSweep `cbor:"7,keyasint,omitempty" json:"kernel,omitempty"` // early memtest results found in this boot's kmsg
	Fault                  bool         `cbor:"8,keyasint,omitempty" json:"fault"`
	FaultReason            string       `cbor:"9,keyasint,omitempty" json:"faultReason,omitempty"`
	KmsgHits               []string     `cbor:"10,keyasint,omitempty" json:"kmsgHits"`             // recent memory-error kmsg lines, max 32
	LastResult             *Result      `cbor:"11,keyasint,omitempty" json:"lastResult,omitempty"` // newest, Errors trimmed to 16
	Interrupted            *Interrupted `cbor:"12,keyasint,omitempty" json:"interrupted,omitempty"`
}

// DefaultBitFade reports whether p runs the bit-fade step: an explicit
// BitFade wins; otherwise true for stopped or offline plans, false for
// running and Quick plans.
func DefaultBitFade(p Plan) bool {
	if p.Quick {
		return false
	}
	if p.BitFade != nil {
		return *p.BitFade
	}
	return p.Impact == ImpactStopped || p.Placement == PlacementOffline
}

// Validate rejects a malformed plan with an error naming the field. Zero
// numeric values are valid (mode default); non-zero values outside the
// clamp range are rejected. A Quick plan may leave Impact/Placement empty
// but must not ask for stopped or offline.
func (p Plan) Validate() error {
	switch p.Impact {
	case ImpactRunning, ImpactStopped:
	case "":
		if !p.Quick {
			return fmt.Errorf("impact: required (running or stopped)")
		}
	default:
		return fmt.Errorf("impact: unknown value %q", p.Impact)
	}
	switch p.Placement {
	case PlacementOnline, PlacementOffline:
	case "":
		if !p.Quick {
			return fmt.Errorf("placement: required (online or offline)")
		}
	default:
		return fmt.Errorf("placement: unknown value %q", p.Placement)
	}
	if p.Quick && (p.Impact == ImpactStopped || p.Placement == PlacementOffline) {
		return fmt.Errorf("quick: only valid with impact running and placement online")
	}
	if p.Placement == PlacementOffline && p.Impact != ImpactStopped {
		return fmt.Errorf("placement: offline requires impact stopped")
	}
	if p.Passes != 0 && (p.Passes < 1 || p.Passes > MaxPasses) {
		return fmt.Errorf("passes: %d out of range 1..%d", p.Passes, MaxPasses)
	}
	if p.KernelPasses != 0 && (p.KernelPasses < 1 || p.KernelPasses > MaxKernelPasses) {
		return fmt.Errorf("kernelPasses: %d out of range 1..%d", p.KernelPasses, MaxKernelPasses)
	}
	if p.TimeBudget != 0 && (p.TimeBudget < MinTimeBudget || p.TimeBudget > MaxTimeBudget) {
		return fmt.Errorf("timeBudget: %d out of range %d..%d seconds", p.TimeBudget, MinTimeBudget, MaxTimeBudget)
	}
	return nil
}

// Normalized fills defaults and clamps out-of-range values. It does not
// validate: offline+running is left as given for Validate to reject. Quick
// forces online+running, one pass, no bit-fade, a byte cap of QuickMaxBytes
// (or the smaller explicit MaxBytes) and clears the offline-only fields.
func (p Plan) Normalized() Plan {
	n := p
	if p.BitFade != nil {
		v := *p.BitFade
		n.BitFade = &v
	}
	if n.Quick {
		n.Impact = ImpactRunning
		n.Placement = PlacementOnline
		n.Passes = 1
		if n.MaxBytes == 0 || n.MaxBytes > QuickMaxBytes {
			n.MaxBytes = QuickMaxBytes
		}
	} else {
		if n.Impact == "" {
			n.Impact = ImpactRunning
		}
		if n.Placement == "" {
			n.Placement = PlacementOnline
		}
		if n.Passes == 0 {
			if n.Impact == ImpactStopped || n.Placement == PlacementOffline {
				n.Passes = DefaultPassesStopped
			} else {
				n.Passes = DefaultPassesRunning
			}
		}
		n.Passes = clampInt(n.Passes, 1, MaxPasses)
	}
	bf := DefaultBitFade(n)
	n.BitFade = &bf
	if n.Placement == PlacementOffline {
		if n.KernelPasses == 0 {
			n.KernelPasses = DefaultKernelPasses
		}
		n.KernelPasses = clampInt(n.KernelPasses, 1, MaxKernelPasses)
	} else {
		n.KernelPasses = 0
		n.HoldOnFailure = false
	}
	if n.TimeBudget == 0 {
		n.TimeBudget = DefaultTimeBudget
	}
	if n.TimeBudget < MinTimeBudget {
		n.TimeBudget = MinTimeBudget
	}
	if n.TimeBudget > MaxTimeBudget {
		n.TimeBudget = MaxTimeBudget
	}
	return n
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
