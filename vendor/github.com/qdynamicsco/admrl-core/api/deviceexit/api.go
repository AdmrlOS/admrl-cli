// Package deviceexit defines the wire contract for device exit: arming a
// device so that it reboots into a RAM-only mode, stages a replacement disk
// image, verifies it and writes it over the whole disk.
//
// Subjects:
//
//	cmd.<id>.exit             request Request, reply Reply (backend -> device)
//	backend.<id>.exit.state   State (device -> backend), acked with {"ok":true}
//	backend.<id>.progress     state.Operation with Kind ProgressKind
//
// Scope: types, constants, Image.Validate, Request.Validate, RedactURL and
// ValidOp only; the single source of truth for these rules on both device and
// backend. Payloads are CBOR with integer keys assigned in field order starting
// at 1 per struct (never renumber; append only) and JSON with camelCase keys.
// Marker and Progress are on-disk JSON documents only. This module has no CBOR
// dependency in this package: round-trip tests live in the consuming repos.
package deviceexit

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Subject formats and identifiers.
const (
	// SubjectFmtCommand is the backend -> device request/reply subject; arg: device ID.
	SubjectFmtCommand = "cmd.%s.exit"
	// SubjectFmtState is the device -> backend State publish subject; arg: device ID.
	SubjectFmtState = "backend.%s.exit.state"
	// ProgressKind is the state.Operation.Kind used in backend.<id>.progress.
	ProgressKind = "device_exit"

	// ConditionExit is the DeviceState condition that is True while the device
	// is armed or in exit mode. Reason is the Phase.
	ConditionExit = "DeviceExit"
	// BootReasonExit is the boot-reason kind for the reboot into exit mode.
	BootReasonExit = "device_exit"

	// ConditionWorkloadVolumeReformatted is the DeviceState condition that
	// is True for the boot that reformatted the workload volume; Reason
	// says why (ReasonExitAbort after an aborted exit damaged it).
	ConditionWorkloadVolumeReformatted = "WorkloadVolumeReformatted"
	// ReasonExitAbort: staging of an aborted exit overwrote allocated
	// chunks of the workload volume (or that could not be ruled out).
	ReasonExitAbort = "device_exit_abort"
)

// Request ops.
const (
	OpArm     = "arm"
	OpConfirm = "confirm"
	OpAbort   = "abort"
	OpRetry   = "retry"
	OpStatus  = "status"
	// OpPlan is the read-only restore plan (volume inventory, sizes,
	// problems). Valid in idle and aborted.
	OpPlan = "plan"
)

// Phases (State.Phase). The device is the authority; the backend mirrors.
const (
	PhaseIdle         = "idle"
	PhaseArmed        = "armed"
	PhaseStaging      = "staging"
	PhaseVerifyFailed = "verify_failed"
	PhaseStaged       = "staged"
	PhaseWriting      = "writing"
	PhaseWritten      = "written"
	PhaseWriteFailed  = "write_failed"
	PhaseAborted      = "aborted"
)

// Reply codes (Reply.Code).
const (
	CodeUnsupported        = "unsupported"
	CodeInvalid            = "invalid"
	CodeBusy               = "busy"
	CodeWrongPhase         = "wrong_phase"
	CodeInsufficientMemory = "insufficient_memory"
	CodeImageUnreachable   = "image_unreachable"
	CodeImageTooLarge      = "image_too_large"
	CodeNotArmed           = "not_armed"
	CodeInternal           = "internal"
	// CodeNoKit: restore or plan on a device that has no onboard kit.
	CodeNoKit = "no_kit"
	// CodeSecureBootRequired: arm without a SecureBoot choice on a device
	// enrolled with a per-org Secure Boot authority.
	CodeSecureBootRequired = "secure_boot_required"
	// CodeSecureBootRefused: the SecureBoot choice or bundle cannot apply to
	// this device (not enrolled, wrong authority, mode mismatch).
	CodeSecureBootRefused = "secure_boot_refused"
)

// SecureBoot modes (SecureBoot.Mode, State.SecureBoot), track2 DESIGN-PK 2.7.
const (
	// SecureBootTransfer applies the org's signed hand-over bundle (db, KEK,
	// then the org's own PK) after the confirm and before the disk write.
	SecureBootTransfer = "transfer"
	// SecureBootRelease applies a release bundle (PK deleted: Setup Mode).
	SecureBootRelease = "release"
	// SecureBootKeep leaves the Secure Boot variables as they are.
	SecureBootKeep = "keep"
	// MaxSecureBootBundle bounds SecureBoot.Bundle (the signer's JSON).
	MaxSecureBootBundle = 256 << 10
)

// Compression values (State.Compression). Detection is by the magic bytes of
// the first staged block, never by the URL suffix.
const (
	CompressionRaw  = "raw"
	CompressionGzip = "gzip"
	CompressionZstd = "zstd"
	CompressionXz   = "xz"
)

// Limits.
const (
	// MaxAttempts is the cap on exit boots recorded in /app/exit/boots.
	MaxAttempts = 3
	// RAMHeadroomBytes is the memory kept free beyond slot and data (Preflight.RequiredBytes).
	RAMHeadroomBytes = 512 << 20
	// StageAlignBytes is the alignment of the staged region on the disk.
	StageAlignBytes = 1 << 20
	// MarkerVersion is the current Marker.Version.
	MarkerVersion = 1
)

// sha256Re matches a lowercase hex SHA-256 digest.
var sha256Re = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Image identifies the disk image to write.
type Image struct {
	URL    string `cbor:"1,keyasint,omitempty" json:"url"`            // https only; http is accepted only for RFC1918 or loopback hosts (lab mirrors)
	SHA256 string `cbor:"2,keyasint,omitempty" json:"sha256"`         // 64 lowercase hex, of the bytes as served (compressed stream)
	Size   int64  `cbor:"3,keyasint,omitempty" json:"size,omitempty"` // optional decompressed size in bytes; 0 = count during staging
}

// Validate rejects a malformed image reference with an error naming the field.
func (i Image) Validate() error {
	if i.URL == "" {
		return errors.New("url: required")
	}
	u, err := url.Parse(i.URL)
	if err != nil {
		return fmt.Errorf("url: invalid: %w", urlErr(err))
	}
	host := u.Hostname()
	if host == "" {
		return errors.New("url: host required")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !isLabHost(host) {
			return errors.New("url: http is only allowed for loopback or RFC1918 hosts, use https")
		}
	default:
		return fmt.Errorf("url: scheme %q not allowed, use https", u.Scheme)
	}
	if !sha256Re.MatchString(i.SHA256) {
		return errors.New("sha256: must be 64 lowercase hex characters")
	}
	if i.Size < 0 {
		return fmt.Errorf("size: %d must not be negative", i.Size)
	}
	return nil
}

// urlErr strips the URL out of a *url.Error so a URL carrying credentials or
// a signed query never ends up in an error message.
func urlErr(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

// isLabHost reports whether host is localhost, a loopback address or an IPv4
// RFC1918 address.
func isLabHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	if ip.IsLoopback() {
		return true
	}
	return ip.To4() != nil && ip.IsPrivate()
}

// RedactURL returns scheme://host/path with userinfo, query and fragment
// dropped. Invalid input (unparsable, no scheme or no host) returns "".
func RedactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host + u.EscapedPath()
}

// Request is the cmd.<id>.exit request payload.
type Request struct {
	Op          string `cbor:"1,keyasint,omitempty" json:"op,omitempty"`          // arm, confirm, abort, retry or status
	Image       *Image `cbor:"2,keyasint,omitempty" json:"image,omitempty"`       // arm only
	AutoConfirm bool   `cbor:"3,keyasint,omitempty" json:"autoConfirm"`           // arm only (--yes)
	RequestedBy string `cbor:"4,keyasint,omitempty" json:"requestedBy,omitempty"` // user id or email from the backend principal
	RequestID   string `cbor:"5,keyasint,omitempty" json:"requestId,omitempty"`   // backend-generated, echoed in State
	// Restore (arm, plan) restores the OS captured at onboard instead of
	// writing an image. Exactly one of Image and Restore for arm.
	Restore *Restore `cbor:"6,keyasint,omitempty" json:"restore,omitempty"`
	// SecureBoot (image arm only) is the Secure Boot hand-over choice. It is
	// required on a device enrolled with a per-org authority; nil elsewhere.
	SecureBoot *SecureBoot `cbor:"7,keyasint,omitempty" json:"secureBoot,omitempty"`
}

// SecureBoot is the exit's Secure Boot choice. Bundle is the signer's
// hand-over (transfer) or release response as served by the backend (JSON
// bytes), required for transfer and release and absent for keep.
type SecureBoot struct {
	Mode   string `cbor:"1,keyasint,omitempty" json:"mode"`
	Bundle []byte `cbor:"2,keyasint,omitempty" json:"bundle,omitempty"`
}

// Validate checks the mode and the presence and size of the bundle.
func (s SecureBoot) Validate() error {
	switch s.Mode {
	case SecureBootTransfer, SecureBootRelease:
		if len(s.Bundle) == 0 {
			return fmt.Errorf("bundle: required for %s", s.Mode)
		}
		if len(s.Bundle) > MaxSecureBootBundle {
			return fmt.Errorf("bundle: %d bytes, at most %d", len(s.Bundle), MaxSecureBootBundle)
		}
	case SecureBootKeep:
		if len(s.Bundle) != 0 {
			return errors.New("bundle: not allowed for keep")
		}
	default:
		return fmt.Errorf("mode: unknown value %q", s.Mode)
	}
	return nil
}

// Validate checks the op and its op-specific payload: arm requires exactly
// one of a valid Image and a valid Restore and may set AutoConfirm; plan may
// carry a Restore (a mapping preview) and nothing else; every other op
// carries none of them.
func (r Request) Validate() error {
	switch r.Op {
	case OpArm:
		if r.SecureBoot != nil {
			if r.Restore != nil {
				return errors.New("secureBoot: not allowed for a restore")
			}
			if err := r.SecureBoot.Validate(); err != nil {
				return fmt.Errorf("secureBoot: %w", err)
			}
		}
		switch {
		case r.Image != nil && r.Restore != nil:
			return errors.New("image and restore: exactly one is allowed for arm")
		case r.Restore != nil:
			if err := r.Restore.Validate(); err != nil {
				return fmt.Errorf("restore: %w", err)
			}
		case r.Image == nil:
			return errors.New("image: required for arm")
		default:
			if err := r.Image.Validate(); err != nil {
				return fmt.Errorf("image: %w", err)
			}
		}
	case OpPlan:
		if r.SecureBoot != nil {
			return errors.New("secureBoot: not allowed for plan")
		}
		if r.Image != nil {
			return errors.New("image: not allowed for plan")
		}
		if r.AutoConfirm {
			return errors.New("autoConfirm: not allowed for plan")
		}
		if r.Restore != nil {
			if err := r.Restore.Validate(); err != nil {
				return fmt.Errorf("restore: %w", err)
			}
		}
	case OpConfirm, OpAbort, OpRetry, OpStatus:
		if r.Image != nil {
			return fmt.Errorf("image: not allowed for %s", r.Op)
		}
		if r.AutoConfirm {
			return fmt.Errorf("autoConfirm: not allowed for %s", r.Op)
		}
		if r.Restore != nil {
			return fmt.Errorf("restore: not allowed for %s", r.Op)
		}
		if r.SecureBoot != nil {
			return fmt.Errorf("secureBoot: not allowed for %s", r.Op)
		}
	case "":
		return errors.New("op: required")
	default:
		return fmt.Errorf("op: unknown value %q", r.Op)
	}
	return nil
}

// ValidOp reports whether op may be issued while the device is in phase.
//
//	arm      idle, aborted
//	plan     idle, aborted
//	confirm  staged
//	abort    armed, staging, verify_failed, staged
//	retry    verify_failed
//	status   every phase
//
// An empty phase is treated as idle (a device that has no exit state). An
// unknown phase or op is never valid. A false result maps to CodeWrongPhase
// for a known op.
func ValidOp(phase, op string) bool {
	if phase == "" {
		phase = PhaseIdle
	}
	if !knownPhase(phase) {
		return false
	}
	switch op {
	case OpArm, OpPlan:
		return phase == PhaseIdle || phase == PhaseAborted
	case OpConfirm:
		return phase == PhaseStaged
	case OpAbort:
		switch phase {
		case PhaseArmed, PhaseStaging, PhaseVerifyFailed, PhaseStaged:
			return true
		}
		return false
	case OpRetry:
		return phase == PhaseVerifyFailed
	case OpStatus:
		return true
	}
	return false
}

func knownPhase(phase string) bool {
	switch phase {
	case PhaseIdle, PhaseArmed, PhaseStaging, PhaseVerifyFailed, PhaseStaged,
		PhaseWriting, PhaseWritten, PhaseWriteFailed, PhaseAborted:
		return true
	}
	return false
}

// Reply is the reply to a Request.
type Reply struct {
	OK      bool   `cbor:"1,keyasint,omitempty" json:"ok"`
	Code    string `cbor:"2,keyasint,omitempty" json:"code,omitempty"` // empty when OK
	Message string `cbor:"3,keyasint,omitempty" json:"message,omitempty"`
	State   *State `cbor:"4,keyasint,omitempty" json:"state,omitempty"`
}

// Preflight is the arm-time capacity check.
type Preflight struct {
	MemTotalBytes     int64  `cbor:"1,keyasint,omitempty" json:"memTotalBytes"`
	RequiredBytes     int64  `cbor:"2,keyasint,omitempty" json:"requiredBytes"` // slot + data used + headroom
	SlotBytes         int64  `cbor:"3,keyasint,omitempty" json:"slotBytes"`
	DataUsedBytes     int64  `cbor:"4,keyasint,omitempty" json:"dataUsedBytes"`
	DiskBytes         int64  `cbor:"5,keyasint,omitempty" json:"diskBytes"`
	TargetDisk        string `cbor:"6,keyasint,omitempty" json:"targetDisk,omitempty"` // e.g. /dev/nvme0n1
	ImageBytes        int64  `cbor:"7,keyasint,omitempty" json:"imageBytes"`           // compressed, from HEAD Content-Length; 0 = unknown, which is refused
	ImageAcceptRanges bool   `cbor:"8,keyasint,omitempty" json:"imageAcceptRanges"`
	// AbortRequiresReformat is true when the region staging would write
	// (the tail of the disk, inside the main partition) overlaps allocated
	// filesystem chunks of the workload volume, or the device cannot rule
	// that out: aborting after staging then reformats the workload volume
	// on the next normal boot (condition WorkloadVolumeReformatted, reason
	// device_exit_abort) and the workload redeploys. Optional: older
	// devices never set it and older readers ignore key 9.
	AbortRequiresReformat bool `cbor:"9,keyasint,omitempty" json:"abortRequiresReformat,omitempty"`
	// Restore is the restore plan (plan op and restore arm only).
	Restore *RestorePlan `cbor:"10,keyasint,omitempty" json:"restore,omitempty"`
}

// State is the device's exit state, in replies and on SubjectFmtState. The
// image URL is never carried, only URLRedacted.
type State struct {
	Phase             string     `cbor:"1,keyasint,omitempty" json:"phase,omitempty"`
	RequestID         string     `cbor:"2,keyasint,omitempty" json:"requestId,omitempty"`
	URLRedacted       string     `cbor:"3,keyasint,omitempty" json:"urlRedacted,omitempty"`
	SHA256            string     `cbor:"4,keyasint,omitempty" json:"sha256,omitempty"`
	AutoConfirm       bool       `cbor:"5,keyasint,omitempty" json:"autoConfirm"`
	Attempts          int        `cbor:"6,keyasint,omitempty" json:"attempts"` // exit boots so far (from /app/exit/boots)
	Compression       string     `cbor:"7,keyasint,omitempty" json:"compression,omitempty"`
	TargetDisk        string     `cbor:"8,keyasint,omitempty" json:"targetDisk,omitempty"`
	DiskBytes         int64      `cbor:"9,keyasint,omitempty" json:"diskBytes"`
	StageOffset       int64      `cbor:"10,keyasint,omitempty" json:"stageOffset"`     // byte offset of the staged region on the disk
	CompressedBytes   int64      `cbor:"11,keyasint,omitempty" json:"compressedBytes"` // total compressed size
	StagedBytes       int64      `cbor:"12,keyasint,omitempty" json:"stagedBytes"`
	DecompressedBytes int64      `cbor:"13,keyasint,omitempty" json:"decompressedBytes"` // counted (or declared) decompressed size
	WrittenBytes      int64      `cbor:"14,keyasint,omitempty" json:"writtenBytes"`
	Percent           float64    `cbor:"15,keyasint,omitempty" json:"percent"` // of the current phase
	Error             string     `cbor:"16,keyasint,omitempty" json:"error,omitempty"`
	ErrorOffset       int64      `cbor:"17,keyasint,omitempty" json:"errorOffset"` // write_failed only
	RequestedBy       string     `cbor:"18,keyasint,omitempty" json:"requestedBy,omitempty"`
	RequestedAt       time.Time  `cbor:"19,keyasint,omitempty,omitzero" json:"requestedAt"`
	UpdatedAt         time.Time  `cbor:"20,keyasint,omitempty,omitzero" json:"updatedAt"`
	Preflight         *Preflight `cbor:"21,keyasint,omitempty" json:"preflight,omitempty"`
	// SecureBoot is the armed Secure Boot mode (SecureBoot*), "" when none.
	SecureBoot string `cbor:"22,keyasint,omitempty" json:"secureBoot,omitempty"`
	// SecureBootPKSHA256 is the lowercase hex SHA-256 of the PK certificate
	// (DER) the device read back from the PK EFI variable after applying the
	// hand-over bundle, the same fingerprint as device SecureBootState
	// PKSHA256. Set from the first State after a successful apply (staged,
	// writing, written). Empty for release (Setup Mode, no PK), for keep, when
	// the read failed and on agents that predate it.
	SecureBootPKSHA256 string `cbor:"23,keyasint,omitempty" json:"secureBootPkSha256,omitempty"`
}

// Marker is /app/exit/armed.json (JSON only). It holds the full URL and is
// written 0600; the URL appears nowhere else on disk or on the wire.
type Marker struct {
	Version     int       `json:"version"` // MarkerVersion
	URL         string    `json:"url"`
	SHA256      string    `json:"sha256"`
	Size        int64     `json:"size,omitempty"`
	AutoConfirm bool      `json:"autoConfirm"`
	RequestID   string    `json:"requestId"`
	RequestedBy string    `json:"requestedBy"`
	RequestedAt time.Time `json:"requestedAt"`
	// Restore is set for a restore arm (the image fields are then empty).
	Restore *Restore `json:"restore,omitempty"`
	// SecureBoot is the arm's Secure Boot choice, bundle included.
	SecureBoot *SecureBoot `json:"secureBoot,omitempty"`
}

// Progress is /app/exit/progress.json (JSON only), best effort, for resume
// after power loss. The staging offset and hash state are not persisted
// beyond these fields: resume re-hashes the staged bytes already on disk.
type Progress struct {
	RequestID       string `json:"requestId"`
	StageOffset     int64  `json:"stageOffset"`
	StagedBytes     int64  `json:"stagedBytes"`
	CompressedBytes int64  `json:"compressedBytes"`
	Verified        bool   `json:"verified"`
	WriteStarted    bool   `json:"writeStarted"`
	// SecureBootStarted: the Secure Boot hand-over began (variables may
	// have changed); abort is no longer offered.
	SecureBootStarted bool `json:"secureBootStarted,omitempty"`
}
