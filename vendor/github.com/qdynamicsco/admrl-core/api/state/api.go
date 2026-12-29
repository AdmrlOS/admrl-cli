// Package state is the wire contract for the device's observed-state
// document: everything the device knows about itself that an operator or
// support engineer needs in order to answer "what is this device doing and
// why" without a shell.
//
// Subjects:
//
//	backend.<deviceID>.state      device -> backend, core publish of DeviceState.
//	                              Debounced on the device, forced on (re)connect
//	                              and on every Condition change.
//	cmd.<deviceID>.state.get      backend -> device request (Request) / reply
//	                              (DeviceState). Served from the device's cached
//	                              snapshot; it never waits on the container
//	                              runtime.
//	edge.<deviceID>.heartbeat     device -> backend, JSON Heartbeat (legacy JSON
//	                              shape kept; new keys are additive).
//
// Every struct is CBOR keyasint with new keys only. A legacy device reports
// none of this; the backend synthesises a partial DeviceState from
// workload.report, heartbeat and spec so the document exists for the whole
// fleet. Nil sections mean "not reported", never "empty".
//
// Customer exposure: Transport.Endpoint, Time.NTPServers, Network wifi SSIDs
// and anything marked "support scope" in a comment are redacted by the
// backend before reaching a non-admin principal. The device does not decide.
package state

import (
	"encoding/json"
	"github.com/qdynamicsco/admrl-core/api/localmode"
	"time"

	"github.com/qdynamicsco/admrl-core/api/container"
	"github.com/qdynamicsco/admrl-core/api/desired"
	"github.com/qdynamicsco/admrl-core/api/device"
	"github.com/qdynamicsco/admrl-core/api/network"
)

// SchemaVersion is bumped when the meaning of an existing field changes.
// Adding fields never bumps it.
const SchemaVersion = 1

// Request narrows a cmd.<id>.state.get query. An empty body returns the
// whole document.
type Request struct {
	// Sections limits the reply to the named top-level sections
	// ("workload", "network", "system", "boot", "transport", "time",
	// "storage", "conditions", "bootReasons", "localOverride", "edgewire",
	// "progress", "services", "hardware", "security", "integrity", "init",
	// "certs", "panic"). Empty = all.
	Sections []string `json:"sections,omitempty" cbor:"1,keyasint,omitempty"`
}

// DeviceState is the observed-state document.
type DeviceState struct {
	SchemaVersion int    `json:"schemaVersion" cbor:"1,keyasint,omitempty"`
	DeviceID      string `json:"deviceId" cbor:"2,keyasint,omitempty"`

	// ObservedGeneration is the backend document generation the device last
	// accepted via the desired protocol. 0 for legacy devices.
	ObservedGeneration int64 `json:"observedGeneration" cbor:"3,keyasint,omitempty"`
	// RenderedRevision is the revision hash of the DesiredBundle the device
	// last applied. Empty for legacy devices.
	RenderedRevision string `json:"renderedRevision,omitempty" cbor:"4,keyasint,omitempty"`

	// CollectedAt is the device clock when the snapshot was assembled.
	CollectedAt time.Time `json:"collectedAt" cbor:"5,keyasint,omitempty"`
	// BootID is /proc/sys/kernel/random/boot_id; it changes on every boot
	// (including kexec) and lets the backend count reboots exactly.
	BootID string `json:"bootId,omitempty" cbor:"6,keyasint,omitempty"`

	Workload  *container.ContainerStatus `json:"workload,omitempty" cbor:"7,keyasint,omitempty"`
	Network   *network.NetworkStatus     `json:"network,omitempty" cbor:"8,keyasint,omitempty"`
	System    *System                    `json:"system,omitempty" cbor:"9,keyasint,omitempty"`
	Boot      *Boot                      `json:"boot,omitempty" cbor:"10,keyasint,omitempty"`
	Transport *Transport                 `json:"transport,omitempty" cbor:"11,keyasint,omitempty"`
	Time      *Time                      `json:"time,omitempty" cbor:"12,keyasint,omitempty"`
	// Storage lists the filesystems the agent depends on (/, /admrl, /app and
	// the userdata volume). Always a list in JSON.
	Storage []Filesystem `json:"storage" cbor:"13,keyasint,omitempty"`
	// Conditions are the device's own verdicts. The backend adds Online.
	Conditions []Condition `json:"conditions" cbor:"14,keyasint,omitempty"`
	// BootReasons are the most recent entries of the persistent boot-reason
	// journal (newest first, at most 10). The full journal also ships as
	// events on boot.
	BootReasons []BootReason `json:"bootReasons" cbor:"15,keyasint,omitempty"`
	// Workload runtime detail that ContainerStatus does not carry.
	Runtime *WorkloadRuntime `json:"runtime,omitempty" cbor:"16,keyasint,omitempty"`
	// LocalOverride is set while a device-side edit (TUI, BLE, console shell)
	// is merged over the backend bundle. Only allow-listed paths can be
	// overridden locally (network.*, system.diagnosticsMode,
	// system.hostname); the device clears it automatically once the backend
	// bundle renders the same effective result.
	LocalOverride *LocalOverride `json:"localOverride,omitempty" cbor:"17,keyasint,omitempty"`
	// DevSession is set while a developer session holds the device (see
	// api/devsync). Nil when none is active.
	DevSession *DevSession `json:"devSession,omitempty" cbor:"23,keyasint,omitempty"`
	// Progress is the current set of long-running operations (see progress.go).
	// Live updates ride backend.<id>.progress; this is the snapshot.
	Progress *Progress `json:"progress,omitempty" cbor:"18,keyasint,omitempty"`
	// Deadlines are the device's own check-in and self-restart timers.
	// Nil on agents that predate device policy.
	Deadlines *Deadlines `json:"deadlines,omitempty" cbor:"19,keyasint,omitempty"`
	// Policy is the device policy in force after defaults and clamping,
	// every field populated (lists carry customer entries only; built-in
	// fallbacks are always added on top). Nil on agents that predate it.
	Policy *desired.DevicePolicy `json:"policy,omitempty" cbor:"20,keyasint,omitempty"`
	// PolicyClamped lists policy paths whose requested value was out of range
	// or malformed and was replaced on the device.
	PolicyClamped []string `json:"policyClamped,omitempty" cbor:"21,keyasint,omitempty"`
	// EdgeWire lists the live EdgeWire sessions. Nil: the listener is not
	// running (EdgeWire disabled on this device). Non-nil with no sessions:
	// enabled and idle.
	EdgeWire *EdgeWire `json:"edgewire,omitempty" cbor:"22,keyasint,omitempty"`

	// Health sections (health.go). All are best-effort and cached on the
	// device; nil means "not reported", never "healthy" or "absent".
	//
	// Services summarises the s6 supervision tree.
	Services *ServicesSummary `json:"services,omitempty" cbor:"24,keyasint,omitempty"`
	// Hardware is the cached hardware inventory plus per-disk health.
	Hardware *HardwareSummary `json:"hardware,omitempty" cbor:"25,keyasint,omitempty"`
	// Security is the TPM and disk-encryption posture from the spec collector.
	Security *device.SecurityPosture `json:"security,omitempty" cbor:"26,keyasint,omitempty"`
	// Integrity is the last scrubber pass per target.
	Integrity *Integrity `json:"integrity,omitempty" cbor:"27,keyasint,omitempty"`
	// Init is the init binary crash-loop view.
	Init *InitHealth `json:"init,omitempty" cbor:"28,keyasint,omitempty"`
	// Certs lists the X.509 certificates the device holds or trusts for its
	// control channel, soonest expiry first (capped).
	Certs []CertExpiry `json:"certs,omitempty" cbor:"29,keyasint,omitempty"`
	// Panic is the newest kernel panic/oops record found in pstore.
	Panic *PanicRecord `json:"panic,omitempty" cbor:"30,keyasint,omitempty"`
	// PolicyLists are the connectivity lists (NTP, probe targets, DNS, time
	// sources) the device is using right now, with each entry's origin: the
	// effective policy with the device's real API host and IPv6 state.
	PolicyLists *desired.Lists `json:"policyLists,omitempty" cbor:"31,keyasint,omitempty"`
	// Trust is the hub URLs and trust material in use (identifiers only).
	Trust *Trust `json:"trust,omitempty" cbor:"32,keyasint,omitempty"`
	// Seed is set while the workload is the service set baked into
	// standalone media (desired.Seed) and no backend bundle has carried a
	// workload or services section since. Nil otherwise and on older agents.
	Seed *Seed `json:"seed,omitempty" cbor:"33,keyasint,omitempty"`
	// Telemetry is the telemetry tiers the device sends right now
	// (desired.Effective.TelemetryTiers). Nil on older agents (all on).
	Telemetry *TelemetryTiers `json:"telemetry,omitempty" cbor:"34,keyasint,omitempty"`
	// BoardTry is the last board try on this device (dev board revision,
	// standalone-build Addendum D3.3): outcome and hardware diff. Nil when
	// none was tried since the last committed board change.
	BoardTry *localmode.BoardDiff `json:"boardTry,omitempty" cbor:"35,keyasint,omitempty"`
	// Local is local mode while the device has no organisation (Addendum
	// C/D). Nil otherwise and on older agents.
	Local *LocalMode `json:"local,omitempty" cbor:"36,keyasint,omitempty"`
}

// LocalMode reports local access of an unclaimed device.
type LocalMode struct {
	Enabled     bool   `json:"enabled" cbor:"1,keyasint"`
	RootKID     string `json:"rootKid" cbor:"2,keyasint,omitempty"`
	Fingerprint string `json:"fingerprint" cbor:"3,keyasint,omitempty"`
	Clients     int    `json:"clients" cbor:"4,keyasint,omitempty"` // distinct holder keys seen
	// LastApply is the last local apply: time, client fingerprint, version.
	LastApplyAt      time.Time `json:"lastApplyAt,omitempty" cbor:"5,keyasint,omitempty"`
	LastApplyClient  string    `json:"lastApplyClient,omitempty" cbor:"6,keyasint,omitempty"`
	LastApplyVersion int       `json:"lastApplyVersion,omitempty" cbor:"7,keyasint,omitempty"`
}

// Seed identifies the seeded service set (no compose text: the backend
// fetches it with container.RequestSeedCompose on a claim).
type Seed struct {
	// Name is the compose project name (desired.SeedBuild.ComposeName, or
	// the set's configuration name).
	Name string `json:"name" cbor:"1,keyasint,omitempty"`
	// ComposeSHA256 is the lower-hex sha256 of desired.Seed.Compose.
	ComposeSHA256 string `json:"composeSha256" cbor:"2,keyasint,omitempty"`
	// Board is desired.SeedBuild.Board (informational).
	Board string `json:"board,omitempty" cbor:"3,keyasint,omitempty"`
}

// TelemetryTiers reports which telemetry tiers are on.
type TelemetryTiers struct {
	MetricsAndLogs bool `json:"metricsAndLogs" cbor:"1,keyasint"`
	Usage          bool `json:"usage" cbor:"2,keyasint"`
}

// EdgeWire is the device's EdgeWire listener: its admission limits and the
// established sessions.
type EdgeWire struct {
	MaxSessions int `json:"maxSessions" cbor:"1,keyasint,omitempty"`
	RescueSlots int `json:"rescueSlots" cbor:"2,keyasint,omitempty"`
	// Sessions are the established sessions, oldest first. Always a JSON list.
	Sessions []EdgeWireSession `json:"sessions" cbor:"3,keyasint,omitempty"`
	// LAN is the offline LAN listener state; nil when the agent has none.
	LAN *EdgeWireLANState `json:"lan,omitempty" cbor:"4,keyasint,omitempty"`
}

// EdgeWireLANState reports the LAN listener.
type EdgeWireLANState struct {
	Enabled     bool `json:"enabled" cbor:"1,keyasint,omitempty"`
	Port        int  `json:"port,omitempty" cbor:"2,keyasint,omitempty"`
	Advertising bool `json:"advertising" cbor:"3,keyasint,omitempty"`
	// Reason says why the listener is not advertising: no_cert, cert_expired,
	// issuer_cert_expired, issuer_revoked, disabled or no_lan_services.
	Reason              string     `json:"reason,omitempty" cbor:"4,keyasint,omitempty"`
	CertExpiresAt       *time.Time `json:"certExpiresAt,omitempty" cbor:"5,keyasint,omitempty"`
	IssuerCertExpiresAt *time.Time `json:"issuerCertExpiresAt,omitempty" cbor:"6,keyasint,omitempty"`
	// RevokedHeld is the number of revoked credential ids the device holds.
	RevokedHeld   int        `json:"revokedHeld,omitempty" cbor:"7,keyasint,omitempty"`
	MinNBF        *time.Time `json:"minNbf,omitempty" cbor:"8,keyasint,omitempty"`
	RevocationSeq uint64     `json:"revocationSeq,omitempty" cbor:"9,keyasint,omitempty"`
	ClockFloor    *time.Time `json:"clockFloor,omitempty" cbor:"10,keyasint,omitempty"`
}

// MarshalJSON renders Sessions as [] rather than null.
func (e EdgeWire) MarshalJSON() ([]byte, error) {
	type plain EdgeWire
	if e.Sessions == nil {
		e.Sessions = []EdgeWireSession{}
	}
	return json.Marshal(plain(e))
}

// EdgeWireSession is one established EdgeWire session.
type EdgeWireSession struct {
	SessionID string `json:"sessionId" cbor:"1,keyasint,omitempty"`
	// Kind is "rescue", "customer" or "lan".
	Kind string `json:"kind" cbor:"2,keyasint,omitempty"`
	// Application is "ssh", "exec", "debug" or "workload".
	Application string `json:"application" cbor:"3,keyasint,omitempty"`
	// Path is direct, relay_udp, relay_tls, nats or other.
	Path string `json:"path" cbor:"4,keyasint,omitempty"`
	// Local/RemoteCandidate are ICE candidate types: host, srflx, prflx, relay.
	LocalCandidate  string `json:"localCandidate,omitempty" cbor:"5,keyasint,omitempty"`
	RemoteCandidate string `json:"remoteCandidate,omitempty" cbor:"6,keyasint,omitempty"`
	// Local/RemoteAddr are ip:port; the backend redacts them for non-admins.
	LocalAddr  string  `json:"localAddr,omitempty" cbor:"7,keyasint,omitempty"`
	RemoteAddr string  `json:"remoteAddr,omitempty" cbor:"8,keyasint,omitempty"`
	RTTMillis  float64 `json:"rttMs" cbor:"9,keyasint,omitempty"`
	// OpenStreams and Flows are the current counts.
	OpenStreams int64 `json:"openStreams" cbor:"10,keyasint,omitempty"`
	Flows       int   `json:"flows" cbor:"11,keyasint,omitempty"`
	// BytesTx/BytesRx are wire bytes summed over paths, local view.
	BytesTx       uint64     `json:"bytesTx" cbor:"12,keyasint,omitempty"`
	BytesRx       uint64     `json:"bytesRx" cbor:"13,keyasint,omitempty"`
	StartedAt     time.Time  `json:"startedAt" cbor:"14,keyasint,omitempty"`
	PathChangedAt *time.Time `json:"pathChangedAt,omitempty" cbor:"15,keyasint,omitempty"`
	// CredentialID is the LAN credential of a "lan" session.
	CredentialID string `json:"credentialId,omitempty" cbor:"16,keyasint,omitempty"`
}

// Deadlines are the device's check-in and self-restart timers at CollectedAt.
// Times are device wall clock (UTC). A zero time means "not armed".
//
// Restart rules on the device: until the backend is reached once in a boot,
// the boot connectivity budget is armed (the device reboots at
// BootBudgetExpiresAt). After that, the deadman is armed and fires MaxOffline
// after the last successful backend contact. RestartAt/RestartReason is the
// earliest armed one; while the device is online it is the boot budget only
// (before commit) or nothing.
type Deadlines struct {
	// HeartbeatIntervalMs is the check-in interval in force.
	HeartbeatIntervalMs int64 `json:"heartbeatIntervalMs" cbor:"1,keyasint,omitempty"`
	// NextCheckInAt is when the next heartbeat is due.
	NextCheckInAt time.Time `json:"nextCheckInAt,omitempty" cbor:"2,keyasint,omitempty"`
	// BootCommitted is true once this boot reached the backend (an OS trial,
	// if any, is committed at the same moment).
	BootCommitted bool `json:"bootCommitted" cbor:"3,keyasint,omitempty"`
	// BootBudgetExpiresAt is when the device reboots if the backend is still
	// unreachable. Zero once committed.
	BootBudgetExpiresAt time.Time `json:"bootBudgetExpiresAt,omitempty" cbor:"4,keyasint,omitempty"`
	// OfflineSince is when the current backend outage began. Zero when online.
	OfflineSince time.Time `json:"offlineSince,omitempty" cbor:"5,keyasint,omitempty"`
	// DeadmanAt is last backend contact + MaxOffline, set only while offline
	// after the boot was committed.
	DeadmanAt time.Time `json:"deadmanAt,omitempty" cbor:"6,keyasint,omitempty"`
	// RestartAt / RestartReason: the earliest armed self-restart.
	// RestartReason is "boot_budget" | "deadman" | "".
	RestartAt     time.Time `json:"restartAt,omitempty" cbor:"7,keyasint,omitempty"`
	RestartReason string    `json:"restartReason,omitempty" cbor:"8,keyasint,omitempty"`
	// MaxOfflineMs and BootBudgetMs are the limits in force, so the backend
	// can project restarts while it cannot hear the device.
	MaxOfflineMs int64 `json:"maxOfflineMs" cbor:"9,keyasint,omitempty"`
	BootBudgetMs int64 `json:"bootBudgetMs" cbor:"10,keyasint,omitempty"`
}

// Restart reasons in Deadlines.RestartReason.
const (
	RestartReasonBootBudget = "boot_budget"
	RestartReasonDeadman    = "deadman"
)

// System is the agent/OS view.
type System struct {
	Versions      device.SystemVersions `json:"versions" cbor:"1,keyasint,omitempty"`
	UptimeSeconds int64                 `json:"uptimeSeconds" cbor:"2,keyasint,omitempty"`
	// AgentStartedAt is when this admrl-init process started; compare with
	// UptimeSeconds to spot an agent that restarted without a reboot.
	AgentStartedAt time.Time `json:"agentStartedAt,omitempty" cbor:"3,keyasint,omitempty"`
	// DiagnosticsMode is true when the workload is inhibited for servicing.
	DiagnosticsMode bool `json:"diagnosticsMode" cbor:"4,keyasint,omitempty"`
	// PendingAction is the deferred lifecycle action ("reboot", "poweroff",
	// "restart_init", "") the agent intends to take.
	PendingAction string `json:"pendingAction,omitempty" cbor:"5,keyasint,omitempty"`
	// WatchdogLastActivityAgeMs is how long since the logger saw activity;
	// the hardware watchdog feeder stops when this goes stale.
	WatchdogLastActivityAgeMs int64 `json:"watchdogLastActivityAgeMs" cbor:"6,keyasint,omitempty"`
	// Hostname as the kernel reports it.
	Hostname string `json:"hostname,omitempty" cbor:"7,keyasint,omitempty"`
	// AppWritable reports the refcounted /app RW lock: holders > 0 means a
	// writer is active. LastRemountError is the most recent remount failure.
	AppWriteHolders  int           `json:"appWriteHolders" cbor:"8,keyasint,omitempty"`
	LastRemountError string        `json:"lastRemountError,omitempty" cbor:"9,keyasint,omitempty"`
	MissingFirmware  []string      `json:"missingFirmware" cbor:"10,keyasint,omitempty"`
	ThermalZones     []ThermalZone `json:"thermalZones" cbor:"11,keyasint,omitempty"`
	PowerMode        string        `json:"powerMode,omitempty" cbor:"12,keyasint,omitempty"` // e.g. Jetson nvpmodel name
	// PowerModes lists the power profiles available on this board (nvpmodel
	// names); omitted when the board has none.
	PowerModes []string `json:"powerModes,omitempty" cbor:"13,keyasint,omitempty"`
	// Bluetooth is the current Bluetooth owner: "system" | "workload" | "off".
	Bluetooth string `json:"bluetooth,omitempty" cbor:"14,keyasint,omitempty"`
	// PowerModePending is the saved power mode that only takes effect on the
	// next boot (it differs from PowerMode); "" when none is waiting.
	PowerModePending string `json:"powerModePending,omitempty" cbor:"15,keyasint,omitempty"`
	// Header is the header functions that are on, in the form of
	// desired.SystemSpec.Header ("none" when all are off).
	Header string `json:"header,omitempty" cbor:"16,keyasint,omitempty"`
	// HeaderPending is the saved header setting that takes effect at the
	// next boot; "" when none is waiting.
	HeaderPending string `json:"headerPending,omitempty" cbor:"17,keyasint,omitempty"`
	// HeaderFunctions lists what this board and OS offer; nil when the board
	// or the OS has no header setting.
	HeaderFunctions []desired.HeaderFunction `json:"headerFunctions,omitempty" cbor:"18,keyasint,omitempty"`
}

// ThermalZone is one /sys/class/thermal zone.
type ThermalZone struct {
	Name    string  `json:"name" cbor:"1,keyasint,omitempty"`
	Celsius float64 `json:"celsius" cbor:"2,keyasint,omitempty"`
	Level   string  `json:"level" cbor:"3,keyasint,omitempty"` // ok | warn | error
}

// Boot is the A/B slot and bootloader view.
type Boot struct {
	ActiveSlot    string `json:"activeSlot,omitempty" cbor:"1,keyasint,omitempty"`
	NextSlot      string `json:"nextSlot,omitempty" cbor:"2,keyasint,omitempty"`
	KnownGoodSlot string `json:"knownGoodSlot,omitempty" cbor:"3,keyasint,omitempty"`
	// SlotTries is the bootloader's remaining/used try counter for the next
	// slot, as the bootloader stores it.
	SlotTries int `json:"slotTries" cbor:"4,keyasint,omitempty"`
	// PendingTrial is set while an update is armed but not yet confirmed good.
	PendingTrial *Trial `json:"pendingTrial,omitempty" cbor:"5,keyasint,omitempty"`
	// FailedUpdates is the on-device blacklist of versions that rolled back.
	FailedUpdates []FailedUpdate `json:"failedUpdates" cbor:"6,keyasint,omitempty"`
	// Kexec is non-nil when this boot was a kexec hop rather than a cold boot.
	Kexec *Kexec `json:"kexec,omitempty" cbor:"7,keyasint,omitempty"`
	// Bootloader profile detected at runtime.
	Bootloader *Bootloader             `json:"bootloader,omitempty" cbor:"8,keyasint,omitempty"`
	SecureBoot *device.SecureBootState `json:"secureBoot,omitempty" cbor:"9,keyasint,omitempty"`
	// BootedAt is the kernel boot time (CLOCK_REALTIME at boot).
	BootedAt time.Time `json:"bootedAt,omitempty" cbor:"10,keyasint,omitempty"`
	// LastSlotRepair reports the most recent RepairSlotFromActive outcome.
	LastSlotRepair *SlotRepair `json:"lastSlotRepair,omitempty" cbor:"11,keyasint,omitempty"`
	// Cmdline is the kernel command line (support scope).
	Cmdline string `json:"cmdline,omitempty" cbor:"12,keyasint,omitempty"`
	// Rollback reports what each component can be manually rolled back to.
	// Nil on agents that predate manual rollback.
	Rollback *RollbackTargets `json:"rollback,omitempty" cbor:"13,keyasint,omitempty"`
	// Firmware is the UEFI/Tegra boot-firmware view. Nil on agents that
	// predate it and on devices that did not boot through UEFI.
	Firmware *Firmware `json:"firmware,omitempty" cbor:"14,keyasint,omitempty"`
	// RollbackHistory lists the last rollbacks (manual, trial, auto), newest
	// first, at most 10. Derived from the persistent boot-reason journal.
	RollbackHistory []RollbackEvent `json:"rollbackHistory,omitempty" cbor:"15,keyasint,omitempty"`
}

// Firmware is the platform boot-firmware view (UEFI ESRT, Tegra QSPI boot
// chain, UEFI capsule updates). Every field is best-effort: an absent value
// means unknown, never a failure, and pointers distinguish 0 from unknown.
type Firmware struct {
	// Platform is "tegra" when the NVIDIA boot-chain variables or a tegra
	// compatible are present; empty for generic UEFI.
	Platform string `json:"platform,omitempty" cbor:"1,keyasint,omitempty"`
	// ESRT lists the firmware resources the UEFI System Resource Table exposes.
	ESRT []ESRTEntry `json:"esrt,omitempty" cbor:"2,keyasint,omitempty"`
	// BootChain is the Tegra QSPI boot-chain selection (NVIDIA vendor GUID).
	BootChain *BootChain `json:"bootChain,omitempty" cbor:"3,keyasint,omitempty"`
	// CapsuleOnDisk reports OsIndicationsSupported' file-capsule-delivery bit.
	CapsuleOnDisk *bool `json:"capsuleOnDisk,omitempty" cbor:"4,keyasint,omitempty"`
	// LastCapsule is the firmware's own result for the last processed capsule.
	LastCapsule *CapsuleResult `json:"lastCapsule,omitempty" cbor:"5,keyasint,omitempty"`
	// L4TRelease is the Jetson Linux release from /etc/nv_tegra_release, e.g. 39.2.1.
	L4TRelease string `json:"l4tRelease,omitempty" cbor:"6,keyasint,omitempty"`
	// UEFIVersion is the firmware version string (DMI bios_version).
	UEFIVersion string `json:"uefiVersion,omitempty" cbor:"7,keyasint,omitempty"`
	// PendingCapsule is a staged capsule awaiting the next boot.
	PendingCapsule *CapsulePending `json:"pendingCapsule,omitempty" cbor:"8,keyasint,omitempty"`
	// LastUpdate is the post-boot verification of the last staged capsule.
	LastUpdate *CapsuleUpdate `json:"lastUpdate,omitempty" cbor:"9,keyasint,omitempty"`
}

// ESRTEntry is one /sys/firmware/efi/esrt/entries/entryN.
type ESRTEntry struct {
	FWClass            string `json:"fwClass" cbor:"1,keyasint,omitempty"`
	FWType             uint32 `json:"fwType" cbor:"2,keyasint,omitempty"`
	FWVersion          uint32 `json:"fwVersion" cbor:"3,keyasint,omitempty"`
	LowestSupported    uint32 `json:"lowestSupported" cbor:"4,keyasint,omitempty"`
	CapsuleFlags       uint32 `json:"capsuleFlags" cbor:"5,keyasint,omitempty"`
	LastAttemptVersion uint32 `json:"lastAttemptVersion" cbor:"6,keyasint,omitempty"`
	// LastAttemptStatus is the ESRT status; 0 is success.
	LastAttemptStatus uint32 `json:"lastAttemptStatus" cbor:"7,keyasint,omitempty"`
}

// BootChain is the NVIDIA BootChainFw* variable set. Nil members are absent.
type BootChain struct {
	Current *uint32 `json:"current,omitempty" cbor:"1,keyasint,omitempty"`
	Next    *uint32 `json:"next,omitempty" cbor:"2,keyasint,omitempty"`
	Status  *uint32 `json:"status,omitempty" cbor:"3,keyasint,omitempty"`
}

// CapsuleResult is an EFI_CAPSULE_RESULT_VARIABLE (CapsuleLast -> Capsule####).
type CapsuleResult struct {
	Variable    string    `json:"variable,omitempty" cbor:"1,keyasint,omitempty"`
	CapsuleGUID string    `json:"capsuleGuid,omitempty" cbor:"2,keyasint,omitempty"`
	ProcessedAt time.Time `json:"processedAt,omitempty" cbor:"3,keyasint,omitempty"`
	// Status is the EFI_STATUS as 0x-prefixed hex; 0x0 is success. A string
	// because error codes set bit 63, which BSON cannot store as an integer.
	Status string `json:"status" cbor:"4,keyasint,omitempty"`
}

// CapsulePending is a capsule staged on the ESP and not yet verified.
type CapsulePending struct {
	Name          string    `json:"name,omitempty" cbor:"1,keyasint,omitempty"`
	SHA256        string    `json:"sha256,omitempty" cbor:"2,keyasint,omitempty"`
	FWClass       string    `json:"fwClass,omitempty" cbor:"3,keyasint,omitempty"`
	ExpectVersion uint32    `json:"expectVersion" cbor:"4,keyasint,omitempty"`
	ChainBefore   *uint32   `json:"chainBefore,omitempty" cbor:"5,keyasint,omitempty"`
	StagedAt      time.Time `json:"stagedAt,omitempty" cbor:"6,keyasint,omitempty"`
}

// CapsuleUpdate is the verified outcome of a staged capsule.
type CapsuleUpdate struct {
	SHA256        string  `json:"sha256,omitempty" cbor:"1,keyasint,omitempty"`
	ExpectVersion uint32  `json:"expectVersion" cbor:"2,keyasint,omitempty"`
	ChainBefore   *uint32 `json:"chainBefore,omitempty" cbor:"3,keyasint,omitempty"`
	ChainAfter    *uint32 `json:"chainAfter,omitempty" cbor:"4,keyasint,omitempty"`
	// Result is success | failed.
	Result     string    `json:"result" cbor:"5,keyasint,omitempty"`
	Detail     string    `json:"detail,omitempty" cbor:"6,keyasint,omitempty"`
	VerifiedAt time.Time `json:"verifiedAt,omitempty" cbor:"7,keyasint,omitempty"`
}

// RollbackTargets is the manual rollback availability per component.
type RollbackTargets struct {
	Rootfs  *RollbackTarget `json:"rootfs,omitempty" cbor:"1,keyasint,omitempty"`
	Initram *RollbackTarget `json:"initram,omitempty" cbor:"2,keyasint,omitempty"`
}

// RollbackTarget is one component's manual rollback option. Available is a
// cheap pre-check; the device re-verifies the target before switching.
type RollbackTarget struct {
	Available   bool   `json:"available"`
	FromVersion string `json:"fromVersion,omitempty"`
	ToVersion   string `json:"toVersion,omitempty"`
	// Slot is the A/B slot holding ToVersion (rootfs only).
	Slot string `json:"slot,omitempty"`
	// Reason is a device.RollbackReason* code when Available is false.
	Reason string `json:"reason,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// Trial is an armed, unconfirmed A/B update.
type Trial struct {
	Component string    `json:"component" cbor:"1,keyasint,omitempty"`
	Version   string    `json:"version" cbor:"2,keyasint,omitempty"`
	ArmedAt   time.Time `json:"armedAt,omitempty" cbor:"3,keyasint,omitempty"`
	Slot      string    `json:"slot,omitempty" cbor:"4,keyasint,omitempty"`
}

// FailedUpdate is one blacklist entry.
type FailedUpdate struct {
	Component string    `json:"component" cbor:"1,keyasint,omitempty"`
	Version   string    `json:"version" cbor:"2,keyasint,omitempty"`
	FailedAt  time.Time `json:"failedAt,omitempty" cbor:"3,keyasint,omitempty"`
	Reason    string    `json:"reason,omitempty" cbor:"4,keyasint,omitempty"`
}

// Kexec describes a kexec hop.
type Kexec struct {
	Hop int `json:"hop" cbor:"1,keyasint,omitempty"`
}

// Bootloader is the detected boot profile.
type Bootloader struct {
	Kind   string `json:"kind" cbor:"1,keyasint,omitempty"` // grub | uboot | ...
	Arch   string `json:"arch,omitempty" cbor:"2,keyasint,omitempty"`
	Layout string `json:"layout,omitempty" cbor:"3,keyasint,omitempty"`
}

// SlotRepair is the outcome of the offline-slot self-heal.
type SlotRepair struct {
	At       time.Time `json:"at" cbor:"1,keyasint,omitempty"`
	Slot     string    `json:"slot,omitempty" cbor:"2,keyasint,omitempty"`
	Result   string    `json:"result" cbor:"3,keyasint,omitempty"` // repaired | clean | failed | skipped
	Detail   string    `json:"detail,omitempty" cbor:"4,keyasint,omitempty"`
	Duration int64     `json:"durationMs" cbor:"5,keyasint,omitempty"`
}

// Transport is the device-to-cloud link.
type Transport struct {
	// Kind is the NATS transport in use: tcp | kcp | wss.
	Kind string `json:"kind" cbor:"1,keyasint,omitempty"`
	// Endpoint is the host:port in use (support scope: redacted for customers).
	Endpoint string `json:"endpoint,omitempty" cbor:"2,keyasint,omitempty"`
	// Instability is the agent's running instability counter.
	Instability int `json:"instability" cbor:"3,keyasint,omitempty"`
	// Reconnects since the agent started.
	Reconnects int `json:"reconnects" cbor:"4,keyasint,omitempty"`
	// LatencyMs is the latest request/reply RTT to backend.api.status.
	LatencyMs int `json:"latencyMs" cbor:"5,keyasint,omitempty"`
	// LastBackendContact is the last successful backend round-trip.
	LastBackendContact time.Time `json:"lastBackendContact,omitempty" cbor:"6,keyasint,omitempty"`
	// ConnectedAt is when the current connection came up.
	ConnectedAt time.Time `json:"connectedAt,omitempty" cbor:"7,keyasint,omitempty"`
	// BreakGlass is true while the periodic break-glass reconnect is active.
	BreakGlass bool `json:"breakGlass" cbor:"8,keyasint,omitempty"`
	// JetStreamConnected reports whether telemetry publishing is live.
	JetStreamConnected bool `json:"jetStreamConnected" cbor:"9,keyasint,omitempty"`
	// Proxy is the HTTP(S) proxy in effect, if any (support scope).
	Proxy string `json:"proxy,omitempty" cbor:"10,keyasint,omitempty"`
	// Role is the NATS account role the credentials carry (legacy | strict).
	Role string `json:"role,omitempty" cbor:"11,keyasint,omitempty"`
}

// Time is clock health.
type Time struct {
	SystemUTC time.Time `json:"systemUtc" cbor:"1,keyasint,omitempty"`
	// Synced is chronyd's view of whether the clock is disciplined.
	Synced bool `json:"synced" cbor:"2,keyasint,omitempty"`
	// OffsetMs is chrony tracking "Last offset" in milliseconds.
	OffsetMs float64 `json:"offsetMs" cbor:"3,keyasint,omitempty"`
	// RTCDriftMs is hardware clock minus system clock.
	RTCDriftMs int64 `json:"rtcDriftMs" cbor:"4,keyasint,omitempty"`
	// RTCPresent is false when no /dev/rtc exists.
	RTCPresent bool `json:"rtcPresent" cbor:"5,keyasint,omitempty"`
	// Stratum and Source as chrony reports (support scope for Source).
	Stratum int    `json:"stratum" cbor:"6,keyasint,omitempty"`
	Source  string `json:"source,omitempty" cbor:"7,keyasint,omitempty"`
	// AuthSkewBudgetMs is the maximum drift the NATS auth path tolerates.
	AuthSkewBudgetMs int64 `json:"authSkewBudgetMs" cbor:"8,keyasint,omitempty"`
}

// Filesystem is one mounted filesystem.
type Filesystem struct {
	Mount      string `json:"mount" cbor:"1,keyasint,omitempty"`
	Device     string `json:"device,omitempty" cbor:"2,keyasint,omitempty"`
	FSType     string `json:"fsType,omitempty" cbor:"3,keyasint,omitempty"`
	TotalBytes int64  `json:"totalBytes" cbor:"4,keyasint,omitempty"`
	UsedBytes  int64  `json:"usedBytes" cbor:"5,keyasint,omitempty"`
	ReadOnly   bool   `json:"readOnly" cbor:"6,keyasint,omitempty"`
	// Level is the device's own verdict against its thresholds: ok | warn | error.
	Level string `json:"level" cbor:"7,keyasint,omitempty"`
	// Expected is the mount mode the agent wants (ro | rw); a mismatch with
	// ReadOnly is a fault.
	Expected string `json:"expected,omitempty" cbor:"8,keyasint,omitempty"`
}

// WorkloadRuntime is container-runtime detail beyond ContainerStatus.
type WorkloadRuntime struct {
	ContainerID  string `json:"containerId,omitempty" cbor:"1,keyasint,omitempty"`
	PID          int    `json:"pid" cbor:"2,keyasint,omitempty"`
	ExitCode     *int   `json:"exitCode,omitempty" cbor:"3,keyasint,omitempty"`
	OOMKilled    bool   `json:"oomKilled" cbor:"4,keyasint,omitempty"`
	OOMEvents    int64  `json:"oomEvents" cbor:"5,keyasint,omitempty"`
	FailureCount int    `json:"failureCount" cbor:"6,keyasint,omitempty"`
	// ImageDigest is the resolved digest of the image in use.
	ImageDigest string `json:"imageDigest,omitempty" cbor:"7,keyasint,omitempty"`
	// LastExitAt is when the container last exited.
	LastExitAt time.Time `json:"lastExitAt,omitempty" cbor:"8,keyasint,omitempty"`
	// CrunState is the raw runtime state string (created|running|stopped).
	CrunState string `json:"crunState,omitempty" cbor:"9,keyasint,omitempty"`
	// AssignedConfigApplied is false when the config the backend assigned is
	// not the one running (pending, staged, rolled back).
	AssignedConfigApplied bool `json:"assignedConfigApplied" cbor:"10,keyasint,omitempty"`
	// CNIHealthy reports the workload bridge health check.
	CNIHealthy *bool `json:"cniHealthy,omitempty" cbor:"11,keyasint,omitempty"`
	// HeldBy names what is holding the assigned configuration back: "dev"
	// while a developer session is active, empty otherwise.
	HeldBy string `json:"heldBy,omitempty" cbor:"12,keyasint,omitempty"`
	// ParkedVersion is the version of the configuration parked behind the
	// hold, 0 when none is parked.
	ParkedVersion int `json:"parkedVersion,omitempty" cbor:"13,keyasint,omitempty"`
	// Services is the per-service runtime detail of a multi-service set, in
	// dependency order. The singular fields above describe the first service
	// for readers that predate Services. Nil on single-service agents.
	Services []ServiceRuntime `json:"services,omitempty" cbor:"14,keyasint,omitempty"`
}

// ServiceRuntime is container-runtime detail for one service of a set.
type ServiceRuntime struct {
	Name         string `json:"name" cbor:"1,keyasint,omitempty"`
	ContainerID  string `json:"containerId,omitempty" cbor:"2,keyasint,omitempty"`
	PID          int    `json:"pid" cbor:"3,keyasint,omitempty"`
	ExitCode     *int   `json:"exitCode,omitempty" cbor:"4,keyasint,omitempty"`
	OOMKilled    bool   `json:"oomKilled" cbor:"5,keyasint,omitempty"`
	ImageDigest  string `json:"imageDigest,omitempty" cbor:"6,keyasint,omitempty"`
	CrunState    string `json:"crunState,omitempty" cbor:"7,keyasint,omitempty"` // created|running|stopped
	FailureCount int    `json:"failureCount" cbor:"8,keyasint,omitempty"`
	// IP is the service's address on the set network; empty in host mode.
	IP string `json:"ip,omitempty" cbor:"9,keyasint,omitempty"`
}

// DevSession describes the developer session that currently holds the device.
type DevSession struct {
	ID      string    `json:"id" cbor:"0,keyasint,omitempty"`
	User    string    `json:"user" cbor:"1,keyasint,omitempty"`
	Since   time.Time `json:"since" cbor:"2,keyasint,omitempty"`
	Expires time.Time `json:"expires" cbor:"3,keyasint,omitempty"`
	// Mounts are the container destinations only.
	Mounts []string `json:"mounts" cbor:"4,keyasint,omitempty"`
	// Image is the session image override, empty when the configuration's
	// image is kept.
	Image string `json:"image,omitempty" cbor:"5,keyasint,omitempty"`
	// Service is the service of a multi-service set the session works on;
	// empty for a single-service workload. The other services keep running.
	Service string `json:"service,omitempty" cbor:"6,keyasint,omitempty"`
}

// LocalOverride describes a device-side override merged over the backend
// bundle. Content is a summary with secrets redacted (wifi PSKs appear as
// "set"); the backend adopts it into spec by reading Network.
type LocalOverride struct {
	Source   string    `json:"source" cbor:"1,keyasint,omitempty"` // tui | ble | console | file
	Revision string    `json:"revision" cbor:"2,keyasint,omitempty"`
	EditedAt time.Time `json:"editedAt" cbor:"3,keyasint,omitempty"`
	// Paths are JSON-pointer-style paths that the override sets, e.g.
	// "network.wifi.ssid", "system.diagnosticsMode".
	Paths []string `json:"paths" cbor:"4,keyasint,omitempty"`
	// Network is the overriding network configuration with credentials
	// redacted. Nil when no network path is overridden.
	Network *network.NetworkConfiguration `json:"network,omitempty" cbor:"5,keyasint,omitempty"`
	// System holds the non-network overridden values.
	DiagnosticsMode *bool  `json:"diagnosticsMode,omitempty" cbor:"6,keyasint,omitempty"`
	Hostname        string `json:"hostname,omitempty" cbor:"8,keyasint,omitempty"`
	// Reason as typed by the person on site, if any.
	Reason string `json:"reason,omitempty" cbor:"9,keyasint,omitempty"`
}

// Condition types and statuses follow Kubernetes conventions.
const (
	ConditionTrue    = "True"
	ConditionFalse   = "False"
	ConditionUnknown = "Unknown"

	// Device-reported.
	ConditionConverged = "Converged" // applied bundle == last accepted bundle
	// ConditionControlTLSUnverified is True while the device's connection to
	// the control plane is not TLS-verified (ignore_tls with a certificate
	// that does not chain to the pinned roots), or while it refused or kept
	// back data for that reason. Reasons: VerificationSkipped,
	// VerificationRefused, AccessKeysKept. Absent otherwise.
	ConditionControlTLSUnverified = "ControlTLSUnverified"
	ConditionWorkloadReady        = "WorkloadReady" // container RUNNING and not crashing
	ConditionStorageOK            = "StorageOK"     // every Filesystem Level == ok and mount modes as expected
	ConditionTimeSynced           = "TimeSynced"
	ConditionUpdateTrial          = "UpdateTrial"  // True while a trial is pending
	ConditionDegradedLink         = "DegradedLink" // True while on wss fallback or instability > 0
	ConditionDiagnostics          = "DiagnosticsMode"
	ConditionLocalOverride        = "LocalOverride"   // True while a LocalOverride is in effect
	ConditionDevSession           = "DevSession"      // True while a developer session holds the device
	ConditionUpdateHold           = "UpdateHold"      // True while a service holds updates; Message is "<service>: <reason>"
	ConditionServicesHealthy      = "ServicesHealthy" // no supervised service is flapping, unstable, restarting or unsupervised
	ConditionIntegrityOK          = "IntegrityOK"     // last scrub of every target passed (Unknown before the first pass)
	ConditionCertsValid           = "CertsValid"      // no reported certificate is expired or about to expire

	// Backend-added.
	ConditionOnline = "Online"
)

// Condition is one verdict.
type Condition struct {
	Type           string    `json:"type" cbor:"1,keyasint,omitempty"`
	Status         string    `json:"status" cbor:"2,keyasint,omitempty"`
	Reason         string    `json:"reason,omitempty" cbor:"3,keyasint,omitempty"`
	Message        string    `json:"message,omitempty" cbor:"4,keyasint,omitempty"`
	LastTransition time.Time `json:"lastTransition,omitempty" cbor:"5,keyasint,omitempty"`
}

// BootReason kinds. The journal records why the previous boot ended.
const (
	BootReasonWatchdogNoBackend = "watchdog_no_backend" // 1h connectivity watchdog
	BootReasonDeadman           = "deadman"             // 3-day backend deadman
	BootReasonEmergency         = "emergency"           // EmergencyReboot (agent)
	BootReasonKernelFatal       = "kernel_fatal"        // fatal pattern on /dev/kmsg
	BootReasonRemoteReboot      = "remote_reboot"
	BootReasonRemoteShutdown    = "remote_shutdown"
	BootReasonUpdate            = "update" // final action of an A/B install
	BootReasonRestartInit       = "restart_init"
	BootReasonConsole           = "console"         // TUI / console shell / power key
	BootReasonFactoryReset      = "factory_reset"   // wipe or unpair
	BootReasonAgentFatal        = "agent_fatal"     // logger.Fatal crash dump
	BootReasonUnclean           = "unclean"         // nothing recorded: power loss or kernel panic
	BootReasonKexec             = "kexec"           // nothing recorded, but this kernel was started by kexec_file_load
	BootReasonRollback          = "rollback"        // slot rollback by the bootloader
	BootReasonManualRollback    = "manual_rollback" // operator-requested slot rollback
	BootReasonBootloaderHop     = "bootloader_hop"  // fleet bootloader setting: first boot through admiral-boot
)

// BootReason is one journal entry. It is written just before the action is
// taken and shipped on the next boot, so it survives the reboot.
// BootLastState is a bounded, best-effort sample, not an exact reset timestamp.
type BootLastState struct {
	At             time.Time          `json:"at" cbor:"1,keyasint,omitempty"`
	BootID         string             `json:"bootId" cbor:"2,keyasint,omitempty"`
	UptimeSeconds  int64              `json:"uptimeSeconds" cbor:"3,keyasint,omitempty"`
	MemAvailableKB int64              `json:"memAvailableKB,omitempty" cbor:"4,keyasint,omitempty"`
	Load           string             `json:"load,omitempty" cbor:"5,keyasint,omitempty"`
	PSI            map[string]float64 `json:"psiAvg10,omitempty" cbor:"6,keyasint,omitempty"`
	TopPID         string             `json:"topPid,omitempty" cbor:"7,keyasint,omitempty"`
	TopRSSKB       int64              `json:"topRssKB,omitempty" cbor:"8,keyasint,omitempty"`
}

type BootReason struct {
	// BootID remains the ended boot for backwards compatibility.
	PreviousBootID string         `json:"previousBootId,omitempty" cbor:"10,keyasint,omitempty"`
	CurrentBootID  string         `json:"currentBootId,omitempty" cbor:"11,keyasint,omitempty"`
	DetectedAt     time.Time      `json:"detectedAt,omitempty" cbor:"12,keyasint,omitempty"`
	TimeSource     string         `json:"timeSource,omitempty" cbor:"13,keyasint,omitempty"`
	LastState      *BootLastState `json:"lastState,omitempty" cbor:"14,keyasint,omitempty"`
	ResetEvidence  string         `json:"resetEvidence,omitempty" cbor:"15,keyasint,omitempty"`
	At             time.Time      `json:"at" cbor:"1,keyasint,omitempty"`
	Kind           string         `json:"kind" cbor:"2,keyasint,omitempty"`
	Detail         string         `json:"detail,omitempty" cbor:"3,keyasint,omitempty"`
	// Action is what the agent did: reboot | poweroff | restart_init | kexec.
	Action string `json:"action,omitempty" cbor:"4,keyasint,omitempty"`
	// Uptime of the boot that ended, in seconds.
	UptimeSeconds int64 `json:"uptimeSeconds" cbor:"5,keyasint,omitempty"`
	// BootID of the boot that ended.
	BootID string `json:"bootId,omitempty" cbor:"6,keyasint,omitempty"`
	Slot   string `json:"slot,omitempty" cbor:"7,keyasint,omitempty"`
	// AgentVersion that recorded the entry.
	AgentVersion string `json:"agentVersion,omitempty" cbor:"8,keyasint,omitempty"`
	// Actor identifies who asked (support scope): user id for remote actions,
	// empty for autonomous ones.
	Actor string `json:"actor,omitempty" cbor:"9,keyasint,omitempty"`
}

// Heartbeat is the JSON body on edge.<id>.heartbeat. The first three keys are
// the legacy shape and must stay exactly as they are; the rest are additive.
type Heartbeat struct {
	Status    string    `json:"status"`
	LatencyMs int       `json:"latency_to_backend_ms"`
	Timestamp time.Time `json:"timestamp"`

	Transport     string `json:"transport,omitempty"` // tcp | kcp | wss
	BootID        string `json:"boot_id,omitempty"`
	AgentVersion  string `json:"agent_version,omitempty"`
	UptimeSeconds int64  `json:"uptime_s,omitempty"`
	// StateRevision is a hash of the last published DeviceState so the
	// backend can detect a missed state publish and request one.
	StateRevision string `json:"state_rev,omitempty"`
	// Protocol is the desired-state protocol the device speaks (0 legacy, 1).
	Protocol int `json:"protocol,omitempty"`
	// HeartbeatSeconds is the check-in interval the device is using. The
	// backend marks the device offline after desired.PresenceWindowFor(it).
	// Zero (older agents) means the 60s default.
	HeartbeatSeconds int `json:"heartbeat_s,omitempty"`
	// DesiredRevision is the desired.Bundle Revision the device has applied,
	// so the backend can see drift without a pull and nudge only devices
	// that are behind.
	DesiredRevision string `json:"desired_rev,omitempty"`
	// NextCheckInSeconds is the longest this device may go without a heartbeat
	// while healthy: a device that loses its uplink by design (phone relay out
	// of range, scheduled Wi-Fi window over) is back within this. The backend
	// shows it asleep, not offline, until then. Zero (every always-connected
	// agent) means no promise.
	NextCheckInSeconds int `json:"next_checkin_s,omitempty"`
	// Link is the uplink carrying this session: "wifi", "ethernet",
	// "cellular" or "ble-relay" (Noise tunnels through the owner's phone).
	// Empty: not reported.
	Link string `json:"link,omitempty"`
}
