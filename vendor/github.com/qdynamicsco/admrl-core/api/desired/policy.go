package desired

// Device policy: the operational knobs the agent used to hardcode (boot
// health, offline limits, heartbeat, telemetry cadence, maintenance
// schedules). It rides SystemSpec.Policy (cbor 7) in the desired bundle.
//
// Layering (backend): org < fleet < device, field by field, the most specific
// non-empty value wins (Resolve). Lists replace lower layers; the device then
// APPENDS its built-in fallbacks (NTP pools, the backend host, public DNS), so
// a customer list can add sources but never remove the built-ins.
//
// Every field is optional. Empty means "device default" (DefaultDevicePolicy).
// The backend rejects out-of-range values (Validate); the device clamps them
// anyway (Effective), because a bad value from any source must never be able
// to reboot-loop or strand a device that cannot reach the cloud to be fixed.

import (
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Duration is a human duration string: Go syntax ("90s", "15m", "1h30m")
// plus whole days and weeks ("3d", "2w"). Empty means unset.
type Duration string

// Std parses d. Empty returns (0, nil).
func (d Duration) Std() (time.Duration, error) {
	s := strings.TrimSpace(string(d))
	if s == "" {
		return 0, nil
	}
	if n := len(s); n >= 2 && (s[n-1] == 'd' || s[n-1] == 'w') {
		v, err := strconv.ParseFloat(s[:n-1], 64)
		if err != nil || v < 0 {
			return 0, fmt.Errorf("invalid duration %q", s)
		}
		unit := 24 * time.Hour
		if s[n-1] == 'w' {
			unit *= 7
		}
		return time.Duration(v * float64(unit)), nil
	}
	v, err := time.ParseDuration(s)
	if err != nil || v < 0 {
		return 0, fmt.Errorf("invalid duration %q", s)
	}
	return v, nil
}

// DurationOf renders v in the shortest exact unit (d, h, m, s).
func DurationOf(v time.Duration) Duration {
	switch {
	case v <= 0:
		return ""
	case v%(24*time.Hour) == 0:
		return Duration(strconv.FormatInt(int64(v/(24*time.Hour)), 10) + "d")
	case v%time.Hour == 0:
		return Duration(strconv.FormatInt(int64(v/time.Hour), 10) + "h")
	case v%time.Minute == 0:
		return Duration(strconv.FormatInt(int64(v/time.Minute), 10) + "m")
	default:
		return Duration(v.String())
	}
}

// DevicePolicy is SystemSpec.Policy.
type DevicePolicy struct {
	Health       *HealthPolicy       `json:"health,omitempty" yaml:"health,omitempty" cbor:"1,keyasint,omitempty"`
	Connectivity *ConnectivityPolicy `json:"connectivity,omitempty" yaml:"connectivity,omitempty" cbor:"2,keyasint,omitempty"`
	Telemetry    *TelemetryPolicy    `json:"telemetry,omitempty" yaml:"telemetry,omitempty" cbor:"3,keyasint,omitempty"`
	Maintenance  *MaintenancePolicy  `json:"maintenance,omitempty" yaml:"maintenance,omitempty" cbor:"4,keyasint,omitempty"`
	// RegistryProxy is how the device may use the backend's registry proxy
	// (HTTP-over-NATS, see api/imageproxy). Server-derived from the fleet's
	// billed image-proxy setting; not user-editable through the policy API.
	RegistryProxy *RegistryProxyPolicy `json:"registryProxy,omitempty" yaml:"registryProxy,omitempty" cbor:"5,keyasint,omitempty"`
	// EdgeWire: the device EdgeWire listener's admission limits.
	EdgeWire *EdgeWirePolicy `json:"edgewire,omitempty" yaml:"edgewire,omitempty" cbor:"6,keyasint,omitempty"`
	// Network holds transport security settings.
	Network *NetworkPolicy `json:"network,omitempty" yaml:"network,omitempty" cbor:"7,keyasint,omitempty"`
	// Identity holds the device identity key settings.
	Identity *IdentityPolicy `json:"identity,omitempty" yaml:"identity,omitempty" cbor:"8,keyasint,omitempty"`
	// Bootloader is which bootloader the device should run. Server-derived
	// from the fleet's bootloader setting; not user-editable through the
	// policy API. Sent only to agents with FeatureBootloaderPolicy.
	Bootloader *BootloaderPolicy `json:"bootloader,omitempty" yaml:"bootloader,omitempty" cbor:"9,keyasint,omitempty"`
}

// BootloaderPolicy.Kind values.
const (
	BootloaderGRUB        = "grub"
	BootloaderAdmiralBoot = "admiral-boot"
)

// BootloaderPolicy is which bootloader the device should run
// (specs/admiral-boot-wave5.md).
type BootloaderPolicy struct {
	// Kind: empty (default) changes nothing. BootloaderAdmiralBoot moves the
	// device to the admiral-boot loader, keeping GRUB as the firmware's
	// second boot entry. BootloaderGRUB moves a device that has not been
	// finalized back to GRUB.
	Kind string `json:"kind,omitempty" yaml:"kind,omitempty" cbor:"1,keyasint,omitempty"`
	// Finalize also makes the loader the removable-media boot file, which
	// removes the firmware's own fallback to GRUB. Only with
	// BootloaderAdmiralBoot.
	Finalize bool `json:"finalize,omitempty" yaml:"finalize,omitempty" cbor:"2,keyasint,omitempty"`
}

// valid reports whether b is a wire-valid section.
func (b *BootloaderPolicy) valid() bool {
	switch b.Kind {
	case "", BootloaderGRUB:
		return !b.Finalize
	case BootloaderAdmiralBoot:
		return true
	}
	return false
}

// IdentityRekeyMLDSA87 is the one valid IdentityPolicy.Rekey value
// (sigverify.AlgMLDSA87).
const IdentityRekeyMLDSA87 = "ML-DSA-87"

// IdentityPolicy holds the device identity key settings
// (specs/identity-rekey.md W2).
type IdentityPolicy struct {
	// Rekey asks the agent to replace its identity key with one of this
	// algorithm, once the backend lists it in identity_algs. Empty (default):
	// keep the key.
	Rekey string `json:"rekey,omitempty" yaml:"rekey,omitempty" cbor:"1,keyasint,omitempty"`
}

// NetworkPolicy holds transport security settings.
type NetworkPolicy struct {
	// IgnoreTLSProxyOnly narrows the operator's ignore_tls network setting to
	// the TLS handshake with the https proxy itself: every other host, the
	// control plane included, is verified as if ignore_tls were unset.
	// Default false: ignore_tls skips verification for every host, as before.
	IgnoreTLSProxyOnly *bool `json:"ignoreTLSProxyOnly,omitempty" yaml:"ignoreTLSProxyOnly,omitempty" cbor:"1,keyasint,omitempty"`
	// HubPQ selects the pinned hub certificate (specs/nats-hub-pq.md N-D4):
	// HubPQPrefer tries the pinned server name and falls back, HubPQRequire
	// does not fall back. Empty (default): the agent's compiled default.
	HubPQ string `json:"hubPQ,omitempty" yaml:"hubPQ,omitempty" cbor:"2,keyasint,omitempty"`
}

// NetworkPolicy.HubPQ values.
const (
	HubPQOff     = "off"
	HubPQPrefer  = "prefer"
	HubPQRequire = "require"
)

// HubPQServerName is the TLS server name under which the hub serves its
// ML-DSA-87 certificate. A label, not a DNS name: the agent dials the hub
// addresses it has and asks for this name.
const HubPQServerName = "hub.pq.admiral"

func validHubPQ(v string) bool {
	return v == "" || v == HubPQOff || v == HubPQPrefer || v == HubPQRequire
}

// EdgeWirePolicy: EdgeWire listener admission limits.
type EdgeWirePolicy struct {
	// MaxSessions is the total session budget, rescue slots included.
	MaxSessions *int `json:"maxSessions,omitempty" yaml:"maxSessions,omitempty" cbor:"1,keyasint,omitempty"`
	// RescueSlots are reserved for rescue sessions; must be below MaxSessions.
	RescueSlots *int `json:"rescueSlots,omitempty" yaml:"rescueSlots,omitempty" cbor:"2,keyasint,omitempty"`
	// MaxStdio caps concurrent stdio streams.
	MaxStdio *int `json:"maxStdio,omitempty" yaml:"maxStdio,omitempty" cbor:"3,keyasint,omitempty"`
	// AcceptTimeout: how long an incoming session may take to be admitted.
	AcceptTimeout Duration `json:"acceptTimeout,omitempty" yaml:"acceptTimeout,omitempty" cbor:"4,keyasint,omitempty"`
}

// RegistryProxyMode selects when the device pulls images through the backend.
type RegistryProxyMode string

const (
	RegistryProxyOff    RegistryProxyMode = "off"    // never use the proxy
	RegistryProxyAuto   RegistryProxyMode = "auto"   // direct first; proxy when the registry is unreachable or a download stalls
	RegistryProxyAlways RegistryProxyMode = "always" // proxy first; direct only if the proxy cannot serve
)

// Valid reports whether m is empty (device default) or a known mode.
func (m RegistryProxyMode) Valid() bool {
	switch m {
	case "", RegistryProxyOff, RegistryProxyAuto, RegistryProxyAlways:
		return true
	}
	return false
}

// RegistryProxyPolicy: registry proxy use. A nil section keeps the device's
// local default.
type RegistryProxyPolicy struct {
	Mode RegistryProxyMode `json:"mode,omitempty" yaml:"mode,omitempty" cbor:"1,keyasint,omitempty"`
}

// HealthPolicy: when the device decides it is unhealthy and restarts or
// rolls back.
type HealthPolicy struct {
	// BootConnectivityBudget: reboot if no backend connection within this long
	// of kernel boot. Reaching the backend also commits an OS A/B trial.
	BootConnectivityBudget Duration `json:"bootConnectivityBudget,omitempty" yaml:"bootConnectivityBudget,omitempty" cbor:"1,keyasint,omitempty"`
	// MaxOffline (deadman): reboot after losing the backend for this long.
	MaxOffline Duration `json:"maxOffline,omitempty" yaml:"maxOffline,omitempty" cbor:"2,keyasint,omitempty"`
	// WatchdogStall: stop feeding the hardware watchdog (board resets) when
	// the agent's own heartbeat has stalled this long.
	WatchdogStall Duration `json:"watchdogStall,omitempty" yaml:"watchdogStall,omitempty" cbor:"3,keyasint,omitempty"`
	// KernelFatalCount kernel oopses within KernelFatalWindow trigger an
	// emergency reboot.
	KernelFatalCount  *int     `json:"kernelFatalCount,omitempty" yaml:"kernelFatalCount,omitempty" cbor:"4,keyasint,omitempty"`
	KernelFatalWindow Duration `json:"kernelFatalWindow,omitempty" yaml:"kernelFatalWindow,omitempty" cbor:"5,keyasint,omitempty"`
	// OSTrialBoots: boots an OS update gets to reach the backend before the
	// bootloader falls back to the previous slot. Applied when the next trial
	// is armed.
	OSTrialBoots *int `json:"osTrialBoots,omitempty" yaml:"osTrialBoots,omitempty" cbor:"6,keyasint,omitempty"`
	// Workload rollback trial: a new configuration rolls back after
	// WorkloadTrialFailures crashes, or WorkloadTrialBoots reboots, before it
	// has run WorkloadTrialProbation without failing.
	WorkloadTrialFailures  *int     `json:"workloadTrialFailures,omitempty" yaml:"workloadTrialFailures,omitempty" cbor:"7,keyasint,omitempty"`
	WorkloadTrialProbation Duration `json:"workloadTrialProbation,omitempty" yaml:"workloadTrialProbation,omitempty" cbor:"8,keyasint,omitempty"`
	WorkloadTrialBoots     *int     `json:"workloadTrialBoots,omitempty" yaml:"workloadTrialBoots,omitempty" cbor:"9,keyasint,omitempty"`
	// CrashBackoffMax caps the delay between workload restarts. Workloads are
	// restarted forever; this only bounds how fast.
	CrashBackoffMax Duration `json:"crashBackoffMax,omitempty" yaml:"crashBackoffMax,omitempty" cbor:"10,keyasint,omitempty"`
}

// ConnectivityPolicy: check-in cadence, link self-healing and the network
// services the device relies on.
type ConnectivityPolicy struct {
	// HeartbeatInterval: how often the device checks in. The link probe runs
	// at half this interval. The backend marks the device offline after 2.5x.
	HeartbeatInterval Duration `json:"heartbeatInterval,omitempty" yaml:"heartbeatInterval,omitempty" cbor:"1,keyasint,omitempty"`
	// ProbeTimeout: how long one link probe waits for the backend.
	ProbeTimeout Duration `json:"probeTimeout,omitempty" yaml:"probeTimeout,omitempty" cbor:"2,keyasint,omitempty"`
	// HighLatency: a slower successful probe counts as a degraded link.
	HighLatency Duration `json:"highLatency,omitempty" yaml:"highLatency,omitempty" cbor:"3,keyasint,omitempty"`
	// BreakGlassAfter: reset all backoffs and reconnect from scratch every
	// this long while the backend is unreachable.
	BreakGlassAfter Duration `json:"breakGlassAfter,omitempty" yaml:"breakGlassAfter,omitempty" cbor:"4,keyasint,omitempty"`
	// RebuildAfter: after this long unreachable, discard and rebuild the
	// whole connection client (no reboot), at the next half-way point
	// between two break-glass resets.
	RebuildAfter Duration `json:"rebuildAfter,omitempty" yaml:"rebuildAfter,omitempty" cbor:"5,keyasint,omitempty"`
	// NTPServers are tried first; the built-in pools are always appended.
	NTPServers []string `json:"ntpServers,omitempty" yaml:"ntpServers,omitempty" cbor:"6,keyasint,omitempty"`
	// ProbeTargets (host:port) for "is the internet up"; the backend host
	// always comes first and public anycast targets are appended.
	ProbeTargets []string `json:"probeTargets,omitempty" yaml:"probeTargets,omitempty" cbor:"7,keyasint,omitempty"`
	// DNSServers (ip or ip:port) used when the system resolver fails; the
	// built-in public resolvers are appended.
	DNSServers []string `json:"dnsServers,omitempty" yaml:"dnsServers,omitempty" cbor:"8,keyasint,omitempty"`
}

// TelemetryPolicy: how often the device ships data.
type TelemetryPolicy struct {
	MetricsInterval      Duration `json:"metricsInterval,omitempty" yaml:"metricsInterval,omitempty" cbor:"1,keyasint,omitempty"`
	LogsInterval         Duration `json:"logsInterval,omitempty" yaml:"logsInterval,omitempty" cbor:"2,keyasint,omitempty"`
	EventsInterval       Duration `json:"eventsInterval,omitempty" yaml:"eventsInterval,omitempty" cbor:"3,keyasint,omitempty"`
	StateRecheckInterval Duration `json:"stateRecheckInterval,omitempty" yaml:"stateRecheckInterval,omitempty" cbor:"4,keyasint,omitempty"`
	// OfflineBufferFiles caps the on-disk backlog per stream while offline.
	OfflineBufferFiles *int `json:"offlineBufferFiles,omitempty" yaml:"offlineBufferFiles,omitempty" cbor:"5,keyasint,omitempty"`
	// MetricsAndLogs switches the metrics, logs and custom-metrics senders
	// (tier "telemetry"). Nil or true is on; only false turns them off.
	// Honoured only on a device without an organisation (standalone media,
	// see EffectiveOf); a claimed device always sends.
	MetricsAndLogs *bool `json:"metricsAndLogs,omitempty" yaml:"metricsAndLogs,omitempty" cbor:"6,keyasint,omitempty"`
	// Usage switches the events, specifications and state senders (tier
	// "usage"). Nil or true is on; same organisation rule as MetricsAndLogs.
	Usage *bool `json:"usage,omitempty" yaml:"usage,omitempty" cbor:"7,keyasint,omitempty"`
}

// MaintenancePolicy: background housekeeping schedules.
type MaintenancePolicy struct {
	// UpdateCheckInterval: fallback OS update poll when no window is set
	// (updates are normally pushed).
	UpdateCheckInterval     Duration         `json:"updateCheckInterval,omitempty" yaml:"updateCheckInterval,omitempty" cbor:"1,keyasint,omitempty"`
	IntegrityScrubInterval  Duration         `json:"integrityScrubInterval,omitempty" yaml:"integrityScrubInterval,omitempty" cbor:"2,keyasint,omitempty"`
	FilesystemScrubInterval Duration         `json:"filesystemScrubInterval,omitempty" yaml:"filesystemScrubInterval,omitempty" cbor:"3,keyasint,omitempty"`
	TrimInterval            Duration         `json:"trimInterval,omitempty" yaml:"trimInterval,omitempty" cbor:"4,keyasint,omitempty"`
	VolumeBackupInterval    Duration         `json:"volumeBackupInterval,omitempty" yaml:"volumeBackupInterval,omitempty" cbor:"5,keyasint,omitempty"`
	BackupRetention         *BackupRetention `json:"backupRetention,omitempty" yaml:"backupRetention,omitempty" cbor:"6,keyasint,omitempty"`
	// Update scheduler timers. A zero value is valid for the two that allow
	// it and is written "0s".
	//
	// UpdateInitialWait: how long after boot the scheduler waits for the
	// first configuration before polling for updates itself.
	UpdateInitialWait Duration `json:"updateInitialWait,omitempty" yaml:"updateInitialWait,omitempty" cbor:"7,keyasint,omitempty"`
	// UpdatePollBackoff: base delay between failed update polls.
	UpdatePollBackoff Duration `json:"updatePollBackoff,omitempty" yaml:"updatePollBackoff,omitempty" cbor:"8,keyasint,omitempty"`
	// UpdatePollDebounce: minimum gap between two update polls.
	UpdatePollDebounce Duration `json:"updatePollDebounce,omitempty" yaml:"updatePollDebounce,omitempty" cbor:"9,keyasint,omitempty"`
	// UpdateOpenJitter bounds the random delay after an update window opens.
	UpdateOpenJitter Duration `json:"updateOpenJitter,omitempty" yaml:"updateOpenJitter,omitempty" cbor:"10,keyasint,omitempty"`
}

// BackupRetention is a grandfather-father-son schedule for volume snapshots:
// one per RecentEvery for the last 24h, then one a day for Days, one a week
// for Weeks, one a month for Months. Older snapshots are pruned.
type BackupRetention struct {
	RecentEvery Duration `json:"recentEvery,omitempty" yaml:"recentEvery,omitempty" cbor:"1,keyasint,omitempty"`
	Days        *int     `json:"days,omitempty" yaml:"days,omitempty" cbor:"2,keyasint,omitempty"`
	Weeks       *int     `json:"weeks,omitempty" yaml:"weeks,omitempty" cbor:"3,keyasint,omitempty"`
	Months      *int     `json:"months,omitempty" yaml:"months,omitempty" cbor:"4,keyasint,omitempty"`
}

// DurationOfZero is DurationOf for fields whose minimum is 0: a zero value is
// written "0s" so it stays distinct from unset.
func DurationOfZero(v time.Duration) Duration {
	if v <= 0 {
		return "0s"
	}
	return DurationOf(v)
}

// ---- defaults and limits (single source for backend validation, device
// clamping and UI placeholders) ----

// DurationLimit is the default and the allowed range of one duration field.
type DurationLimit struct {
	Path     string        `json:"path"`
	Default  time.Duration `json:"-"`
	Min, Max time.Duration `json:"-"`
}

// IntLimit is the default and the allowed range of one integer field.
type IntLimit struct {
	Path              string `json:"path"`
	Default, Min, Max int
}

// Limits for every field, keyed by JSON path under "policy".
var (
	LimitBootConnectivityBudget = DurationLimit{"health.bootConnectivityBudget", time.Hour, 10 * time.Minute, 7 * 24 * time.Hour}
	LimitMaxOffline             = DurationLimit{"health.maxOffline", 3 * 24 * time.Hour, time.Hour, 30 * 24 * time.Hour}
	LimitWatchdogStall          = DurationLimit{"health.watchdogStall", 5 * time.Minute, 2 * time.Minute, 30 * time.Minute}
	LimitKernelFatalCount       = IntLimit{"health.kernelFatalCount", 3, 1, 50}
	LimitKernelFatalWindow      = DurationLimit{"health.kernelFatalWindow", 10 * time.Minute, time.Minute, 24 * time.Hour}
	LimitOSTrialBoots           = IntLimit{"health.osTrialBoots", 3, 1, 10}
	LimitWorkloadTrialFailures  = IntLimit{"health.workloadTrialFailures", 3, 1, 20}
	LimitWorkloadTrialProbation = DurationLimit{"health.workloadTrialProbation", 3 * time.Minute, 30 * time.Second, time.Hour}
	LimitWorkloadTrialBoots     = IntLimit{"health.workloadTrialBoots", 2, 1, 10}
	LimitCrashBackoffMax        = DurationLimit{"health.crashBackoffMax", 30 * time.Second, 2 * time.Second, 10 * time.Minute}

	LimitHeartbeatInterval = DurationLimit{"connectivity.heartbeatInterval", 60 * time.Second, 20 * time.Second, 5 * time.Minute}
	LimitProbeTimeout      = DurationLimit{"connectivity.probeTimeout", 15 * time.Second, 5 * time.Second, 60 * time.Second}
	LimitHighLatency       = DurationLimit{"connectivity.highLatency", 12 * time.Second, time.Second, 60 * time.Second}
	LimitBreakGlassAfter   = DurationLimit{"connectivity.breakGlassAfter", 15 * time.Minute, 5 * time.Minute, 6 * time.Hour}
	LimitRebuildAfter      = DurationLimit{"connectivity.rebuildAfter", 30 * time.Minute, 10 * time.Minute, 24 * time.Hour}

	LimitMetricsInterval      = DurationLimit{"telemetry.metricsInterval", 30 * time.Second, 10 * time.Second, 15 * time.Minute}
	LimitLogsInterval         = DurationLimit{"telemetry.logsInterval", 2 * time.Second, time.Second, time.Minute}
	LimitEventsInterval       = DurationLimit{"telemetry.eventsInterval", 2 * time.Second, time.Second, time.Minute}
	LimitStateRecheckInterval = DurationLimit{"telemetry.stateRecheckInterval", 30 * time.Second, 10 * time.Second, 10 * time.Minute}
	LimitOfflineBufferFiles   = IntLimit{"telemetry.offlineBufferFiles", 1000, 50, 10000}

	LimitUpdateCheckInterval     = DurationLimit{"maintenance.updateCheckInterval", 24 * time.Hour, time.Hour, 30 * 24 * time.Hour}
	LimitIntegrityScrubInterval  = DurationLimit{"maintenance.integrityScrubInterval", 24 * time.Hour, 6 * time.Hour, 30 * 24 * time.Hour}
	LimitFilesystemScrubInterval = DurationLimit{"maintenance.filesystemScrubInterval", 30 * 24 * time.Hour, 7 * 24 * time.Hour, 180 * 24 * time.Hour}
	LimitTrimInterval            = DurationLimit{"maintenance.trimInterval", 24 * time.Hour, 6 * time.Hour, 30 * 24 * time.Hour}
	LimitVolumeBackupInterval    = DurationLimit{"maintenance.volumeBackupInterval", time.Hour, 15 * time.Minute, 7 * 24 * time.Hour}
	LimitRetentionRecentEvery    = DurationLimit{"maintenance.backupRetention.recentEvery", 8 * time.Hour, time.Hour, 24 * time.Hour}
	LimitRetentionDays           = IntLimit{"maintenance.backupRetention.days", 7, 0, 90}
	LimitRetentionWeeks          = IntLimit{"maintenance.backupRetention.weeks", 4, 0, 52}
	LimitRetentionMonths         = IntLimit{"maintenance.backupRetention.months", 4, 0, 24}
	LimitUpdateInitialWait       = DurationLimit{"maintenance.updateInitialWait", 5 * time.Minute, 0, 30 * time.Minute}
	LimitUpdatePollBackoff       = DurationLimit{"maintenance.updatePollBackoff", 15 * time.Second, 5 * time.Second, 5 * time.Minute}
	LimitUpdatePollDebounce      = DurationLimit{"maintenance.updatePollDebounce", 5 * time.Minute, 30 * time.Second, time.Hour}
	LimitUpdateOpenJitter        = DurationLimit{"maintenance.updateOpenJitter", 30 * time.Minute, 0, 6 * time.Hour}

	LimitEdgeWireMaxSessions   = IntLimit{"edgewire.maxSessions", 16, 1, 64}
	LimitEdgeWireRescueSlots   = IntLimit{"edgewire.rescueSlots", 4, 1, 16}
	LimitEdgeWireMaxStdio      = IntLimit{"edgewire.maxStdio", 8, 1, 32}
	LimitEdgeWireAcceptTimeout = DurationLimit{"edgewire.acceptTimeout", 45 * time.Second, 10 * time.Second, 5 * time.Minute}
)

// List limits.
const (
	MaxNTPServers   = 8
	MaxProbeTargets = 8
	MaxDNSServers   = 4
)

// ---- validation ----

// PolicyIssue is one rejected field.
type PolicyIssue struct {
	Path    string `json:"path"`
	Message string `json:"message"`
}

func (i PolicyIssue) Error() string { return "policy." + i.Path + ": " + i.Message }

func checkDur(out *[]PolicyIssue, d Duration, l DurationLimit) {
	if d == "" {
		return
	}
	v, err := d.Std()
	if err != nil {
		*out = append(*out, PolicyIssue{l.Path, err.Error()})
		return
	}
	if v < l.Min || v > l.Max {
		*out = append(*out, PolicyIssue{l.Path, fmt.Sprintf("must be between %s and %s", DurationOfZero(l.Min), DurationOf(l.Max))})
	}
}

func checkInt(out *[]PolicyIssue, p *int, l IntLimit) {
	if p != nil && (*p < l.Min || *p > l.Max) {
		*out = append(*out, PolicyIssue{l.Path, fmt.Sprintf("must be between %d and %d", l.Min, l.Max)})
	}
}

var hostRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)

// ValidHost reports whether s is a DNS name or IP literal safe to template
// into config files (no spaces, quotes, newlines or options).
func ValidHost(s string) bool {
	if net.ParseIP(s) != nil {
		return true
	}
	return hostRe.MatchString(s)
}

// ValidHostPort reports whether s is host:port with a valid host and port.
func ValidHostPort(s string) bool {
	h, p, err := net.SplitHostPort(s)
	if err != nil || !ValidHost(h) {
		return false
	}
	n, err := strconv.Atoi(p)
	return err == nil && n > 0 && n < 65536
}

// ValidDNSServer accepts an IP or IP:port.
func ValidDNSServer(s string) bool {
	if net.ParseIP(s) != nil {
		return true
	}
	h, p, err := net.SplitHostPort(s)
	if err != nil || net.ParseIP(h) == nil {
		return false
	}
	n, err := strconv.Atoi(p)
	return err == nil && n > 0 && n < 65536
}

func checkList(out *[]PolicyIssue, path string, list []string, max int, ok func(string) bool) {
	if len(list) > max {
		*out = append(*out, PolicyIssue{path, fmt.Sprintf("at most %d entries", max)})
	}
	for i, s := range list {
		if !ok(s) {
			*out = append(*out, PolicyIssue{fmt.Sprintf("%s[%d]", path, i), fmt.Sprintf("invalid entry %q", s)})
		}
	}
}

// Validate returns every out-of-range or malformed field. Nil p is valid.
// Cross-field rules are checked on the layer as written; the device enforces
// them again on the resolved result.
func (p *DevicePolicy) Validate() []PolicyIssue {
	var out []PolicyIssue
	if p == nil {
		return nil
	}
	if h := p.Health; h != nil {
		checkDur(&out, h.BootConnectivityBudget, LimitBootConnectivityBudget)
		checkDur(&out, h.MaxOffline, LimitMaxOffline)
		checkDur(&out, h.WatchdogStall, LimitWatchdogStall)
		checkInt(&out, h.KernelFatalCount, LimitKernelFatalCount)
		checkDur(&out, h.KernelFatalWindow, LimitKernelFatalWindow)
		checkInt(&out, h.OSTrialBoots, LimitOSTrialBoots)
		checkInt(&out, h.WorkloadTrialFailures, LimitWorkloadTrialFailures)
		checkDur(&out, h.WorkloadTrialProbation, LimitWorkloadTrialProbation)
		checkInt(&out, h.WorkloadTrialBoots, LimitWorkloadTrialBoots)
		checkDur(&out, h.CrashBackoffMax, LimitCrashBackoffMax)
	}
	if c := p.Connectivity; c != nil {
		checkDur(&out, c.HeartbeatInterval, LimitHeartbeatInterval)
		checkDur(&out, c.ProbeTimeout, LimitProbeTimeout)
		checkDur(&out, c.HighLatency, LimitHighLatency)
		checkDur(&out, c.BreakGlassAfter, LimitBreakGlassAfter)
		checkDur(&out, c.RebuildAfter, LimitRebuildAfter)
		checkList(&out, "connectivity.ntpServers", c.NTPServers, MaxNTPServers, ValidHost)
		checkList(&out, "connectivity.probeTargets", c.ProbeTargets, MaxProbeTargets, ValidHostPort)
		checkList(&out, "connectivity.dnsServers", c.DNSServers, MaxDNSServers, ValidDNSServer)
	}
	if t := p.Telemetry; t != nil {
		checkDur(&out, t.MetricsInterval, LimitMetricsInterval)
		checkDur(&out, t.LogsInterval, LimitLogsInterval)
		checkDur(&out, t.EventsInterval, LimitEventsInterval)
		checkDur(&out, t.StateRecheckInterval, LimitStateRecheckInterval)
		checkInt(&out, t.OfflineBufferFiles, LimitOfflineBufferFiles)
	}
	if m := p.Maintenance; m != nil {
		checkDur(&out, m.UpdateCheckInterval, LimitUpdateCheckInterval)
		checkDur(&out, m.IntegrityScrubInterval, LimitIntegrityScrubInterval)
		checkDur(&out, m.FilesystemScrubInterval, LimitFilesystemScrubInterval)
		checkDur(&out, m.TrimInterval, LimitTrimInterval)
		checkDur(&out, m.VolumeBackupInterval, LimitVolumeBackupInterval)
		checkDur(&out, m.UpdateInitialWait, LimitUpdateInitialWait)
		checkDur(&out, m.UpdatePollBackoff, LimitUpdatePollBackoff)
		checkDur(&out, m.UpdatePollDebounce, LimitUpdatePollDebounce)
		checkDur(&out, m.UpdateOpenJitter, LimitUpdateOpenJitter)
		if r := m.BackupRetention; r != nil {
			checkDur(&out, r.RecentEvery, LimitRetentionRecentEvery)
			checkInt(&out, r.Days, LimitRetentionDays)
			checkInt(&out, r.Weeks, LimitRetentionWeeks)
			checkInt(&out, r.Months, LimitRetentionMonths)
		}
	}
	if w := p.EdgeWire; w != nil {
		checkInt(&out, w.MaxSessions, LimitEdgeWireMaxSessions)
		checkInt(&out, w.RescueSlots, LimitEdgeWireRescueSlots)
		checkInt(&out, w.MaxStdio, LimitEdgeWireMaxStdio)
		checkDur(&out, w.AcceptTimeout, LimitEdgeWireAcceptTimeout)
		if w.MaxSessions != nil && w.RescueSlots != nil && *w.RescueSlots >= *w.MaxSessions {
			out = append(out, PolicyIssue{LimitEdgeWireRescueSlots.Path, "must be less than maxSessions"})
		}
	}
	if r := p.RegistryProxy; r != nil && !r.Mode.Valid() {
		out = append(out, PolicyIssue{"registryProxy.mode", fmt.Sprintf("must be one of %q, %q, %q", RegistryProxyOff, RegistryProxyAuto, RegistryProxyAlways)})
	}
	if n := p.Network; n != nil && !validHubPQ(n.HubPQ) {
		out = append(out, PolicyIssue{"network.hubPQ", fmt.Sprintf("must be empty or one of %q, %q, %q", HubPQOff, HubPQPrefer, HubPQRequire)})
	}
	if i := p.Identity; i != nil && i.Rekey != "" && i.Rekey != IdentityRekeyMLDSA87 {
		out = append(out, PolicyIssue{"identity.rekey", fmt.Sprintf("must be empty or %q", IdentityRekeyMLDSA87)})
	}
	if b := p.Bootloader; b != nil && !b.valid() {
		out = append(out, PolicyIssue{"bootloader", fmt.Sprintf("kind must be empty, %q or %q; finalize only with %q", BootloaderGRUB, BootloaderAdmiralBoot, BootloaderAdmiralBoot)})
	}
	return out
}

// IsZero reports whether p sets nothing.
func (p *DevicePolicy) IsZero() bool {
	return p == nil || (p.Health == nil || *p.Health == HealthPolicy{}) &&
		(p.Connectivity == nil || p.Connectivity.isZero()) &&
		(p.Telemetry == nil || *p.Telemetry == TelemetryPolicy{}) &&
		(p.Maintenance == nil || p.Maintenance.isZero()) &&
		(p.RegistryProxy == nil || p.RegistryProxy.Mode == "") &&
		(p.EdgeWire == nil || *p.EdgeWire == EdgeWirePolicy{}) &&
		(p.Network == nil || p.Network.IgnoreTLSProxyOnly == nil && p.Network.HubPQ == "") &&
		(p.Identity == nil || p.Identity.Rekey == "") &&
		(p.Bootloader == nil || *p.Bootloader == BootloaderPolicy{})
}

func (c *ConnectivityPolicy) isZero() bool {
	return c.HeartbeatInterval == "" && c.ProbeTimeout == "" && c.HighLatency == "" &&
		c.BreakGlassAfter == "" && c.RebuildAfter == "" &&
		len(c.NTPServers) == 0 && len(c.ProbeTargets) == 0 && len(c.DNSServers) == 0
}

func (m *MaintenancePolicy) isZero() bool {
	return m.UpdateCheckInterval == "" && m.IntegrityScrubInterval == "" && m.FilesystemScrubInterval == "" &&
		m.TrimInterval == "" && m.VolumeBackupInterval == "" &&
		(m.BackupRetention == nil || *m.BackupRetention == BackupRetention{}) &&
		m.UpdateInitialWait == "" && m.UpdatePollBackoff == "" && m.UpdatePollDebounce == "" && m.UpdateOpenJitter == ""
}

// ---- layering ----

func pickD(dst *Duration, src Duration) {
	if src != "" {
		*dst = src
	}
}

func pickI(dst **int, src *int) {
	if src != nil {
		v := *src
		*dst = &v
	}
}

func pickB(dst **bool, src *bool) {
	if src != nil {
		v := *src
		*dst = &v
	}
}

func pickL(dst *[]string, src []string) {
	if len(src) > 0 {
		*dst = append([]string(nil), src...)
	}
}

// Resolve layers policies from least to most specific (org, fleet, device):
// for every field the last non-empty value wins. Nil layers are skipped. The
// result is a fresh value that shares nothing with the inputs, and is nil when
// no layer sets anything (so an unconfigured device renders no policy and its
// bundle revision does not change).
func Resolve(layers ...*DevicePolicy) *DevicePolicy {
	out := &DevicePolicy{Health: &HealthPolicy{}, Connectivity: &ConnectivityPolicy{}, Telemetry: &TelemetryPolicy{}, Maintenance: &MaintenancePolicy{BackupRetention: &BackupRetention{}}, RegistryProxy: &RegistryProxyPolicy{}, EdgeWire: &EdgeWirePolicy{}}
	for _, l := range layers {
		if l == nil {
			continue
		}
		if h := l.Health; h != nil {
			o := out.Health
			pickD(&o.BootConnectivityBudget, h.BootConnectivityBudget)
			pickD(&o.MaxOffline, h.MaxOffline)
			pickD(&o.WatchdogStall, h.WatchdogStall)
			pickI(&o.KernelFatalCount, h.KernelFatalCount)
			pickD(&o.KernelFatalWindow, h.KernelFatalWindow)
			pickI(&o.OSTrialBoots, h.OSTrialBoots)
			pickI(&o.WorkloadTrialFailures, h.WorkloadTrialFailures)
			pickD(&o.WorkloadTrialProbation, h.WorkloadTrialProbation)
			pickI(&o.WorkloadTrialBoots, h.WorkloadTrialBoots)
			pickD(&o.CrashBackoffMax, h.CrashBackoffMax)
		}
		if c := l.Connectivity; c != nil {
			o := out.Connectivity
			pickD(&o.HeartbeatInterval, c.HeartbeatInterval)
			pickD(&o.ProbeTimeout, c.ProbeTimeout)
			pickD(&o.HighLatency, c.HighLatency)
			pickD(&o.BreakGlassAfter, c.BreakGlassAfter)
			pickD(&o.RebuildAfter, c.RebuildAfter)
			pickL(&o.NTPServers, c.NTPServers)
			pickL(&o.ProbeTargets, c.ProbeTargets)
			pickL(&o.DNSServers, c.DNSServers)
		}
		if t := l.Telemetry; t != nil {
			o := out.Telemetry
			pickD(&o.MetricsInterval, t.MetricsInterval)
			pickD(&o.LogsInterval, t.LogsInterval)
			pickD(&o.EventsInterval, t.EventsInterval)
			pickD(&o.StateRecheckInterval, t.StateRecheckInterval)
			pickI(&o.OfflineBufferFiles, t.OfflineBufferFiles)
			pickB(&o.MetricsAndLogs, t.MetricsAndLogs)
			pickB(&o.Usage, t.Usage)
		}
		if m := l.Maintenance; m != nil {
			o := out.Maintenance
			pickD(&o.UpdateCheckInterval, m.UpdateCheckInterval)
			pickD(&o.IntegrityScrubInterval, m.IntegrityScrubInterval)
			pickD(&o.FilesystemScrubInterval, m.FilesystemScrubInterval)
			pickD(&o.TrimInterval, m.TrimInterval)
			pickD(&o.VolumeBackupInterval, m.VolumeBackupInterval)
			pickD(&o.UpdateInitialWait, m.UpdateInitialWait)
			pickD(&o.UpdatePollBackoff, m.UpdatePollBackoff)
			pickD(&o.UpdatePollDebounce, m.UpdatePollDebounce)
			pickD(&o.UpdateOpenJitter, m.UpdateOpenJitter)
			if r := m.BackupRetention; r != nil {
				pickD(&o.BackupRetention.RecentEvery, r.RecentEvery)
				pickI(&o.BackupRetention.Days, r.Days)
				pickI(&o.BackupRetention.Weeks, r.Weeks)
				pickI(&o.BackupRetention.Months, r.Months)
			}
		}
		if r := l.RegistryProxy; r != nil && r.Mode != "" {
			out.RegistryProxy.Mode = r.Mode
		}
		if w := l.EdgeWire; w != nil {
			o := out.EdgeWire
			pickI(&o.MaxSessions, w.MaxSessions)
			pickI(&o.RescueSlots, w.RescueSlots)
			pickI(&o.MaxStdio, w.MaxStdio)
			pickD(&o.AcceptTimeout, w.AcceptTimeout)
		}
		if n := l.Network; n != nil && (n.IgnoreTLSProxyOnly != nil || n.HubPQ != "") {
			if out.Network == nil {
				out.Network = &NetworkPolicy{}
			}
			if n.IgnoreTLSProxyOnly != nil {
				v := *n.IgnoreTLSProxyOnly
				out.Network.IgnoreTLSProxyOnly = &v
			}
			if n.HubPQ != "" {
				out.Network.HubPQ = n.HubPQ
			}
		}
		if i := l.Identity; i != nil && i.Rekey != "" {
			out.Identity = &IdentityPolicy{Rekey: i.Rekey}
		}
		if b := l.Bootloader; b != nil && b.Kind != "" {
			out.Bootloader = &BootloaderPolicy{Kind: b.Kind, Finalize: b.Finalize}
		}
	}
	// Drop empty blocks so the wire form only carries what was set.
	if *out.Health == (HealthPolicy{}) {
		out.Health = nil
	}
	if out.Connectivity.isZero() {
		out.Connectivity = nil
	}
	if *out.Telemetry == (TelemetryPolicy{}) {
		out.Telemetry = nil
	}
	if *out.Maintenance.BackupRetention == (BackupRetention{}) {
		out.Maintenance.BackupRetention = nil
	}
	if out.Maintenance.isZero() {
		out.Maintenance = nil
	}
	if out.RegistryProxy.Mode == "" {
		out.RegistryProxy = nil
	}
	if *out.EdgeWire == (EdgeWirePolicy{}) {
		out.EdgeWire = nil
	}
	if out.IsZero() {
		return nil
	}
	return out
}

// ---- effective values (device side, UI defaults) ----

// Effective is a fully resolved, clamped policy as typed values.
type Effective struct {
	BootConnectivityBudget, MaxOffline, WatchdogStall, KernelFatalWindow time.Duration
	KernelFatalCount, OSTrialBoots                                       int
	WorkloadTrialFailures, WorkloadTrialBoots                            int
	WorkloadTrialProbation, CrashBackoffMax                              time.Duration

	HeartbeatInterval, ProbeTick, ProbeTimeout, HighLatency time.Duration
	BreakGlassAfter, RebuildAfter                           time.Duration
	// Customer entries only (deduplicated); the device appends built-ins.
	NTPServers, ProbeTargets, DNSServers []string

	MetricsInterval, LogsInterval, EventsInterval, StateRecheckInterval time.Duration
	OfflineBufferFiles                                                  int
	// MetricsAndLogsOff / UsageOff: the telemetry tiers the policy asks to
	// stop. The agent applies them only while it has no organisation
	// (TelemetryTiers); a claimed device sends regardless.
	MetricsAndLogsOff, UsageOff bool

	UpdateCheckInterval, IntegrityScrubInterval, FilesystemScrubInterval time.Duration
	TrimInterval, VolumeBackupInterval, RetentionRecentEvery             time.Duration
	RetentionDays, RetentionWeeks, RetentionMonths                       int

	// Update scheduler timers.
	UpdateInitialWait, UpdatePollBackoff, UpdatePollDebounce, UpdateOpenJitter time.Duration

	// EdgeWire listener limits. EdgeWireRescueSlots < EdgeWireMaxSessions
	// (clamped to MaxSessions-1, at least 1).
	EdgeWireMaxSessions, EdgeWireRescueSlots, EdgeWireMaxStdio int
	EdgeWireAcceptTimeout                                      time.Duration

	// RegistryProxyMode is the registry proxy mode in force (auto when unset).
	RegistryProxyMode RegistryProxyMode

	// IgnoreTLSProxyOnly: see NetworkPolicy. False when unset.
	IgnoreTLSProxyOnly bool

	// HubPQ: see NetworkPolicy. Empty when unset or invalid.
	HubPQ string

	// IdentityRekey: see IdentityPolicy. Empty when unset or invalid.
	IdentityRekey string

	// Bootloader, BootloaderFinalize: see BootloaderPolicy. Empty and false
	// when unset or invalid.
	Bootloader         string
	BootloaderFinalize bool

	// Clamped lists the paths whose requested value was out of range or
	// malformed and was replaced (bad list entries are dropped).
	Clamped []string
}

func (e *Effective) dur(d Duration, l DurationLimit) time.Duration {
	if d == "" {
		return l.Default
	}
	v, err := d.Std()
	if err != nil {
		e.Clamped = append(e.Clamped, l.Path)
		return l.Default
	}
	if v < l.Min {
		e.Clamped = append(e.Clamped, l.Path)
		return l.Min
	}
	if v > l.Max {
		e.Clamped = append(e.Clamped, l.Path)
		return l.Max
	}
	return v
}

func (e *Effective) num(p *int, l IntLimit) int {
	if p == nil {
		return l.Default
	}
	if *p < l.Min {
		e.Clamped = append(e.Clamped, l.Path)
		return l.Min
	}
	if *p > l.Max {
		e.Clamped = append(e.Clamped, l.Path)
		return l.Max
	}
	return *p
}

func (e *Effective) list(path string, in []string, max int, ok func(string) bool) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		s = strings.TrimSpace(s)
		if !ok(s) {
			e.Clamped = append(e.Clamped, path)
			continue
		}
		if seen[strings.ToLower(s)] {
			continue
		}
		seen[strings.ToLower(s)] = true
		if len(out) == max {
			e.Clamped = append(e.Clamped, path)
			break
		}
		out = append(out, s)
	}
	return out
}

// EffectiveOf fills defaults, clamps every field into range and enforces the
// cross-field rules. Nil p yields pure defaults (today's hardcoded values).
//
// Cross-field rules:
//   - ProbeTick = HeartbeatInterval/2.
//   - ProbeTimeout < ProbeTick (capped at 3/4 of the tick).
//   - WatchdogStall >= 3 x ProbeTick: the probe tick is what marks the agent
//     alive, so a slow heartbeat must not trip the hardware watchdog.
//   - RebuildAfter >= BreakGlassAfter.
func EffectiveOf(p *DevicePolicy) Effective {
	var e Effective
	var h HealthPolicy
	var c ConnectivityPolicy
	var t TelemetryPolicy
	var m MaintenancePolicy
	var r BackupRetention
	var w EdgeWirePolicy
	var rp RegistryProxyPolicy
	if p != nil {
		if p.EdgeWire != nil {
			w = *p.EdgeWire
		}
		if p.RegistryProxy != nil {
			rp = *p.RegistryProxy
		}
		if p.Health != nil {
			h = *p.Health
		}
		if p.Connectivity != nil {
			c = *p.Connectivity
		}
		if p.Telemetry != nil {
			t = *p.Telemetry
		}
		if p.Maintenance != nil {
			m = *p.Maintenance
			if m.BackupRetention != nil {
				r = *m.BackupRetention
			}
		}
	}
	e.BootConnectivityBudget = e.dur(h.BootConnectivityBudget, LimitBootConnectivityBudget)
	e.MaxOffline = e.dur(h.MaxOffline, LimitMaxOffline)
	e.WatchdogStall = e.dur(h.WatchdogStall, LimitWatchdogStall)
	e.KernelFatalCount = e.num(h.KernelFatalCount, LimitKernelFatalCount)
	e.KernelFatalWindow = e.dur(h.KernelFatalWindow, LimitKernelFatalWindow)
	e.OSTrialBoots = e.num(h.OSTrialBoots, LimitOSTrialBoots)
	e.WorkloadTrialFailures = e.num(h.WorkloadTrialFailures, LimitWorkloadTrialFailures)
	e.WorkloadTrialProbation = e.dur(h.WorkloadTrialProbation, LimitWorkloadTrialProbation)
	e.WorkloadTrialBoots = e.num(h.WorkloadTrialBoots, LimitWorkloadTrialBoots)
	e.CrashBackoffMax = e.dur(h.CrashBackoffMax, LimitCrashBackoffMax)

	e.HeartbeatInterval = e.dur(c.HeartbeatInterval, LimitHeartbeatInterval)
	e.ProbeTick = e.HeartbeatInterval / 2
	e.ProbeTimeout = e.dur(c.ProbeTimeout, LimitProbeTimeout)
	if lim := e.ProbeTick * 3 / 4; e.ProbeTimeout > lim {
		e.ProbeTimeout = lim
		e.Clamped = append(e.Clamped, LimitProbeTimeout.Path)
	}
	e.HighLatency = e.dur(c.HighLatency, LimitHighLatency)
	e.BreakGlassAfter = e.dur(c.BreakGlassAfter, LimitBreakGlassAfter)
	e.RebuildAfter = e.dur(c.RebuildAfter, LimitRebuildAfter)
	if e.RebuildAfter < e.BreakGlassAfter {
		e.RebuildAfter = e.BreakGlassAfter
		e.Clamped = append(e.Clamped, LimitRebuildAfter.Path)
	}
	if min := 3 * e.ProbeTick; e.WatchdogStall < min {
		e.WatchdogStall = min
		e.Clamped = append(e.Clamped, LimitWatchdogStall.Path)
	}
	e.NTPServers = e.list("connectivity.ntpServers", c.NTPServers, MaxNTPServers, ValidHost)
	e.ProbeTargets = e.list("connectivity.probeTargets", c.ProbeTargets, MaxProbeTargets, ValidHostPort)
	e.DNSServers = e.list("connectivity.dnsServers", c.DNSServers, MaxDNSServers, ValidDNSServer)

	e.MetricsInterval = e.dur(t.MetricsInterval, LimitMetricsInterval)
	e.LogsInterval = e.dur(t.LogsInterval, LimitLogsInterval)
	e.EventsInterval = e.dur(t.EventsInterval, LimitEventsInterval)
	e.StateRecheckInterval = e.dur(t.StateRecheckInterval, LimitStateRecheckInterval)
	e.OfflineBufferFiles = e.num(t.OfflineBufferFiles, LimitOfflineBufferFiles)
	e.MetricsAndLogsOff = t.MetricsAndLogs != nil && !*t.MetricsAndLogs
	e.UsageOff = t.Usage != nil && !*t.Usage

	e.UpdateCheckInterval = e.dur(m.UpdateCheckInterval, LimitUpdateCheckInterval)
	e.IntegrityScrubInterval = e.dur(m.IntegrityScrubInterval, LimitIntegrityScrubInterval)
	e.FilesystemScrubInterval = e.dur(m.FilesystemScrubInterval, LimitFilesystemScrubInterval)
	e.TrimInterval = e.dur(m.TrimInterval, LimitTrimInterval)
	e.VolumeBackupInterval = e.dur(m.VolumeBackupInterval, LimitVolumeBackupInterval)
	e.RetentionRecentEvery = e.dur(r.RecentEvery, LimitRetentionRecentEvery)
	e.RetentionDays = e.num(r.Days, LimitRetentionDays)
	e.RetentionWeeks = e.num(r.Weeks, LimitRetentionWeeks)
	e.RetentionMonths = e.num(r.Months, LimitRetentionMonths)
	e.UpdateInitialWait = e.dur(m.UpdateInitialWait, LimitUpdateInitialWait)
	e.UpdatePollBackoff = e.dur(m.UpdatePollBackoff, LimitUpdatePollBackoff)
	e.UpdatePollDebounce = e.dur(m.UpdatePollDebounce, LimitUpdatePollDebounce)
	e.UpdateOpenJitter = e.dur(m.UpdateOpenJitter, LimitUpdateOpenJitter)

	e.IgnoreTLSProxyOnly = p != nil && p.Network != nil && p.Network.IgnoreTLSProxyOnly != nil && *p.Network.IgnoreTLSProxyOnly
	if p != nil && p.Network != nil && p.Network.HubPQ != "" {
		if validHubPQ(p.Network.HubPQ) {
			e.HubPQ = p.Network.HubPQ
		} else {
			e.Clamped = append(e.Clamped, "network.hubPQ")
		}
	}
	if p != nil && p.Identity != nil && p.Identity.Rekey != "" {
		if p.Identity.Rekey == IdentityRekeyMLDSA87 {
			e.IdentityRekey = p.Identity.Rekey
		} else {
			e.Clamped = append(e.Clamped, "identity.rekey")
		}
	}
	if p != nil && p.Bootloader != nil && *p.Bootloader != (BootloaderPolicy{}) {
		if p.Bootloader.valid() {
			e.Bootloader, e.BootloaderFinalize = p.Bootloader.Kind, p.Bootloader.Finalize
		} else {
			e.Clamped = append(e.Clamped, "bootloader")
		}
	}
	e.EdgeWireMaxSessions = e.num(w.MaxSessions, LimitEdgeWireMaxSessions)
	e.EdgeWireRescueSlots = e.num(w.RescueSlots, LimitEdgeWireRescueSlots)
	if e.EdgeWireRescueSlots >= e.EdgeWireMaxSessions {
		e.EdgeWireRescueSlots = max(e.EdgeWireMaxSessions-1, 1)
		e.Clamped = append(e.Clamped, LimitEdgeWireRescueSlots.Path)
	}
	e.EdgeWireMaxStdio = e.num(w.MaxStdio, LimitEdgeWireMaxStdio)
	e.EdgeWireAcceptTimeout = e.dur(w.AcceptTimeout, LimitEdgeWireAcceptTimeout)

	e.RegistryProxyMode = rp.Mode
	if e.RegistryProxyMode == "" {
		e.RegistryProxyMode = RegistryProxyAuto
	} else if !e.RegistryProxyMode.Valid() {
		e.RegistryProxyMode = RegistryProxyAuto
		e.Clamped = append(e.Clamped, "registryProxy.mode")
	}
	return e
}

// PresenceWindowFor is how long the backend waits after a check-in before it
// marks a device offline: 2.5 heartbeats (one missed beat plus jitter).
func PresenceWindowFor(heartbeat time.Duration) time.Duration {
	if heartbeat <= 0 {
		heartbeat = LimitHeartbeatInterval.Default
	}
	return heartbeat*2 + heartbeat/2
}

// Policy renders e back into a fully populated DevicePolicy (every field set),
// which is what the device reports as in force (state.DeviceState.Policy).
// Lists carry only the customer entries.
func (e Effective) Policy() *DevicePolicy {
	i := func(v int) *int { return &v }
	// Identity only when set, so the default policy encodes as before.
	var id *IdentityPolicy
	if e.IdentityRekey != "" {
		id = &IdentityPolicy{Rekey: e.IdentityRekey}
	}
	var bl *BootloaderPolicy
	if e.Bootloader != "" {
		bl = &BootloaderPolicy{Kind: e.Bootloader, Finalize: e.BootloaderFinalize}
	}
	return &DevicePolicy{
		Health: &HealthPolicy{
			BootConnectivityBudget: DurationOf(e.BootConnectivityBudget),
			MaxOffline:             DurationOf(e.MaxOffline),
			WatchdogStall:          DurationOf(e.WatchdogStall),
			KernelFatalCount:       i(e.KernelFatalCount),
			KernelFatalWindow:      DurationOf(e.KernelFatalWindow),
			OSTrialBoots:           i(e.OSTrialBoots),
			WorkloadTrialFailures:  i(e.WorkloadTrialFailures),
			WorkloadTrialProbation: DurationOf(e.WorkloadTrialProbation),
			WorkloadTrialBoots:     i(e.WorkloadTrialBoots),
			CrashBackoffMax:        DurationOf(e.CrashBackoffMax),
		},
		Connectivity: &ConnectivityPolicy{
			HeartbeatInterval: DurationOf(e.HeartbeatInterval),
			ProbeTimeout:      DurationOf(e.ProbeTimeout),
			HighLatency:       DurationOf(e.HighLatency),
			BreakGlassAfter:   DurationOf(e.BreakGlassAfter),
			RebuildAfter:      DurationOf(e.RebuildAfter),
			NTPServers:        e.NTPServers,
			ProbeTargets:      e.ProbeTargets,
			DNSServers:        e.DNSServers,
		},
		Telemetry: &TelemetryPolicy{
			MetricsInterval:      DurationOf(e.MetricsInterval),
			LogsInterval:         DurationOf(e.LogsInterval),
			EventsInterval:       DurationOf(e.EventsInterval),
			StateRecheckInterval: DurationOf(e.StateRecheckInterval),
			OfflineBufferFiles:   i(e.OfflineBufferFiles),
		},
		Maintenance: &MaintenancePolicy{
			UpdateCheckInterval:     DurationOf(e.UpdateCheckInterval),
			IntegrityScrubInterval:  DurationOf(e.IntegrityScrubInterval),
			FilesystemScrubInterval: DurationOf(e.FilesystemScrubInterval),
			TrimInterval:            DurationOf(e.TrimInterval),
			VolumeBackupInterval:    DurationOf(e.VolumeBackupInterval),
			UpdateInitialWait:       DurationOfZero(e.UpdateInitialWait),
			UpdatePollBackoff:       DurationOf(e.UpdatePollBackoff),
			UpdatePollDebounce:      DurationOf(e.UpdatePollDebounce),
			UpdateOpenJitter:        DurationOfZero(e.UpdateOpenJitter),
			BackupRetention: &BackupRetention{
				RecentEvery: DurationOf(e.RetentionRecentEvery),
				Days:        i(e.RetentionDays),
				Weeks:       i(e.RetentionWeeks),
				Months:      i(e.RetentionMonths),
			},
		},
		RegistryProxy: &RegistryProxyPolicy{Mode: e.RegistryProxyMode},
		EdgeWire: &EdgeWirePolicy{
			MaxSessions:   i(e.EdgeWireMaxSessions),
			RescueSlots:   i(e.EdgeWireRescueSlots),
			MaxStdio:      i(e.EdgeWireMaxStdio),
			AcceptTimeout: DurationOf(e.EdgeWireAcceptTimeout),
		},
		Network:    &NetworkPolicy{IgnoreTLSProxyOnly: &e.IgnoreTLSProxyOnly, HubPQ: e.HubPQ},
		Identity:   id,
		Bootloader: bl,
	}
}

// DefaultDevicePolicy is the built-in policy, fully populated.
func DefaultDevicePolicy() *DevicePolicy { return EffectiveOf(nil).Policy() }

// TelemetryTiers reports which telemetry tiers the device sends. The switches
// in TelemetryPolicy only apply to a device without an organisation
// (standalone media before it is claimed): once claimed, every tier is on
// whatever the policy says, because cloud features depend on the data.
func (e Effective) TelemetryTiers(hasOrganisation bool) (metricsAndLogs, usage bool) {
	if hasOrganisation {
		return true, true
	}
	return !e.MetricsAndLogsOff, !e.UsageOff
}
