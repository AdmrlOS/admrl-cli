// Package diagnostics is the wire contract for on-demand device diagnostics:
// the structured probe (what the TUI "Diagnostics" screen and the BLE
// diagnostics.get RPC already produce), agent log tails, and the full
// support bundle delivered through a JetStream object store.
//
// Subjects:
//
//	cmd.<deviceID>.diagnostics            request Request / reply Report (CBOR).
//	cmd.<deviceID>.logs.tail              request TailRequest / reply TailReply.
//	cmd.<deviceID>.diagnostics.bundle     request BundleRequest / reply BundleAck.
//	                                      The device then uploads the archive to
//	                                      the object store and publishes
//	                                      BundleDone on
//	backend.<deviceID>.diagnostics.bundle.done
//
// Scope: Report items marked Sensitive, every TailReply and every bundle are
// support scope (BLE ScopeAdmin equivalent). The backend enforces this; the
// device answers any authenticated request on its own cmd.<id>.* subjects.
package diagnostics

import "time"

// Level values for Item.
const (
	LevelOK    = "ok"
	LevelInfo  = "info"
	LevelWarn  = "warn"
	LevelError = "error"
)

// Section keys. The device may add sections; unknown keys are rendered by
// Title.
const (
	SectionNetwork  = "network"
	SectionTime     = "time"
	SectionIdentity = "identity"
	SectionWireless = "wireless"
	SectionStorage  = "storage"
	SectionBoot     = "boot"
	SectionThermal  = "thermal"
	SectionWorkload = "workload"
	SectionServices = "services"
	SectionGPU      = "gpu"
)

// Network-quality item keys (section "network"). Additive; items carry the
// usual Level and, on warn/error, a Hint.
//
// The loss items summarise a 20-probe ICMP echo burst (100 ms apart, 1 s
// per-probe timeout), e.g. "192.0.2.1: 19/20 replies, 5% loss, rtt
// min/avg/max 1.0/2.1/9.4 ms, jitter 1.4 ms". Loss >= 2% is warn, >= 10%
// error. A target that answers no ICMP at all is info ("ICMP unavailable"),
// never a fault on its own: gateways and providers often filter ICMP; the
// cloud item then quotes the TCP connect result instead.
//
// The path trace sends 5 TTL-limited probes per hop (max 20 hops) toward
// the cloud address. Hop rows read "10.0.0.1 sent 5 recv 4 loss 20% avg
// 12 ms" or "* no reply" and are not Sensitive: they are the customer's own
// network path, visible to org admins (the cloud address they end at is
// already shown by the DNS lookup and Cloud TCP rows). Loss at a mid-path hop alone is
// info (routers rate-limit ICMP); the hop where loss begins and the verdict
// are warn/error only when the loss carries through to the destination.
const (
	// ItemNetLossGateway: echo burst to the default gateway.
	ItemNetLossGateway = "network.loss_gateway"
	// ItemNetLossDNS: echo bursts to the resolv.conf nameservers (first 2,
	// one value, worst level).
	ItemNetLossDNS = "network.loss_dns"
	// ItemNetLossCloud: echo burst to the resolved cloud API address.
	ItemNetLossCloud = "network.loss_cloud"
	// ItemNetPathVerdict: where loss begins along the path and whether it
	// carries through to the destination.
	ItemNetPathVerdict = "network.path_verdict"
	// ItemNetHopPrefix + TTL ("network.hop_1" .. "network.hop_20").
	ItemNetHopPrefix = "network.hop_"
	// ItemNetIfaceErrorsPrefix + interface name: absolute rx/tx error and
	// drop counters (rx_crc_errors when exposed), carrier_changes, and the
	// growth during the probe window. Warn when a counter grew while
	// probing or errors+drops exceed 1% of packets since boot. Interfaces
	// with all-zero counters are omitted.
	ItemNetIfaceErrorsPrefix = "network.iface_errors_"
	// ItemNetIfaceErrors is the single ok row when no interface has any
	// error or drop.
	ItemNetIfaceErrors = "network.iface_errors"
)

// GPU item keys (section "gpu"). Additive; items carry the usual Level and,
// on warn/error, a Hint. The GPU UUID and serial are deliberately never
// reported.
const (
	// ItemGPUPowerPrefix + GPU index ("gpu.power_0"): board power draw vs the
	// enforced power limit, e.g. "42 W of 215 W limit". Warn when draw is at
	// or above 95% of the limit.
	ItemGPUPowerPrefix = "gpu.power_"
	// ItemGPUMemoryPrefix + GPU index ("gpu.memory_0"): VRAM used / total,
	// e.g. "1 MiB of 8192 MiB (0%)". Warn at 90% used or more, error at 98%
	// or more.
	ItemGPUMemoryPrefix = "gpu.memory_"
	// ItemGPUProbe: nvidia-smi missing or failing. Level info when the tool
	// is absent, warn when it errors.
	ItemGPUProbe = "gpu.probe"
)

// Request selects which probes to run. Empty = all. Probes that reach the
// network (DNS, TCP latency) are the slow ones; Timeout bounds the whole run.
type Request struct {
	Sections  []string `json:"sections,omitempty" cbor:"1,keyasint,omitempty"`
	TimeoutMs int      `json:"timeoutMs,omitempty" cbor:"2,keyasint,omitempty"`
}

// Report is the probe result.
type Report struct {
	// GeneratedAt is the device clock when the probe finished.
	GeneratedAt time.Time `json:"generatedAt" cbor:"1,keyasint,omitempty"`
	DurationMs  int64     `json:"durationMs" cbor:"2,keyasint,omitempty"`
	Sections    []Section `json:"sections" cbor:"3,keyasint,omitempty"`
	// Error is set when the probe could not run at all; Sections may still be
	// partial.
	Error string `json:"error,omitempty" cbor:"4,keyasint,omitempty"`
	// Worst is the highest Level across every item (ok|info|warn|error).
	Worst string `json:"worst" cbor:"5,keyasint,omitempty"`
}

// Section groups items.
type Section struct {
	Key   string `json:"key" cbor:"1,keyasint,omitempty"`
	Title string `json:"title" cbor:"2,keyasint,omitempty"`
	Items []Item `json:"items" cbor:"3,keyasint,omitempty"`
}

// Item is one probe result line.
type Item struct {
	// Key is a stable machine identifier (e.g. "dns.resolve", "tcp.latency.avg").
	Key   string `json:"key" cbor:"1,keyasint,omitempty"`
	Label string `json:"label" cbor:"2,keyasint,omitempty"`
	Value string `json:"value" cbor:"3,keyasint,omitempty"`
	Level string `json:"level" cbor:"4,keyasint,omitempty"`
	// Sensitive marks values the backend redacts for non-support principals
	// (hostnames, SSIDs, public keys, kernel cmdline).
	Sensitive bool `json:"sensitive,omitempty" cbor:"5,keyasint,omitempty"`
	// Hint is a one-line remediation suggestion when Level is warn/error.
	Hint string `json:"hint,omitempty" cbor:"6,keyasint,omitempty"`
}

// Log files the device will tail. Anything else is rejected.
const (
	FileAgent        = "agent"         // /admrl/logs/admiral.log
	FileAgentPrev    = "agent.prev"    // /admrl/logs/admiral.prev.log
	FileRuntimeStack = "runtime.stack" // /admrl/logs/runtime.stack
	FileLastLog      = "lastlog"       // newest /app/lastlog.*.txt
	FileCrashLog     = "crash"         // /admrl/crash.log
	FileBootReasons  = "boot-reasons"  // /admrl/logs/boot-reasons.jsonl
)

// TailRequest asks for the last N lines of one agent-owned file.
type TailRequest struct {
	File string `json:"file" cbor:"1,keyasint,omitempty"`
	// Lines is capped by the device (default 200, max 2000).
	Lines int `json:"lines,omitempty" cbor:"2,keyasint,omitempty"`
	// MinLevel filters agent log lines by level (debug|info|warn|error).
	MinLevel string `json:"minLevel,omitempty" cbor:"3,keyasint,omitempty"`
	// Grep is a plain substring filter applied before Lines.
	Grep string `json:"grep,omitempty" cbor:"4,keyasint,omitempty"`
}

// TailReply carries the lines.
type TailReply struct {
	File       string    `json:"file" cbor:"1,keyasint,omitempty"`
	Lines      []string  `json:"lines" cbor:"2,keyasint,omitempty"`
	Truncated  bool      `json:"truncated" cbor:"3,keyasint,omitempty"`
	SizeBytes  int64     `json:"sizeBytes" cbor:"4,keyasint,omitempty"`
	ModifiedAt time.Time `json:"modifiedAt,omitempty" cbor:"5,keyasint,omitempty"`
	Error      string    `json:"error,omitempty" cbor:"6,keyasint,omitempty"`
}

// Bundle sections the device knows how to collect.
const (
	BundleDmesg      = "dmesg"
	BundleProcesses  = "ps"
	BundleModules    = "lsmod"
	BundleNetwork    = "net"    // ip link/addr/route, resolv.conf, nft ruleset
	BundleMounts     = "mounts" // /proc/mounts, df
	BundleAgentLogs  = "agent-logs"
	BundleBootEnv    = "bootenv"    // grubenv / U-Boot env, pending_trial, failed_updates
	BundleSupervisor = "supervisor" // s6 service state
	BundleRuntime    = "runtime"    // crun state/list, cgroup memory.events
	BundleState      = "state"      // the DeviceState document and probe Report
	BundleConfig     = "config"     // applied bundle with secrets stripped
)

// BundleRequest asks the device to build a support bundle and upload it.
type BundleRequest struct {
	// ID is the backend-assigned bundle id; it becomes the object name.
	ID string `json:"id" cbor:"1,keyasint,omitempty"`
	// Sections to include. Empty = all.
	Sections []string `json:"sections,omitempty" cbor:"2,keyasint,omitempty"`
	// Bucket is the JetStream object store bucket to upload to. The device's
	// NATS permissions already scope which buckets it may write.
	Bucket string `json:"bucket" cbor:"3,keyasint,omitempty"`
	// MaxBytes caps the uncompressed archive; sections are truncated newest-
	// last to fit. 0 = device default (32 MiB).
	MaxBytes int64 `json:"maxBytes,omitempty" cbor:"4,keyasint,omitempty"`
	// LogLines caps agent-log lines (default 5000).
	LogLines int `json:"logLines,omitempty" cbor:"5,keyasint,omitempty"`
}

// BundleAck is the immediate reply. The upload runs in the background.
type BundleAck struct {
	Accepted bool   `json:"accepted" cbor:"1,keyasint,omitempty"`
	ID       string `json:"id" cbor:"2,keyasint,omitempty"`
	Error    string `json:"error,omitempty" cbor:"3,keyasint,omitempty"` // busy | unsupported | ...
}

// BundleDone is published when the upload finished (or failed).
type BundleDone struct {
	ID         string   `json:"id" cbor:"1,keyasint,omitempty"`
	Bucket     string   `json:"bucket" cbor:"2,keyasint,omitempty"`
	ObjectName string   `json:"objectName" cbor:"3,keyasint,omitempty"`
	SizeBytes  int64    `json:"sizeBytes" cbor:"4,keyasint,omitempty"`
	SHA256     string   `json:"sha256" cbor:"5,keyasint,omitempty"`
	Sections   []string `json:"sections" cbor:"6,keyasint,omitempty"`
	// Format is the archive format: "tar.zst".
	Format     string    `json:"format" cbor:"7,keyasint,omitempty"`
	FinishedAt time.Time `json:"finishedAt" cbor:"8,keyasint,omitempty"`
	Error      string    `json:"error,omitempty" cbor:"9,keyasint,omitempty"`
	// Truncated lists sections that were cut to fit MaxBytes.
	Truncated []string `json:"truncated" cbor:"10,keyasint,omitempty"`
}

// ModeRequest toggles diagnostics mode (workload inhibited) remotely, the
// NATS twin of the BLE workload.diagnostics_mode RPC.
//
//	cmd.<deviceID>.diagnostics.mode   request ModeRequest / reply ModeReply
type ModeRequest struct {
	Enabled bool `json:"enabled" cbor:"1,keyasint,omitempty"`
	// Reason is recorded in the boot-reason journal and the event stream.
	Reason string `json:"reason,omitempty" cbor:"2,keyasint,omitempty"`
}

// ModeReply confirms the new mode.
type ModeReply struct {
	Enabled bool   `json:"enabled" cbor:"1,keyasint,omitempty"`
	Error   string `json:"error,omitempty" cbor:"2,keyasint,omitempty"`
}
