// Package desired is the wire contract for the unified desired-state bundle:
// one document that carries everything the backend wants a device to run and
// be (workload, network, identity, system settings, secret references),
// rendered by the backend from the Device/Fleet/Configuration documents.
//
// Subjects:
//
//	backend.<deviceID>.desired.pull   device -> backend request PullRequest /
//	                                  reply PullReply. Replaces config.pull +
//	                                  identity + network GET_CONFIG on connect.
//	                                  The reply never carries secret content.
//	cmd.<deviceID>.desired            backend -> device push Push; device replies
//	                                  Ack immediately, applies asynchronously
//	                                  and reports via backend.<id>.state.
//	                                  Secret content rides here only (the
//	                                  device-private subject).
//
// Compatibility: a legacy device never sends desired.pull and keeps using the
// legacy subjects, which the backend serves from the same renderer. A device
// that sends desired.pull and gets no responder (legacy backend) falls back to
// the legacy sequence. The backend records the protocol per device and never
// pushes both cmd.<id>.container and cmd.<id>.desired to the same device.
package desired

import (
	"time"

	"github.com/qdynamicsco/admrl-core/api/container"
	"github.com/qdynamicsco/admrl-core/api/device"
	"github.com/qdynamicsco/admrl-core/api/network"
)

// Protocol is the base desired-state protocol version: the minimum a host
// must report for the bundle-first paths. Do not raise it for a capability;
// backends compare `host.Protocol >= Protocol`, so raising it demotes every
// existing agent.
const Protocol = 1

// ProtocolServices is the protocol an agent reports when it understands
// Bundle.Services (multi-service sets). The backend stores the protocol per
// host and uses `host.Protocol >= ProtocolServices` as the capability gate.
const ProtocolServices = 2

// PullRequest is sent on connect and whenever the device suspects drift.
type PullRequest struct {
	Protocol int `json:"protocol" cbor:"1,keyasint,omitempty"`
	// KnownGeneration/KnownRevision identify the bundle the device currently
	// holds; the backend answers Unchanged when they match.
	KnownGeneration int64  `json:"knownGeneration" cbor:"2,keyasint,omitempty"`
	KnownRevision   string `json:"knownRevision,omitempty" cbor:"3,keyasint,omitempty"`
	AgentVersion    string `json:"agentVersion,omitempty" cbor:"4,keyasint,omitempty"`
	// BootID lets the backend correlate the pull with a reboot.
	BootID string `json:"bootId,omitempty" cbor:"5,keyasint,omitempty"`
	// Features lists the optional agent capabilities this agent implements
	// (Feature* constants, sorted, see NormalizeFeatures). A protocol >= 2
	// agent without it is the baseline: no features. Old backends ignore
	// the key.
	Features []string `json:"features,omitempty" cbor:"6,keyasint,omitempty"`
}

// PullReply is the answer. Exactly one of Unchanged, Bundle or Error is
// meaningful.
type PullReply struct {
	Unchanged bool    `json:"unchanged" cbor:"1,keyasint,omitempty"`
	Bundle    *Bundle `json:"bundle,omitempty" cbor:"2,keyasint,omitempty"`
	Error     string  `json:"error,omitempty" cbor:"3,keyasint,omitempty"`
	// SecretsPending is true when the bundle references secrets whose content
	// the backend will deliver with a following cmd.<id>.desired push.
	SecretsPending bool `json:"secretsPending" cbor:"4,keyasint,omitempty"`
}

// Bundle is the rendered desired state for one device.
type Bundle struct {
	// Generation is metadata.generation of the Device document that produced
	// this bundle. Monotonic per device.
	Generation int64 `json:"generation" cbor:"1,keyasint,omitempty"`
	// Revision is a content hash over every section below except Secrets
	// content (SecretRefs are hashed, Secrets are not). Two bundles with the
	// same Revision are byte-identical in effect.
	Revision   string    `json:"revision" cbor:"2,keyasint,omitempty"`
	RenderedAt time.Time `json:"renderedAt" cbor:"3,keyasint,omitempty"`

	// Workload is byte-identical to what cmd.<id>.container carries for a
	// legacy device (Version and ConfigurationName included), so the device's
	// equivalence check is unchanged.
	Workload *container.Configuration      `json:"workload,omitempty" cbor:"4,keyasint,omitempty"`
	Network  *network.NetworkConfiguration `json:"network,omitempty" cbor:"5,keyasint,omitempty"`
	// Identity carries ident/updateWindow/features exactly as the legacy
	// identity reply does. Control is never set in a bundle.
	Identity *device.IdentityMessage `json:"identity,omitempty" cbor:"6,keyasint,omitempty"`
	System   *SystemSpec             `json:"system,omitempty" cbor:"7,keyasint,omitempty"`
	// SecretRefs lists the secret files in effect without content.
	SecretRefs []SecretRef `json:"secretRefs" cbor:"8,keyasint,omitempty"`
	// Secrets carries content. Only ever set on cmd.<id>.desired pushes.
	Secrets []container.SecretFile `json:"secrets,omitempty" cbor:"9,keyasint,omitempty"`
	// Source says where the bundle came from: backend | legacy-backend |
	// seed (SourceSeed: standalone media, see seed.go). Local
	// edits are not bundles; they are a LocalOverride merged on top (see
	// api/state).
	Source string `json:"source,omitempty" cbor:"10,keyasint,omitempty"`
	// Sections maps a section name (workload, services, network, identity,
	// system, policy, ssh, usb, secrets) to the content hash of that section so the
	// device applies only what changed. Revision is a hash over Sections.
	Sections map[string]string `json:"sections,omitempty" cbor:"11,keyasint,omitempty"`
	// BundleFirst is set by backends that route every change of the sections
	// they render through the bundle. Only then may an agent ignore the
	// legacy per-section channels (cmd.<id>.network, identity, diagnostics
	// mode, container). Older backends render the same sections but still
	// deliver changes on the legacy channels, so absence means "keep them".
	// Old decoders ignore the key.
	BundleFirst bool `json:"bundleFirst,omitempty" cbor:"12,keyasint,omitempty"`
	// Services is the multi-service workload (section SectionServices). A
	// bundle never carries both Workload and Services: Workload is rendered
	// for protocol < 2 agents only, and only when the set is expressible as a
	// single-service configuration.
	Services *container.ServiceSet `json:"services,omitempty" cbor:"13,keyasint,omitempty"`
}

// Section names used as Bundle.Sections keys.
const (
	SectionWorkload = "workload"
	SectionNetwork  = "network"
	SectionIdentity = "identity"
	SectionSystem   = "system"
	SectionPolicy   = "policy"
	SectionSSH      = "ssh"
	SectionUSB      = "usb"
	SectionSecrets  = "secrets"
	SectionServices = "services"
)

// SSHAccess is the device's SSH key policy. It replaces the separate
// backend.<id>.ssh.keys pull; the on-device file format is unchanged.
type SSHAccess struct {
	Version int `json:"v" cbor:"1,keyasint,omitempty"`
	// Support enables the platform support key in addition to Keys.
	Support bool     `json:"support" cbor:"2,keyasint,omitempty"`
	Keys    []string `json:"keys" cbor:"3,keyasint,omitempty"`
	// SupportKeys, when not empty and Support is true, is the platform
	// support key set and replaces the keys compiled into the agent. Each
	// entry is one authorized_keys public key line without options; at most
	// 32. Absent or empty: the agent uses its compiled keys. Sent only to an
	// agent that advertises FeatureSSHSupportKeys.
	SupportKeys []string `json:"supportKeys,omitempty" cbor:"4,keyasint,omitempty"`
}

// USBPolicy is the device's USB allow policy. It replaces the separate
// backend.<id>.usb.policy pull and cmd.<id>.usb.policy push.
type USBPolicy struct {
	Version int       `json:"v" cbor:"1,keyasint,omitempty"`
	Mode    string    `json:"mode" cbor:"2,keyasint,omitempty"` // allow-all | allow-list
	Allow   []USBRule `json:"allow" cbor:"3,keyasint,omitempty"`
}

// USBRule matches a device by vendor/product ID or interface class.
type USBRule struct {
	VendorID       string `json:"vendor_id,omitempty" cbor:"1,keyasint,omitempty"`
	ProductID      string `json:"product_id,omitempty" cbor:"2,keyasint,omitempty"`
	InterfaceClass string `json:"interface_class,omitempty" cbor:"3,keyasint,omitempty"`
	Comment        string `json:"comment,omitempty" cbor:"4,keyasint,omitempty"`
}

// SecretRef identifies a secret file without its content.
type SecretRef struct {
	ID   string `json:"id" cbor:"1,keyasint,omitempty"`
	Path string `json:"path" cbor:"2,keyasint,omitempty"`
	// SHA256 is the hex sha256 of the content of a clear file; empty for a
	// sealed file.
	SHA256 string `json:"sha256" cbor:"3,keyasint,omitempty"`
	Mode   uint32 `json:"mode,omitempty" cbor:"4,keyasint,omitempty"`
	// Sealed is the lowercase hex orgcontrol.SealedHash of a sealed file
	// (content in Push.Sealed); empty for a clear file. Sent only to agents
	// that report orgcontrol.FeatureSecret.
	Sealed string `json:"sealed,omitempty" cbor:"5,keyasint,omitempty"`
}

// SystemSpec is the operating-system level desired state. Every field is
// optional; nil/empty means "leave as is" so a legacy backend that renders no
// SystemSpec changes nothing on the device.
type SystemSpec struct {
	// PowerMode is a board-specific power profile name (Jetson nvpmodel).
	PowerMode string `json:"powerMode,omitempty" cbor:"1,keyasint,omitempty"`
	// Updates narrows the device's update behaviour.
	Updates *UpdatesSpec `json:"updates,omitempty" cbor:"2,keyasint,omitempty"`
	// DiagnosticsMode inhibits the workload while true.
	DiagnosticsMode *bool `json:"diagnosticsMode,omitempty" cbor:"3,keyasint,omitempty"`
	// Bluetooth ownership: "system" (provisioning) | "workload" | "off".
	Bluetooth string `json:"bluetooth,omitempty" cbor:"4,keyasint,omitempty"`
	// Hostname override for the device.
	Hostname string `json:"hostname,omitempty" cbor:"5,keyasint,omitempty"`
	// Policy is the device's operational policy (boot health, offline
	// limits, heartbeat, telemetry, maintenance), already layered org <
	// fleet < device by the backend. Nil means built-in defaults. See
	// policy.go.
	Policy *DevicePolicy `json:"policy,omitempty" cbor:"7,keyasint,omitempty"`
	// SSH is the SSH key policy; nil means "leave as is".
	SSH *SSHAccess `json:"ssh,omitempty" cbor:"8,keyasint,omitempty"`
	// USB is the USB allow policy; nil means "leave as is".
	USB *USBPolicy `json:"usb,omitempty" cbor:"9,keyasint,omitempty"`
	// Board is the board assignment the device must hold in /app/board.json.
	// Nil leaves it as is. Key 6 is the retired Timezone: never reuse it.
	Board *device.BoardAssignment `json:"board,omitempty" cbor:"10,keyasint,omitempty"`
	// Header is the function setting of the board's pin header: "default",
	// "none" or function names joined by commas (header.go). It takes effect
	// at the next boot. Boards without header functions ignore it.
	Header string `json:"header,omitempty" cbor:"11,keyasint,omitempty"`
}

// UpdatesSpec pins or channels OS updates.
type UpdatesSpec struct {
	Channel string            `json:"channel,omitempty" cbor:"1,keyasint,omitempty"`
	Pins    map[string]string `json:"pins,omitempty" cbor:"2,keyasint,omitempty"` // component -> version
	// Paused stops the device from installing any update.
	Paused bool `json:"paused,omitempty" cbor:"3,keyasint,omitempty"`
}

// Push is the backend -> device message. Either a full Bundle, or a
// RevisionHint telling the device to pull (cheap fan-out for large fleets).
type Push struct {
	Bundle       *Bundle `json:"bundle,omitempty" cbor:"1,keyasint,omitempty"`
	RevisionHint string  `json:"revisionHint,omitempty" cbor:"2,keyasint,omitempty"`
	Generation   int64   `json:"generation,omitempty" cbor:"3,keyasint,omitempty"`
	// StageOnly asks the device to fetch images and prepare but not activate
	// until the next Push without it or the update window opens.
	StageOnly bool `json:"stageOnly,omitempty" cbor:"4,keyasint,omitempty"`
	// ClearLocalOverride lists local-override paths the device must drop
	// (operator chose "discard" in the dashboard). "*" clears everything. The
	// device honours this only from its cmd.<id>.desired subject.
	ClearLocalOverride []string `json:"clearLocalOverride,omitempty" cbor:"5,keyasint,omitempty"`
	// PullJitterSeconds, on a RevisionHint push, is the upper bound of the
	// random delay the device waits before pulling. The backend scales it
	// with the number of devices it is nudging so a fleet-wide change does
	// not arrive as one burst. Zero means pull at once.
	PullJitterSeconds int `json:"pullJitterSeconds,omitempty" cbor:"6,keyasint,omitempty"`
	// OrgControl is the CBOR of an orgcontrol.Chain: the organisation's key
	// set versions the device lacks (customer-held control). The device takes
	// it on its own signatures (orgcontrol.Advance), whatever the envelope
	// state. A push may carry only this field. Old decoders ignore the key.
	OrgControl []byte `json:"orgControl,omitempty" cbor:"7,keyasint,omitempty"`
	// Sealed is the CBOR of the orgcontrol.SealedItem list for this device
	// (orgcontrol.EncodeSealedItems): the sealed secret files the bundle's
	// SecretRefs name. Outside the bundle, so not config content. Sent only
	// to agents that report orgcontrol.FeatureSecret; old decoders ignore
	// the key.
	Sealed []byte `json:"sealed,omitempty" cbor:"8,keyasint,omitempty"`
}

// Ack is the device's immediate reply to a Push.
type Ack struct {
	Accepted   bool   `json:"accepted" cbor:"1,keyasint,omitempty"`
	Generation int64  `json:"generation" cbor:"2,keyasint,omitempty"`
	Revision   string `json:"revision,omitempty" cbor:"3,keyasint,omitempty"`
	// Error is set when the bundle was rejected before apply (malformed,
	// older generation than held, busy).
	Error string `json:"error,omitempty" cbor:"4,keyasint,omitempty"`
	// Unchanged is true when the device already holds this revision.
	Unchanged bool `json:"unchanged,omitempty" cbor:"5,keyasint,omitempty"`
}
