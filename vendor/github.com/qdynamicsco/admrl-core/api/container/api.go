package container

import (
	"strconv"
	"time"
)

// ContainerMessage is a versatile message for the container protocol.
type ContainerMessage struct {
	// A command to be executed on a container (start, stop, etc.).
	Command *ContainerCommand `json:"command,omitempty" cbor:"1,keyasint,omitempty,omitzero"`

	// A status report from a container.
	Status *ContainerStatus `json:"status,omitempty" cbor:"2,keyasint,omitempty,omitzero"`

	// The configuration for creating or updating a container.
	Configuration *Configuration `json:"configuration,omitempty" cbor:"3,keyasint,omitempty,omitzero"`

	// The result of a command execution.
	Result *CommandResult `json:"result,omitempty" cbor:"4,keyasint,omitempty,omitzero"`

	// Backend -> Edge to request the current configuration object
	Request string `json:"request,omitempty" cbor:"5,keyasint,omitempty,omitzero"`

	// Edge -> Backend to report the entire status & configuration of the workload
	Report *WorkloadReport `json:"report,omitempty" cbor:"6,keyasint,omitempty,omitzero"`

	// SeedCompose answers Request RequestSeedCompose: the resolved compose
	// file of the standalone media's seed (desired.Seed.Compose). Empty when
	// the device was not seeded or has discarded it. Older agents never set
	// it.
	SeedCompose string `json:"seedCompose,omitempty" cbor:"7,keyasint,omitempty,omitzero"`
}

// ContainerMessage.Request values.
const (
	RequestWorkloadReport = "workload_report"
	RequestCurrentConfig  = "current_config"
	RequestPendingConfig  = "pending_config"
	// RequestSeedCompose asks for ContainerMessage.SeedCompose.
	RequestSeedCompose = "seed_compose"
)

// WorkloadSourceSeed is WorkloadReport.Source for a seeded set.
const WorkloadSourceSeed = "seed"

// VolumeMessage is the top-level message envelope for the BTRFS volume control protocol.
type VolumeMessage struct {
	// A command to execute a BTRFS subvolume operation.
	Command *VolumeCommand `json:"command,omitempty" cbor:"1,keyasint,omitempty,omitzero"`

	// The result of the volume command execution.
	Result *VolumeResult `json:"result,omitempty" cbor:"2,keyasint,omitempty,omitzero"`
}

// VolumeCommand represents an action to be taken on system BTRFS subvolumes.
type VolumeCommand struct {
	Action       string `json:"action" cbor:"1,keyasint,omitempty,omitzero"` // e.g., "CREATE", "DELETE", "LIST"
	Name         string `json:"name,omitempty" cbor:"2,keyasint,omitempty,omitzero"`
	Path         string `json:"path,omitempty" cbor:"3,keyasint,omitempty,omitzero"`
	SecureDelete bool   `json:"secureDelete,omitempty" cbor:"4,keyasint,omitempty,omitzero"`
	QuotaBytes   int64  `json:"quotaBytes,omitempty" cbor:"5,keyasint,omitempty,omitzero"`
	// Backup names one backup snapshot (its timestamp directory, e.g.
	// "20260510225937") for DELETE_BACKUP.
	Backup string `json:"backup,omitempty" cbor:"6,keyasint,omitempty,omitzero"`
}

// VolumeResult is the acknowledgment of a volume command execution.
type VolumeResult struct {
	Action  string       `json:"action" cbor:"1,keyasint,omitempty,omitzero"`
	Success bool         `json:"success" cbor:"2,keyasint,omitempty,omitzero"`
	Error   string       `json:"error,omitempty" cbor:"3,keyasint,omitempty,omitzero"`
	Volumes []VolumeInfo `json:"volumes,omitempty" cbor:"4,keyasint,omitempty,omitzero"`
}

// VolumeInfo represents BTRFS subvolume metadata on disk.
type VolumeInfo struct {
	ID         uint64    `json:"id" cbor:"1,keyasint,omitempty,omitzero"`
	Name       string    `json:"name" cbor:"2,keyasint,omitempty,omitzero"`
	Path       string    `json:"path" cbor:"3,keyasint,omitempty,omitzero"`
	ParentID   uint64    `json:"parentId,omitempty" cbor:"4,keyasint,omitempty,omitzero"`
	ReadOnly   bool      `json:"readOnly,omitempty" cbor:"5,keyasint,omitempty,omitzero"`
	QuotaBytes int64     `json:"quotaBytes,omitempty" cbor:"6,keyasint,omitempty,omitzero"`
	UsageBytes int64     `json:"usageBytes,omitempty" cbor:"7,keyasint,omitempty,omitzero"`
	CreatedAt  time.Time `json:"createdAt,omitzero" cbor:"8,keyasint,omitempty,omitzero"`
	// Hash is the on-disk volume id (directory name under /admrl/volumes).
	Hash string `json:"hash,omitempty" cbor:"9,keyasint,omitempty,omitzero"`
	// InUse is true when the current workload configuration references the volume.
	InUse bool `json:"inUse,omitempty" cbor:"10,keyasint,omitempty,omitzero"`
	// Backups lists the volume's backup snapshots, newest first. Nil on agents that predate it.
	Backups []VolumeBackup `json:"backups,omitempty" cbor:"11,keyasint,omitempty,omitzero"`
}

// VolumeBackup is one read-only backup snapshot of a volume.
type VolumeBackup struct {
	Name       string    `json:"name" cbor:"1,keyasint,omitempty,omitzero"`
	CreatedAt  time.Time `json:"createdAt,omitzero" cbor:"2,keyasint,omitempty,omitzero"`
	UsageBytes int64     `json:"usageBytes,omitempty" cbor:"3,keyasint,omitempty,omitzero"`
}

// ContainerCommand represents an action to be taken on a container.
type ContainerCommand struct {
	Action string `json:"action" cbor:"1,keyasint,omitempty,omitzero"` // e.g., "START", "STOP", "RESTART", "GET_STATUS", "DELETE"

	// Service targets one service of a multi-service set. Empty means the
	// whole set (and the only container of a single-service workload).
	Service string `json:"service,omitempty" cbor:"2,keyasint,omitempty,omitzero"`
}

// ContainerStatus provides detailed runtime information about a container.
type ContainerStatus struct {
	State     string    `json:"state" cbor:"1,keyasint,omitempty,omitzero"` // e.g., "RUNNING", "STOPPED", "ERROR", "CRASHING", "STAGING", "STAGED"
	StartedAt time.Time `json:"startedAt" cbor:"2,keyasint,omitempty,omitzero"`
	Error     string    `json:"error" cbor:"3,keyasint,omitempty,omitzero"`
	// Applied configuration identity currently on the device. Optional so older
	// edges that omit these keys remain decode-compatible. Backend looks up the
	// full configuration from configurationName + image + version. Workload
	// Name is not sent — it is almost always "default".
	ConfigurationName string `json:"configurationName,omitempty" cbor:"4,keyasint,omitempty,omitzero"`
	Image             string `json:"image,omitempty" cbor:"5,keyasint,omitempty,omitzero"`
	Version           int    `json:"version,omitempty" cbor:"6,keyasint,omitempty,omitzero"`

	// In-flight transition / update progress (omitted during steady state)
	Transition *ContainerTransition `json:"transition,omitempty" cbor:"7,keyasint,omitempty,omitzero"`

	// SecretFiles reports per-file apply status (metadata only, never content).
	SecretFiles []SecretFileStatus `json:"secretFiles,omitempty" cbor:"9,keyasint,omitempty,omitzero"`

	// Rollback is set while the device is refusing a configuration it rolled
	// back from. The applied identity above is the configuration it fell back
	// to. Cleared once a different configuration is applied. Optional so older
	// peers keep decoding the rest of the struct.
	Rollback *ContainerRollback `json:"rollback,omitempty" cbor:"8,keyasint,omitempty,omitzero"`

	// Signature reports the image-signature verification result for the applied
	// (or, while a transition is refused, the rejected) image. Nil when the
	// device has no policy or an older agent.
	Signature *SignatureStatus `json:"signature,omitempty" cbor:"10,keyasint,omitempty,omitzero"`

	// Services is the per-service status of a multi-service set. When set,
	// State above is the set state (see the WorkloadState constants) and
	// Image carries the first service's image for readers that predate
	// Services. Nil on single-service agents.
	Services []ServiceStatus `json:"services,omitempty" cbor:"11,keyasint,omitempty,omitzero"`
}

// ContainerRollback describes an automatic on-device workload rollback.
type ContainerRollback struct {
	FromConfigurationName string    `json:"fromConfigurationName,omitempty" cbor:"1,keyasint,omitempty,omitzero"`
	FromVersion           int       `json:"fromVersion,omitempty"           cbor:"2,keyasint,omitempty,omitzero"`
	FromImage             string    `json:"fromImage,omitempty"             cbor:"3,keyasint,omitempty,omitzero"`
	ToVersion             int       `json:"toVersion,omitempty"             cbor:"4,keyasint,omitempty,omitzero"`
	Reason                string    `json:"reason,omitempty"                cbor:"5,keyasint,omitempty,omitzero"`
	Failures              int       `json:"failures,omitempty"              cbor:"6,keyasint,omitempty,omitzero"`
	At                    time.Time `json:"at,omitzero"                    cbor:"7,keyasint,omitempty,omitzero"`
}

// ContainerTransition represents in-flight workload update progress (e.g. layer download, extraction).
type ContainerTransition struct {
	State         string `json:"state,omitempty"         cbor:"1,keyasint,omitempty,omitzero"` // e.g. "resolving", "downloading", "extracting", "preparing", "staged", "starting"
	Message       string `json:"message,omitempty"       cbor:"2,keyasint,omitempty,omitzero"` // e.g. "Downloading layer 2/5"
	TargetVersion int    `json:"targetVersion,omitempty" cbor:"3,keyasint,omitempty,omitzero"`
}

// CommandResult is a simple acknowledgement of a command.
type CommandResult struct {
	Action  string `json:"action" cbor:"1,keyasint,omitempty,omitzero"`
	Success bool   `json:"success" cbor:"2,keyasint,omitempty,omitzero"`
	Error   string `json:"error,omitempty" cbor:"3,keyasint,omitempty,omitzero"`
}

// WorkloadReport combines the current runtime status, the design-time configuration of the workload,
// and identity information associated with the device.
type WorkloadReport struct {
	Status        *ContainerStatus `json:"status" cbor:"1,keyasint,omitempty,omitzero"`
	Configuration *Configuration   `json:"configuration" cbor:"2,keyasint,omitempty,omitzero"`
	DeviceID      string           `json:"deviceId,omitempty" cbor:"3,keyasint,omitempty,omitzero"`
	Timestamp     time.Time        `json:"timestamp,omitzero" cbor:"4,keyasint,omitempty,omitzero"`

	// Set is the applied service set. Configuration (key 2) is still filled
	// with the legacy single-service form when the set is expressible in it,
	// otherwise nil.
	Set *ServiceSet `json:"set,omitempty" cbor:"5,keyasint,omitempty,omitzero"`

	// Source is "seed" while the applied set is the one baked into
	// standalone media (desired.SourceSeed) and no backend has delivered a
	// workload or services section since. Empty otherwise and on older
	// agents.
	Source string `json:"source,omitempty" cbor:"6,keyasint,omitempty,omitzero"`
}

// Configuration represents the complete configuration for a container
type Configuration struct {
	Name              string            `json:"name,omitempty" cbor:"1,keyasint,omitempty,omitzero"`
	Command           []string          `json:"command,omitempty" cbor:"2,keyasint,omitempty,omitzero"`
	DesiredState      string            `json:"desiredState,omitempty" cbor:"3,keyasint,omitempty,omitzero"` // Valid values: "RUNNING" (default), "STOPPED"
	Environment       map[string]string `json:"env,omitempty" cbor:"4,keyasint,omitempty,omitzero"`
	Image             string            `json:"image,omitempty" cbor:"6,keyasint,omitempty,omitzero"`
	Mounts            []Mount           `json:"mounts,omitempty" cbor:"7,keyasint,omitempty,omitzero"`
	Options           *Options          `json:"options,omitempty" cbor:"8,keyasint,omitempty,omitzero"`
	Ports             []Port            `json:"ports,omitempty" cbor:"9,keyasint,omitempty,omitzero"`
	UpdatedAt         time.Time         `json:"updatedAt,omitzero" cbor:"10,keyasint,omitempty,omitzero"`
	Version           int               `json:"version,omitempty" cbor:"11,keyasint,omitempty,omitzero"`
	Volumes           map[string]Volume `json:"volumes,omitempty" cbor:"12,keyasint,omitempty,omitzero"`
	Auth              *AuthConfig       `json:"auth,omitempty" cbor:"13,keyasint,omitempty,omitzero"`
	NFSMounts         []NFSMount        `json:"nfsMounts,omitempty" cbor:"14,keyasint,omitempty,omitzero"`
	StageOnly         bool              `json:"stageOnly,omitempty" cbor:"15,keyasint,omitempty,omitzero"` // If true, pre-pull image and prepare resources, but do not activate/apply until stageOnly is false or maintenance window opens
	ConfigurationName string            `json:"configurationName,omitempty" cbor:"16,keyasint,omitempty,omitzero"`
	// Signature is the effective image-signature policy (org, fleet and configuration
	// levels already merged by the backend). Nil means not enforced.
	Signature *SignaturePolicy `json:"signature,omitempty" cbor:"18,keyasint,omitempty,omitzero"`

	// SecretFiles are operator-managed secret files the device must place on
	// its filesystem. Content is plaintext on the (authenticated, TLS) wire
	// and MUST be applied and then dropped by the receiver: it is never
	// cached, logged, or echoed back in a WorkloadReport. Optional so older
	// peers keep decoding the rest of the struct.
	SecretFiles []SecretFile `json:"secretFiles,omitempty" cbor:"17,keyasint,omitempty,omitzero"`

	// EdgeWire exposes named services on workload namespace loopback only.
	// Never resolve these against the host namespace, even for host-network workloads.
	EdgeWire *EdgeWireConfiguration `json:"edgewire,omitempty" cbor:"19,keyasint,omitempty,omitzero"`

	// Module is the WebAssembly workload for microcontroller agents. When set,
	// Image is informational only (the module's source reference). Linux
	// agents never receive it.
	Module *WasmModule `json:"module,omitempty" cbor:"20,keyasint,omitempty,omitzero"`
}

// WasmModule is a backend-compiled, signed AOT module for one MCU target.
//
// Signature is Ed25519 over WasmModuleStatement(...) with a key from the
// device's access_keys trust set (the same issuer that signs BLE access
// tokens); the device verifies it before the module is committed. AOT is
// native code: an unsigned or mis-signed module is never run.
type WasmModule struct {
	URL       string `json:"url" cbor:"1,keyasint"`
	SHA256    string `json:"sha256" cbor:"2,keyasint"` // lowercase hex of the .aot bytes
	Size      uint32 `json:"size" cbor:"3,keyasint"`
	AOTTarget string `json:"aotTarget" cbor:"4,keyasint"` // must equal device.MCUInfo.AOTTarget
	KeyID     string `json:"kid" cbor:"5,keyasint"`
	Signature []byte `json:"sig" cbor:"6,keyasint"`
	// Grants are the peripherals the module may open (by MCUBus.Name), with
	// optional limits: "i2c0" (any address), "i2c0:0x40-0x4f", "gpio0:4,5".
	Grants []string `json:"grants,omitempty" cbor:"7,keyasint,omitempty"`
	// Restart: "always" (default), "on-failure", "never".
	Restart string `json:"restart,omitempty" cbor:"8,keyasint,omitempty"`
}

// WasmModuleStatement is the exact byte string a WasmModule signature covers.
func WasmModuleStatement(sha256Hex, aotTarget string, size uint32) []byte {
	return []byte("admiral-wasm-module/v1\nsha256=" + sha256Hex + "\ntarget=" + aotTarget +
		"\nsize=" + strconv.FormatUint(uint64(size), 10) + "\n")
}

// EdgeWireConfiguration is replaced with the workload configuration; nil/empty revokes all services.
type EdgeWireConfiguration struct {
	// Services is the complete allowlist; empty removes all services.
	Services []EdgeWireService `json:"services" bson:"services" cbor:"1,keyasint,omitempty,omitzero"`
	// LAN enables the offline LAN listener (EdgeWire spec lan.md). Nil or
	// Enabled=false: off. It runs only when at least one service has LAN set.
	LAN *EdgeWireLAN `json:"lan,omitempty" bson:"lan,omitempty" cbor:"2,keyasint,omitempty,omitzero"`
}

// EdgeWireLAN configures the device's LAN listener.
type EdgeWireLAN struct {
	// Enabled turns the LAN listener on (it runs only when a service has LAN set).
	Enabled bool `json:"enabled" bson:"enabled" cbor:"1,keyasint,omitempty,omitzero"`
	// Port is the UDP port; 0 = 47740.
	Port uint16 `json:"port,omitempty" bson:"port,omitempty" cbor:"2,keyasint,omitempty,omitzero"`
	// MaxSessions bounds concurrent LAN sessions; 0 = 8, at most 64.
	MaxSessions int `json:"maxSessions,omitempty" bson:"max_sessions,omitempty" cbor:"3,keyasint,omitempty,omitzero"`
	// Advertise answers keyed mDNS queries; nil = true, false = direct address only.
	Advertise *bool `json:"advertise,omitempty" bson:"advertise,omitempty" cbor:"4,keyasint,omitempty,omitzero"`
}

// EdgeWireService names a container-loopback endpoint. Host addresses and Unix sockets are not supported.
type EdgeWireService struct {
	// Name uniquely identifies the service in workload-forward grants.
	Name string `json:"name" bson:"name" cbor:"1,keyasint,omitempty,omitzero"`
	// Protocol is tcp or udp.
	Protocol string `json:"protocol" bson:"protocol" cbor:"2,keyasint,omitempty,omitzero"`
	// Port is the container-loopback port, between 1 and 65535.
	Port uint16 `json:"port" bson:"port" cbor:"3,keyasint,omitempty,omitzero"`
	// Service names the service of a multi-service set that listens on Port.
	// Required when the set has more than one service; empty otherwise.
	Service string `json:"service,omitempty" bson:"service,omitempty" cbor:"4,keyasint,omitempty,omitzero"`
	// LAN makes the service reachable over the offline LAN listener.
	LAN bool `json:"lan,omitempty" bson:"lan,omitempty" cbor:"5,keyasint,omitempty,omitzero"`
}

// AuthConfig contains authorization information for connecting to a Registry
type AuthConfig struct {
	Username      string         `json:"username,omitempty" cbor:"1,keyasint,omitempty,omitzero"`
	Password      string         `json:"password,omitempty" cbor:"2,keyasint,omitempty,omitzero"`
	Auth          string         `json:"auth,omitempty" cbor:"3,keyasint,omitempty,omitzero"`
	IdentityToken string         `json:"identitytoken,omitempty" cbor:"4,keyasint,omitempty,omitzero"`
	RegistryToken string         `json:"registrytoken,omitempty" cbor:"5,keyasint,omitempty,omitzero"`
	AWS           *AWSAuthConfig `json:"aws,omitempty" cbor:"6,keyasint,omitempty,omitzero"`
}

// AWSAuthConfig contains specific credentials for authenticating against AWS ECR
type AWSAuthConfig struct {
	Region          string `json:"region,omitempty" cbor:"1,keyasint,omitempty,omitzero"`
	AccessKeyID     string `json:"accessKeyId,omitempty" cbor:"2,keyasint,omitempty,omitzero"`
	SecretAccessKey string `json:"secretAccessKey,omitempty" cbor:"3,keyasint,omitempty,omitzero"`
	SessionToken    string `json:"sessionToken,omitempty" cbor:"4,keyasint,omitempty,omitzero"`
}

type Port struct {
	// Port is the container port. It is an int16 for wire compatibility:
	// values above 32767 are carried bit-preserving, so read it as
	// uint16(Port) (see EffectivePort).
	Port     int16  `json:"port" cbor:"1,keyasint,omitempty,omitzero"`
	Protocol string `json:"protocol" cbor:"2,keyasint,omitempty,omitzero"`
	// HostPort is the published host port. 0 means the same as Port.
	HostPort uint16 `json:"hostPort,omitempty" cbor:"3,keyasint,omitempty,omitzero"`
}

// Mount represents a file system mount configuration
type Mount struct {
	Type        string   `json:"type,omitempty" cbor:"1,keyasint,omitempty,omitzero"`
	Source      string   `json:"source,omitempty" cbor:"2,keyasint,omitempty,omitzero"`
	Destination string   `json:"destination,omitempty" cbor:"3,keyasint,omitempty,omitzero"`
	Options     []string `json:"options,omitempty" cbor:"4,keyasint,omitempty,omitzero"`
}

// GPU runtime choices (Options.GPURuntime and Service.GPURuntime).
// Empty means GPURuntimeAdmiral at configuration level and inherit at service level.
const (
	GPURuntimeAdmiral = "admrl"
	GPURuntimeCUDA    = "cuda"
)

// ValidGPURuntime reports whether r is a valid GPURuntime value ("" included).
func ValidGPURuntime(r string) bool {
	return r == "" || r == GPURuntimeAdmiral || r == GPURuntimeCUDA
}

// EffectiveGPURuntime resolves the effective GPU runtime for a service given
// its per-service override and configuration-level default. Returns
// GPURuntimeCUDA only when the resolved setting is GPURuntimeCUDA, else
// GPURuntimeAdmiral (default on).
func EffectiveGPURuntime(serviceRuntime, optionsRuntime string) string {
	if serviceRuntime != "" {
		if serviceRuntime == GPURuntimeCUDA {
			return GPURuntimeCUDA
		}
		return GPURuntimeAdmiral
	}
	if optionsRuntime == GPURuntimeCUDA {
		return GPURuntimeCUDA
	}
	return GPURuntimeAdmiral
}

// Options defines container runtime options
type Options struct {
	// If true, the workloads manages the screen/inputs.
	// If false, the Admiral Status UI remains the active TTY owner.
	Interactive          *bool                `json:"interactive,omitempty" cbor:"1,keyasint,omitempty,omitzero"`
	HostNamespaces       []string             `json:"namespaces,omitempty" cbor:"2,keyasint,omitempty,omitzero"`
	HostResolvconf       bool                 `json:"useHostResolv,omitempty" cbor:"3,keyasint,omitempty,omitzero"`
	HostHostsFile        bool                 `json:"useHostHosts,omitempty" cbor:"4,keyasint,omitempty,omitzero"`
	IsolateDevices       bool                 `json:"isolateDevices,omitempty" cbor:"5,keyasint,omitempty,omitzero"`
	ReadOnlyRoot         bool                 `json:"readOnlyRoot,omitempty" cbor:"6,keyasint,omitempty,omitzero"`
	EphemeralRoot        bool                 `json:"ephemeralRoot,omitempty" cbor:"7,keyasint,omitempty,omitzero"`
	RetentionLimit       int                  `json:"retentionLimit,omitempty" cbor:"8,keyasint,omitempty,omitzero"`
	ImageCleaning        *ImageCleaningPolicy `json:"imageCleaning,omitempty" cbor:"9,keyasint,omitempty,omitzero"`
	AutoUpdate           *AutoUpdateConfig    `json:"autoUpdate,omitempty" cbor:"10,keyasint,omitempty,omitzero"`
	ExposeDBus           bool                 `json:"exposeDBus,omitempty" cbor:"11,keyasint,omitempty,omitzero"`
	DisableHostBluetooth bool                 `json:"disableHostBluetooth,omitempty" cbor:"12,keyasint,omitempty,omitzero"`
	// GPURuntime selects the GPU userspace runtime for services that do not
	// override it: "" or GPURuntimeAdmiral ("admrl", default) or GPURuntimeCUDA ("cuda").
	GPURuntime string `json:"gpuRuntime,omitempty" cbor:"13,keyasint,omitempty,omitzero"`
}

// AutoUpdateConfig defines cron-based image update schedules
type AutoUpdateConfig struct {
	Schedule string `json:"schedule,omitempty" cbor:"1,keyasint,omitempty,omitzero"` // Cron expression, e.g. "0 3 * * *"
	Jitter   string `json:"jitter,omitempty" cbor:"2,keyasint,omitempty,omitzero"`   // Random delay bounded by duration, e.g. "30m"
}

type Volume struct {
	Source      string        `json:"source,omitempty" cbor:"1,keyasint,omitempty,omitzero"`
	Destination string        `json:"destination,omitempty" cbor:"2,keyasint,omitempty,omitzero"`
	Options     []string      `json:"options,omitempty" cbor:"3,keyasint,omitempty,omitzero"`
	Backup      *BackupPolicy `json:"backup,omitempty" cbor:"4,keyasint,omitempty,omitzero"`
}

// BackupPolicy defines whether and how a volume is snapshotted
type BackupPolicy struct {
	Enabled bool `json:"enabled" cbor:"1,keyasint,omitempty,omitzero"`
}

// NFSMount represents a network file system mount configuration
type NFSMount struct {
	Server      string   `json:"server" cbor:"1,keyasint,omitempty,omitzero"`
	Path        string   `json:"path" cbor:"2,keyasint,omitempty,omitzero"`
	Destination string   `json:"destination" cbor:"3,keyasint,omitempty,omitzero"`
	Options     []string `json:"options,omitempty" cbor:"4,keyasint,omitempty,omitzero"`
}

// ImageCleaningPolicy controls how stale container images are removed on the device.
type ImageCleaningPolicy struct {
	// Enabled turns the cleaner on/off. If false, the device will never prune images.
	Enabled bool `json:"enabled" cbor:"1,keyasint,omitempty,omitzero"`
	// RetentionCount is the number of most-recent image versions to keep per repository.
	// 0 = unlimited (only age-based cleanup applies).
	RetentionCount int `json:"retentionCount,omitempty" cbor:"2,keyasint,omitempty,omitzero"`
	// MaxAgeDays removes images older than N days (based on pull time / last use).
	// 0 = no age-based cleanup.
	MaxAgeDays int `json:"maxAgeDays,omitempty" cbor:"3,keyasint,omitempty,omitzero"`
	// PruneOnUpdate, if true, cleans stale images immediately after a successful
	// image pull/update instead of waiting for the next scheduled run.
	PruneOnUpdate bool `json:"pruneOnUpdate,omitempty" cbor:"4,keyasint,omitempty,omitzero"`
	// PruneDangling removes untagged/dangling images.
	PruneDangling bool `json:"pruneDangling,omitempty" cbor:"5,keyasint,omitempty,omitzero"`
	// IntervalHours is how often the scheduled cleaner runs. 0 = default (24h).
	IntervalHours int `json:"intervalHours,omitempty" cbor:"6,keyasint,omitempty,omitzero"`
}

// SecretFile is a single secret file to place on the device.
type SecretFile struct {
	ID      string `json:"id,omitempty" cbor:"1,keyasint,omitempty,omitzero"`
	Path    string `json:"path" cbor:"2,keyasint,omitempty,omitzero"`           // absolute path on the device
	Mode    uint32 `json:"mode,omitempty" cbor:"3,keyasint,omitempty,omitzero"` // permission bits, e.g. 0600
	UID     int    `json:"uid,omitempty" cbor:"4,keyasint,omitempty,omitzero"`
	GID     int    `json:"gid,omitempty" cbor:"5,keyasint,omitempty,omitzero"`
	SHA256  string `json:"sha256,omitempty" cbor:"6,keyasint,omitempty,omitzero"` // hex digest of Content
	Content []byte `json:"content,omitempty" cbor:"7,keyasint,omitempty,omitzero"`
}

// SecretFileStatus is the per-file apply outcome reported by the device.
// SHA256 is the hex sha256 of the content; for a sealed file the
// orgcontrol.SealedHash (never a plaintext hash).
type SecretFileStatus struct {
	ID        string    `json:"id,omitempty" cbor:"1,keyasint,omitempty,omitzero"`
	Path      string    `json:"path" cbor:"2,keyasint,omitempty,omitzero"`
	SHA256    string    `json:"sha256,omitempty" cbor:"3,keyasint,omitempty,omitzero"`
	State     string    `json:"state" cbor:"4,keyasint,omitempty,omitzero"` // "applied", "unchanged", "failed"
	Error     string    `json:"error,omitempty" cbor:"5,keyasint,omitempty,omitzero"`
	AppliedAt time.Time `json:"appliedAt,omitzero" cbor:"6,keyasint,omitempty,omitzero"`
}
