package compose

import (
	"fmt"
	"strings"

	"github.com/qdynamicsco/admrl-core/api/container"
	"github.com/qdynamicsco/admrl-core/api/imagesig"
)

// DesiredState mirrors container.Configuration.DesiredState on the wire.
// Kept as a plain string (not a named type) so it round-trips through CBOR
// and swagger without custom marshallers.
const (
	DesiredStateRunning = "RUNNING"
	DesiredStateStopped = "STOPPED"
)

// Port represents a port mapping.
type Port struct {
	// Container port number, from 1 to 65535.
	Port PortNumber `bson:"port" json:"port" swaggertype:"integer" example:"1234"`
	// Transport protocol; defaults to tcp when omitted.
	Protocol string `bson:"protocol" json:"protocol" enums:"tcp,udp" example:"tcp"`
}

// SpecV1 is the version-1 (single-container) configuration spec: the shape
// every configuration_versions row had before spec.version 2, and the shape
// the device wire (container.Configuration) is still rendered from for agents
// that predate multi-service sets. It is no longer the API or storage shape:
// see ConfigurationSpec (v2), MigrateSpecV1 and LegacyFromV2.
//
// NOTE: json omitempty is deliberately absent on the collection fields.
// The controller normalizes nil -> empty so the response emits [] / {} rather
// than null; omitempty would drop the key entirely and defeat that.
//
// DesiredState uses the camelCase JSON key "desiredState" on purpose: it is a
// pass-through of the device wire-protocol field
// (container.Configuration.DesiredState) rather than an Admiral-native field,
// so the name matches the agent contract exactly. Validate() upper-cases it and
// defaults it to RUNNING, so it is never empty once persisted.
type SpecV1 struct {
	// EdgeWire names container-only services; managed through configuration versions.
	EdgeWire *EdgeWireConfiguration `bson:"edgewire,omitempty" json:"edgewire,omitempty"`
	// Container image reference to pull and run.
	Image string `bson:"image" json:"image"`
	// Whether the workload should run or stop; defaults to RUNNING.
	DesiredState string `bson:"desired_state" json:"desiredState" enums:"RUNNING,STOPPED" example:"RUNNING"`
	// Command and arguments to run instead of the image default.
	Command []string `bson:"command,omitempty" json:"command"`
	// Environment variables supplied to the workload.
	Environment map[string]string `bson:"environment,omitempty" json:"environment"`
	// Additional filesystem mounts; devices accept tmpfs or sources under /dev.
	Mounts []Mount `bson:"mounts,omitempty" json:"mounts"`
	// Runtime options for the workload.
	Options ContainerOptions `bson:"options" json:"options"`
	// Named persistent volumes mounted into the workload.
	Volumes map[string]VolumeMount `bson:"volumes,omitempty" json:"volumes"`
	// Container ports to publish on the device.
	Ports []Port `bson:"ports,omitempty" json:"ports"`
	// Saved registry credential used to pull private images.
	RegistryCredentialID string `bson:"registry_credential_id,omitempty" json:"registry_credential_id,omitempty"`

	// Image-signature trust settings; inherits organisation and fleet requirements when omitted.
	SignaturePolicy *container.SignaturePolicy `bson:"signature_policy,omitempty" json:"signaturePolicy,omitempty"`
}

// SignaturePolicyField is the FieldError field name used for the configuration
// spec's signature policy.
const SignaturePolicyField = "spec.signaturePolicy"

// ValidateSignaturePolicy is the one validator for image-signature policies at
// every level (org default, fleet, configuration spec). It returns a
// *FieldError naming field, which the HTTP layer maps to a 400. A nil policy is
// valid (not enforced).
func ValidateSignaturePolicy(field string, pol *container.SignaturePolicy) error {
	if err := imagesig.ValidatePolicy(pol); err != nil {
		return &FieldError{Field: field, Message: err.Error()}
	}
	return nil
}

// Validate checks spec invariants and canonicalises a few fields (lowercases
// protocol, defaults it to tcp; upper-cases desiredState, defaults it to
// RUNNING). Returns *FieldError for caller-fixable problems so the HTTP layer
// can map it to 400.
func (s *SpecV1) Validate() error {
	if s == nil {
		return fieldErrorf("spec", "is required")
	}

	s.Image = strings.TrimSpace(s.Image)
	if s.Image == "" {
		return fieldErrorf("spec.image", "is required")
	}

	// desiredState: optional on input, canonicalised to RUNNING/STOPPED.
	// Empty means "unspecified" -> RUNNING, matching agent default behaviour.
	s.DesiredState = strings.ToUpper(strings.TrimSpace(s.DesiredState))
	switch s.DesiredState {
	case "":
		s.DesiredState = DesiredStateRunning
	case DesiredStateRunning, DesiredStateStopped:
		// ok
	default:
		return fieldErrorf("spec.desiredState",
			"must be %q or %q, got %q", DesiredStateRunning, DesiredStateStopped, s.DesiredState)
	}

	seen := make(map[string]int, len(s.Ports))
	for i := range s.Ports {
		p := &s.Ports[i]
		if p.Port == 0 {
			return fieldErrorf(fmt.Sprintf("spec.ports[%d].port", i),
				"must be an integer between 1 and 65535")
		}
		p.Protocol = strings.ToLower(strings.TrimSpace(p.Protocol))
		if p.Protocol == "" {
			p.Protocol = "tcp"
		}
		if p.Protocol != "tcp" && p.Protocol != "udp" {
			return fieldErrorf(fmt.Sprintf("spec.ports[%d].protocol", i),
				"must be \"tcp\" or \"udp\", got %q", p.Protocol)
		}
		key := p.Protocol + "/" + p.Port.String()
		if prev, dup := seen[key]; dup {
			return fieldErrorf(fmt.Sprintf("spec.ports[%d]", i),
				"duplicates spec.ports[%d] (%s)", prev, key)
		}
		seen[key] = i
	}

	if err := s.EdgeWire.Validate(); err != nil {
		return err
	}
	if err := ValidateSignaturePolicy(SignaturePolicyField, s.SignaturePolicy); err != nil {
		return err
	}

	return nil
}

// Mount represents a file system mount
type Mount struct {
	// Filesystem mount type, such as bind or tmpfs.
	Type string `bson:"type" json:"type" example:"bind"`
	// Mount source; non-tmpfs sources must be /dev or a path beneath it.
	Source string `bson:"source" json:"source"`
	// Mount path inside the container.
	Destination string `bson:"destination" json:"destination" example:"/data"`
	// Linux mount options, such as ro, rw, rbind, or mode=1777.
	Options []string `bson:"options,omitempty" json:"options,omitempty"`
}

// ContainerOptions defines container runtime options
type ContainerOptions struct {
	// Let the workload own the device screen and input instead of the status display.
	TTY bool `bson:"tty" json:"tty"`
	// Share host networking using network or net; other values have no effect on current devices.
	HostNamespaces []string `bson:"host_namespaces,omitempty" json:"host_namespaces,omitempty" enums:"network,net" example:"network"`
	// Request use of the host DNS resolver configuration.
	HostResolvconf bool `bson:"host_resolvconf" json:"host_resolvconf"`
	// Request use of the host hosts file.
	HostHostsFile bool `bson:"host_hosts_file" json:"host_hosts_file"`
	// Legacy privilege setting; not applied by current devices.
	NewPrivileges bool `bson:"new_privileges" json:"new_privileges"`
	// Legacy privileged-mode setting; not applied by current devices.
	Privileged bool `bson:"privileged" json:"privileged"`
	// Legacy parent-device setting; not applied by current devices.
	ParentCgroupDevices bool `bson:"parent_cgroup_devices" json:"parent_cgroup_devices"`
	// Legacy control-group path; not applied by current devices.
	Cgroup string `bson:"cgroup,omitempty" json:"cgroup,omitempty"`
	// Legacy paths to hide; current devices use their built-in path restrictions.
	MaskedPaths []string `bson:"masked_paths,omitempty" json:"masked_paths,omitempty"`
	// Legacy read-only paths; current devices use their built-in path restrictions.
	ReadonlyPaths []string `bson:"readonly_paths,omitempty" json:"readonly_paths,omitempty"`
	// Allow host devices instead of isolating device access.
	AllDevicesAllowed bool `bson:"all_devices_allowed" json:"all_devices_allowed"`
	// Legacy capability list; current devices use their built-in capabilities.
	Capabilities []string `bson:"capabilities" json:"capabilities"`
	// Legacy device list; not applied by current devices.
	Devices []string `bson:"devices" json:"devices,omitempty"`
	// Mount the container root filesystem read-only.
	ReadOnlyRoot bool `bson:"read_only_root" json:"read_only_root"`
	// Use a temporary writable root layer that is discarded when the workload stops.
	EphemeralRoot bool `bson:"ephemeral_root" json:"ephemeral_root"`
	// Image retention and scheduled cleanup settings.
	ImageCleaning *ImageCleaningPolicy `bson:"image_cleaning,omitempty" json:"image_cleaning,omitempty"`
	// Expose the host system D-Bus socket to the workload.
	ExposeDBus bool `bson:"expose_dbus" json:"exposeDBus"`
	// Stop the host Bluetooth service while the workload owns Bluetooth.
	DisableHostBluetooth bool `bson:"disable_host_bluetooth" json:"disableHostBluetooth"`
	// GPU runtime: admrl (Admiral Runtime, default when omitted) or cuda (Standard CUDA).
	GPURuntime string `bson:"gpu_runtime,omitempty" json:"gpuRuntime,omitempty"`
}

// VolumeMount represents a custom volume mount
type VolumeMount struct {
	// Host directory used as the persistent volume source.
	Source string `bson:"source" json:"source"`
	// Volume mount path inside the container.
	Destination string `bson:"destination" json:"destination" example:"/data"`
	// Linux mount options for the volume, such as rbind and rw.
	Options []string `bson:"options,omitempty" json:"options,omitempty"`
}

type ImageCleaningPolicy struct {
	// Allow unused images to be removed; false disables image removal.
	Enabled bool `bson:"enabled" json:"enabled"`
	// Number of recent image versions to retain, with at least one previous version kept for rollback.
	RetentionCount int `bson:"retention_count,omitempty" json:"retention_count,omitempty"`
	// Legacy age limit; current devices clean unneeded images regardless of age.
	MaxAgeDays int `bson:"max_age_days,omitempty" json:"max_age_days,omitempty"`
	// Legacy update-cleanup switch; current devices clean unneeded images automatically.
	PruneOnUpdate bool `bson:"prune_on_update,omitempty" json:"prune_on_update,omitempty"`
	// Legacy dangling-image switch; current devices clean unneeded images automatically.
	PruneDangling bool `bson:"prune_dangling,omitempty" json:"prune_dangling,omitempty"`
	// Hours between scheduled cleanup runs; defaults to 24 when zero.
	IntervalHours int `bson:"interval_hours,omitempty" json:"interval_hours,omitempty"`
}

// DefaultSpecV1 is the version-1 form of the default fleet configuration
// (a fleet without a configuration). GetDefaultConfigurationSpec is its v2
// migration; the device still receives exactly this through LegacyFromV2.
func DefaultSpecV1() *SpecV1 {
	return &SpecV1{
		Image:        "",
		DesiredState: DesiredStateRunning,
		Command:      []string{},
		Environment: map[string]string{
			"DISPLAY":    ":0",
			"XAUTHORITY": "/tmp/.Xauthority",
		},
		Mounts: []Mount{
			{
				Type:        "cgroup2",
				Source:      "cgroup2",
				Destination: "/sys/fs/cgroup",
				Options:     []string{"nosuid", "noexec", "nodev", "relatime", "rw"},
			},
			{
				Type:        "tmpfs",
				Source:      "tmpfs",
				Destination: "/tmp",
				Options:     []string{"nosuid", "nodev", "mode=1777"},
			},
			{
				Type:        "bind",
				Source:      "/dev",
				Destination: "/dev",
				Options:     []string{"nosuid", "noexec", "rbind", "rw"},
			},
			{
				Type:        "bind",
				Source:      "/lib/modules",
				Destination: "/lib/modules",
				Options:     []string{"rbind", "ro"},
			},
		},
		Options: ContainerOptions{
			TTY:                 true,
			HostNamespaces:      []string{"network"},
			HostResolvconf:      true,
			HostHostsFile:       true,
			NewPrivileges:       true,
			Privileged:          true,
			ParentCgroupDevices: true,
			Cgroup:              "",
			MaskedPaths:         []string{},
			ReadonlyPaths:       []string{},
			AllDevicesAllowed:   true,
			Capabilities:        []string{},
			ImageCleaning: &ImageCleaningPolicy{
				Enabled:        true,
				RetentionCount: 10,
				MaxAgeDays:     30,
				PruneOnUpdate:  true,
				PruneDangling:  true,
				IntervalHours:  24,
			},
		},
		Volumes: map[string]VolumeMount{
			"test": {
				Source:      "/admrl/testmnt",
				Destination: "/test",
				Options:     []string{"rbind", "rw"},
			},
		},
	}
}
