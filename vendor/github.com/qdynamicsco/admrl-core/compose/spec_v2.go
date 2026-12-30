package compose

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/qdynamicsco/admrl-core/api/container"
)

// SpecVersion2 is the spec.version of a multi-service configuration spec.
// A stored or submitted spec without a version is version 1 (SpecV1).
const SpecVersion2 = 2

// MigratedServiceName is the name MigrateSpecV1 gives the single service of a
// migrated version-1 configuration.
const MigratedServiceName = "app"

// SecretsAll in Service.Secrets selects every secret file in scope (the
// behaviour of every version-1 workload).
const SecretsAll = "*"

// ConfigurationSpec is the version-2 configuration spec: a set of services
// (compose-style) run as separate containers on one network. It is the API
// and storage shape of every configuration version; version-1 input and rows
// are migrated with MigrateSpecV1.
//
// JSON and BSON keys are the YAML keys of the documented spec. Collection
// fields carry no json omitempty, so responses emit {} / [] rather than
// dropping the key (see NormalizeForResponse).
type ConfigurationSpec struct {
	// Spec schema version; always 2.
	Version int `bson:"version" json:"version" enums:"2" example:"2"`
	// Whether the set should run or stop; defaults to RUNNING.
	DesiredState string `bson:"desiredState" json:"desiredState" enums:"RUNNING,STOPPED" example:"RUNNING"`
	// Set network; bridge (each service has its own network namespace on the device bridge) when omitted.
	Network *SetNetwork `bson:"network,omitempty" json:"network,omitempty"`
	// Services keyed by name; at least one.
	Services map[string]Service `bson:"services" json:"services"`
	// Set-level named volumes keyed by name; services attach them with volumes[].
	Volumes map[string]SetVolume `bson:"volumes,omitempty" json:"volumes"`
	// EdgeWire names container-only services; managed through configuration versions.
	EdgeWire *EdgeWireConfiguration `bson:"edgewire,omitempty" json:"edgewire,omitempty"`
	// Set-level runtime options.
	Options SetOptions `bson:"options" json:"options"`
	// Image-signature trust settings for every image in the set; inherits organisation and fleet requirements when omitted.
	SignaturePolicy *container.SignaturePolicy `bson:"signaturePolicy,omitempty" json:"signaturePolicy,omitempty"`
	// Managed, non-secret config files keyed by name; services mount them read-only with configs[].
	Configs map[string]SetConfig `bson:"configs,omitempty" json:"configs,omitempty"`

	// legacy holds version-1 detail that version 2 cannot express (exotic
	// host namespaces). Only MigrateSpecV1 sets it. It is never serialised:
	// configrepo stores a spec carrying it in its version-1 form, so the
	// device keeps receiving exactly what it did.
	legacy *legacyResidue
	// fromV1 records that the spec was submitted in the version-1 shape
	// (DecodeSpecJSON / UnmarshalJSON); the API answers with a Deprecation
	// header. Not serialised.
	fromV1 bool
}

// legacyResidue is version-1 detail preserved in memory only.
type legacyResidue struct {
	// HostNamespaces is the exact version-1 options.host_namespaces list when
	// it is not one of the canonical forms (absent, or exactly ["network"]).
	HostNamespaces []string
}

// SetNetwork is the set-level network configuration.
type SetNetwork struct {
	// bridge (default): each service has its own network namespace and IP on the device bridge, names resolve to peers. host: every service shares the host network namespace and names resolve to 127.0.0.1.
	Mode string `bson:"mode" json:"mode" enums:"bridge,host" example:"bridge"`
}

// Service is one container of the set.
type Service struct {
	// Container image reference to pull and run.
	Image string `bson:"image" json:"image" example:"ghcr.io/acme/web:1.4"`
	// Command and arguments to run instead of the image default.
	Command []string `bson:"command,omitempty" json:"command"`
	// Environment variables supplied to the service.
	Environment map[string]string `bson:"environment,omitempty" json:"environment"`
	// Container ports to publish on the device; host ports are unique per set.
	Ports []ServicePort `bson:"ports,omitempty" json:"ports"`
	// Additional filesystem mounts; devices accept tmpfs or sources under /dev.
	Mounts []Mount `bson:"mounts,omitempty" json:"mounts"`
	// Attachments of set-level named volumes.
	Volumes []ServiceVolume `bson:"volumes,omitempty" json:"volumes"`
	// Saved registry credential used to pull this service's image.
	RegistryCredentialID string `bson:"registryCredentialId,omitempty" json:"registryCredentialId,omitempty"`
	// Optional per-service limits; the set-level memory ceiling still applies.
	Resources *ServiceResources `bson:"resources,omitempty" json:"resources,omitempty"`
	// Services this one starts after, keyed by service name.
	DependsOn map[string]ServiceDependency `bson:"dependsOn,omitempty" json:"dependsOn,omitempty"`
	// Restart policy; always when omitted.
	Restart string `bson:"restart,omitempty" json:"restart,omitempty" enums:"always,on-failure,no" example:"always"`
	// Optional probe run on the device.
	Healthcheck *ServiceHealthcheck `bson:"healthcheck,omitempty" json:"healthcheck,omitempty"`
	// Secret-file paths this service sees; ["*"] means every file in scope; omitted means none.
	Secrets []string `bson:"secrets,omitempty" json:"secrets"`
	// Let this service own the device screen and input; at most one service per set.
	TTY bool `bson:"tty" json:"tty"`
	// Mount the service root filesystem read-only.
	ReadOnlyRoot bool `bson:"readOnlyRoot" json:"readOnlyRoot"`
	// Use a temporary writable root layer that is discarded when the service stops.
	EphemeralRoot bool `bson:"ephemeralRoot" json:"ephemeralRoot"`

	// Compose round-trip fields (each needs an agent feature; see RequiredFeatures).

	// Arguments replacing the image CMD; the image ENTRYPOINT is kept. Mutually exclusive with command.
	Args []string `bson:"args,omitempty" json:"args,omitempty"`
	// User to run as: uid[:gid] or name[:group], resolved in the image.
	User string `bson:"user,omitempty" json:"user,omitempty" example:"472"`
	// Supplementary groups (names or gids).
	GroupAdd []string `bson:"groupAdd,omitempty" json:"groupAdd,omitempty"`
	// Absolute working directory of the process.
	WorkingDir string `bson:"workingDir,omitempty" json:"workingDir,omitempty" example:"/usr/src/app"`
	// root (default): run as root in /; image: honour the image USER, WORKDIR and STOPSIGNAL.
	ProcessDefaults string `bson:"processDefaults,omitempty" json:"processDefaults,omitempty" enums:"root,image"`
	// UTS host name (an RFC 1123 label); defaults to the container id.
	Hostname string `bson:"hostname,omitempty" json:"hostname,omitempty"`
	// Extra names of this service in the set hosts file.
	Aliases []string `bson:"aliases,omitempty" json:"aliases,omitempty"`
	// Extra hosts-file entries.
	ExtraHosts []ServiceExtraHost `bson:"extraHosts,omitempty" json:"extraHosts,omitempty"`
	// Per-service resolver configuration (overrides hostResolv for this service).
	DNS *ServiceDNS `bson:"dns,omitempty" json:"dns,omitempty"`
	// Container labels (OCI annotations and log labels).
	Labels map[string]string `bson:"labels,omitempty" json:"labels,omitempty"`
	// Consecutive failed restarts before the service stays down; 0 = unlimited. Only with restart on-failure.
	RestartMaxAttempts int `bson:"restartMaxAttempts,omitempty" json:"restartMaxAttempts,omitempty"`
	// Run with every capability and device (host access; gated by the fleet security policy).
	Privileged bool `bson:"privileged,omitempty" json:"privileged,omitempty"`
	// Capabilities added to the default set (CAP_* or ALL).
	CapAdd []string `bson:"capAdd,omitempty" json:"capAdd,omitempty"`
	// Capabilities removed from the default set (CAP_* or ALL).
	CapDrop []string `bson:"capDrop,omitempty" json:"capDrop,omitempty"`
	// Host device nodes exposed to the service (sources under /dev).
	Devices []ServiceDevice `bson:"devices,omitempty" json:"devices,omitempty"`
	// Resource limits by rlimit name (nofile, nproc, ...).
	Ulimits map[string]ServiceUlimit `bson:"ulimits,omitempty" json:"ulimits,omitempty"`
	// Namespaced kernel parameters.
	Sysctls map[string]string `bson:"sysctls,omitempty" json:"sysctls,omitempty"`
	// Size of /dev/shm as a quantity (512Mi).
	ShmSize string `bson:"shmSize,omitempty" json:"shmSize,omitempty" example:"512Mi"`
	// Share memory with other services: "shareable" lets others join this service's IPC namespace and /dev/shm, "service:<name>" joins <name>'s (and takes its shmSize). Empty is private. Compose: ipc.
	IPC string `bson:"ipc,omitempty" json:"ipc,omitempty" example:"service:camera"`
	// Signal that stops the service (SIGTERM when omitted).
	StopSignal string `bson:"stopSignal,omitempty" json:"stopSignal,omitempty" example:"SIGTERM"`
	// Wait before SIGKILL, whole seconds (10s when omitted).
	StopGracePeriod string `bson:"stopGracePeriod,omitempty" json:"stopGracePeriod,omitempty" example:"30s"`
	// Run an init process that reaps zombies as PID 1.
	Init bool `bson:"init,omitempty" json:"init,omitempty"`
	// Set-level config files mounted read-only into this service.
	Configs []ServiceConfig `bson:"configs,omitempty" json:"configs,omitempty"`
	// Run the image's systemd as PID 1 (a captured OS from device onboard): tmpfs /run and /tmp, a delegated cgroup and SIGRTMIN+3 as the default stop signal. Needs a writable root. Compose: x-admrl.systemd.
	Systemd bool `bson:"systemd,omitempty" json:"systemd,omitempty"`
	// Let the workload scan and manage the device's Wi-Fi through the agent's socket: read (scan, status, saved networks) or config (also join and forget). Needs the fleet host-access policy to allow it. Compose: x-admrl.wifi.
	Wifi string `bson:"wifi,omitempty" json:"wifi,omitempty" enums:"read,config" example:"read"`
	// Override the configuration GPU runtime for this service: admrl (Admiral Runtime) or cuda (Standard CUDA). Empty inherits options.gpuRuntime (default Admiral Runtime). Compose: x-admrl.gpuRuntime.
	GPURuntime string `bson:"gpuRuntime,omitempty" json:"gpuRuntime,omitempty" enums:"admrl,cuda" example:"admrl"`
	// Let the workload tell the agent when the device must not restart or replace it, for example while a robot is on a mission. Updates install and wait. Compose: x-admrl.updateHold.
	UpdateHold bool `bson:"updateHold,omitempty" json:"updateHold,omitempty"`
	// Stop every process of the service from gaining rights through a setuid program or file capabilities, such as sudo. Compose: security_opt no-new-privileges.
	NoNewPrivileges bool `bson:"noNewPrivileges,omitempty" json:"noNewPrivileges,omitempty"`
}

// ServicePort publishes a container port of one service.
type ServicePort struct {
	// Container port number, from 1 to 65535.
	Port PortNumber `bson:"port" json:"port" swaggertype:"integer" example:"8080"`
	// Transport protocol; defaults to tcp when omitted.
	Protocol string `bson:"protocol" json:"protocol" enums:"tcp,udp" example:"tcp"`
	// Published host port; defaults to port. Unique per (protocol, hostPort) in the set.
	HostPort PortNumber `bson:"hostPort,omitempty" json:"hostPort,omitempty" swaggertype:"integer" example:"80"`
}

// ServiceVolume attaches a set-level named volume to a service.
type ServiceVolume struct {
	// Name of a volume in the set's volumes.
	Name string `bson:"name" json:"name" example:"data"`
	// Mount path inside the container.
	Destination string `bson:"destination" json:"destination" example:"/var/lib/web"`
	// Mount the volume read-only in this service.
	ReadOnly bool `bson:"readOnly,omitempty" json:"readOnly,omitempty"`
}

// SetVolume is a set-level named persistent volume.
type SetVolume struct {
	// Legacy host source directory carried over from version-1 volumes; devices key volumes by name.
	Source string `bson:"source,omitempty" json:"source,omitempty"`
	// Linux mount options for the volume, such as rbind and rw. "ro" makes every attachment read-only.
	Options []string `bson:"options,omitempty" json:"options,omitempty"`
	// Snapshot (backup) policy of the volume.
	Backup *VolumeBackup `bson:"backup,omitempty" json:"backup,omitempty"`
}

// VolumeBackup is the backup policy of a named volume.
type VolumeBackup struct {
	// Take backup snapshots of the volume.
	Enabled bool `bson:"enabled" json:"enabled"`
}

// ServiceResources are per-service limits.
type ServiceResources struct {
	// Memory limit as a quantity: bytes, or with a K/M/G/T or Ki/Mi/Gi/Ti suffix.
	Memory string `bson:"memory,omitempty" json:"memory,omitempty" example:"512Mi"`
	// CPU limit as a decimal number of CPUs (at most 3 decimals).
	CPUs string `bson:"cpus,omitempty" json:"cpus,omitempty" example:"1.5"`
	// Maximum number of processes.
	Pids int64 `bson:"pids,omitempty" json:"pids,omitempty" example:"256"`
	// Memory the service is protected from reclaim below (memory.low), as a quantity.
	MemoryReservation string `bson:"memoryReservation,omitempty" json:"memoryReservation,omitempty" example:"128Mi"`
}

// ServiceDependency orders a service after another one.
type ServiceDependency struct {
	// service_started (default) waits for the target to run; service_healthy waits for its first healthcheck pass; service_completed_successfully waits for it to exit 0.
	Condition string `bson:"condition,omitempty" json:"condition,omitempty" enums:"service_started,service_healthy,service_completed_successfully" example:"service_started"`
}

// ServiceHealthcheck is a per-service probe run on the device.
type ServiceHealthcheck struct {
	// ["CMD", arg...] (exec form) or ["CMD-SHELL", "command"] (run via /bin/sh -c).
	Test []string `bson:"test" json:"test"`
	// Time between probes, whole seconds (for example 30s); at least 5s.
	Interval string `bson:"interval,omitempty" json:"interval,omitempty" example:"30s"`
	// Probe timeout, whole seconds; at most the interval.
	Timeout string `bson:"timeout,omitempty" json:"timeout,omitempty" example:"5s"`
	// Consecutive failures before the service is unhealthy.
	Retries int `bson:"retries,omitempty" json:"retries,omitempty" example:"3"`
	// Failures inside the start period do not count, whole seconds.
	StartPeriod string `bson:"startPeriod,omitempty" json:"startPeriod,omitempty" example:"20s"`
	// restart (default): restart an unhealthy service; none: report only.
	OnUnhealthy string `bson:"onUnhealthy,omitempty" json:"onUnhealthy,omitempty" enums:"restart,none"`
}

// SetOptions are the set-level runtime options.
type SetOptions struct {
	// Use the host DNS resolver configuration.
	HostResolv bool `bson:"hostResolv" json:"hostResolv"`
	// Append the host hosts file to the set's hosts file.
	HostHosts bool `bson:"hostHosts" json:"hostHosts"`
	// Isolate device access instead of allowing host devices.
	IsolateDevices bool `bson:"isolateDevices" json:"isolateDevices"`
	// Expose the host system D-Bus socket to the services.
	ExposeDBus bool `bson:"exposeDBus" json:"exposeDBus"`
	// Stop the host Bluetooth service while the set owns Bluetooth.
	DisableHostBluetooth bool `bson:"disableHostBluetooth" json:"disableHostBluetooth"`
	// GPU runtime for services that do not override it: admrl (Admiral Runtime, default when omitted) or cuda (Standard CUDA).
	GPURuntime string `bson:"gpuRuntime,omitempty" json:"gpuRuntime,omitempty" enums:"admrl,cuda" example:"admrl"`
	// Image retention and scheduled cleanup settings.
	ImageCleaning *SetImageCleaning `bson:"imageCleaning,omitempty" json:"imageCleaning,omitempty"`

	// Legacy privilege setting; not applied by current devices.
	NewPrivileges bool `bson:"newPrivileges" json:"newPrivileges"`
	// Legacy privileged-mode setting; not applied by current devices.
	Privileged bool `bson:"privileged" json:"privileged"`
	// Legacy parent-device setting; not applied by current devices.
	ParentCgroupDevices bool `bson:"parentCgroupDevices" json:"parentCgroupDevices"`
	// Legacy control-group path; not applied by current devices.
	Cgroup string `bson:"cgroup,omitempty" json:"cgroup,omitempty"`
	// Legacy paths to hide; current devices use their built-in path restrictions.
	MaskedPaths []string `bson:"maskedPaths,omitempty" json:"maskedPaths,omitempty"`
	// Legacy read-only paths; current devices use their built-in path restrictions.
	ReadonlyPaths []string `bson:"readonlyPaths,omitempty" json:"readonlyPaths,omitempty"`
	// Legacy capability list; current devices use their built-in capabilities.
	Capabilities []string `bson:"capabilities" json:"capabilities"`
	// Legacy device list; not applied by current devices.
	Devices []string `bson:"devices" json:"devices"`
}

// SetImageCleaning is the set-level image retention policy.
type SetImageCleaning struct {
	// Allow unused images to be removed; false disables image removal.
	Enabled bool `bson:"enabled" json:"enabled"`
	// Number of recent image versions to retain, with at least one previous version kept for rollback.
	RetentionCount int `bson:"retentionCount,omitempty" json:"retentionCount,omitempty"`
	// Legacy age limit; current devices clean unneeded images regardless of age.
	MaxAgeDays int `bson:"maxAgeDays,omitempty" json:"maxAgeDays,omitempty"`
	// Legacy update-cleanup switch; current devices clean unneeded images automatically.
	PruneOnUpdate bool `bson:"pruneOnUpdate,omitempty" json:"pruneOnUpdate,omitempty"`
	// Legacy dangling-image switch; current devices clean unneeded images automatically.
	PruneDangling bool `bson:"pruneDangling,omitempty" json:"pruneDangling,omitempty"`
	// Hours between scheduled cleanup runs; defaults to 24 when zero.
	IntervalHours int `bson:"intervalHours,omitempty" json:"intervalHours,omitempty"`
}

// SubmittedAsV1 reports whether the spec was decoded from the version-1
// shape (the API then answers with a Deprecation header).
func (s *ConfigurationSpec) SubmittedAsV1() bool { return s != nil && s.fromV1 }

// HasLegacyResidue reports whether the spec carries version-1 detail that
// version 2 cannot store (the row stays version 1 on disk).
func (s *ConfigurationSpec) HasLegacyResidue() bool { return s != nil && s.legacy != nil }

// ExtraHostNamespaces lists the version-1 host namespaces other than the
// network one ("network"/"net", which is network.mode host) that a stored
// version-1 row kept (pid, ipc, ...). Version 2 has no field for them.
func (s *ConfigurationSpec) ExtraHostNamespaces() []string {
	if s == nil || s.legacy == nil {
		return nil
	}
	var out []string
	for _, ns := range s.legacy.HostNamespaces {
		if ns != "network" && ns != "net" {
			out = append(out, ns)
		}
	}
	return out
}

// EffectiveNetworkMode is the set network mode, bridge when unset.
func (s *ConfigurationSpec) EffectiveNetworkMode() string {
	if s == nil || s.Network == nil || s.Network.Mode == "" {
		return container.NetworkModeBridge
	}
	return s.Network.Mode
}

// ServiceNames returns the service names in sorted order.
func (s *ConfigurationSpec) ServiceNames() []string {
	if s == nil {
		return nil
	}
	names := make([]string, 0, len(s.Services))
	for n := range s.Services {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// SoleService returns the only service of a single-service set.
func (s *ConfigurationSpec) SoleService() (string, *Service, bool) {
	if s == nil || len(s.Services) != 1 {
		return "", nil, false
	}
	for n := range s.Services {
		svc := s.Services[n]
		return n, &svc, true
	}
	return "", nil, false
}

// Images returns every service image, in service-name order.
func (s *ConfigurationSpec) Images() []string {
	var out []string
	for _, n := range s.ServiceNames() {
		out = append(out, s.Services[n].Image)
	}
	return out
}

// UnmarshalJSON decodes a version-2 spec strictly (unknown keys are errors,
// matching the configuration write endpoints). A body without "version" is
// a version-1 spec: it is decoded strictly as SpecV1 and migrated, and the
// spec remembers it (SubmittedAsV1). A version-1 spec the migration rejects
// fails the decode with a *FieldError.
func (s *ConfigurationSpec) UnmarshalJSON(b []byte) error {
	var probe struct {
		Version *json.RawMessage `json:"version"`
	}
	if err := json.Unmarshal(b, &probe); err != nil {
		return err
	}
	if probe.Version == nil || string(*probe.Version) == "null" {
		var v1 SpecV1
		if err := strictJSON(b, &v1); err != nil {
			return err
		}
		v2, rep := MigrateSpecV1(&v1)
		if err := rep.Err(); err != nil {
			return err
		}
		*s = *v2
		// API input is a new version: canonicalise aliases ("net") instead
		// of keeping the stored-row residue.
		s.legacy = nil
		s.fromV1 = true
		return nil
	}
	var ver int
	if err := json.Unmarshal(*probe.Version, &ver); err != nil || ver != SpecVersion2 {
		return fieldErrorf("spec.version", "must be %d (omit it only for the deprecated version-1 shape), got %s", SpecVersion2, string(*probe.Version))
	}
	type plain ConfigurationSpec
	var v plain
	if err := strictJSON(b, &v); err != nil {
		return err
	}
	*s = ConfigurationSpec(v)
	return nil
}

func strictJSON(b []byte, dst any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(dst); err != nil {
		return err
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return fieldErrorf("spec", "must contain one object")
	}
	return nil
}

// NormalizeForResponse replaces nil collections with empty ones so JSON
// responses emit {} / [] rather than null (the v2 counterpart of the
// controller's version-1 normalisation).
func (s *ConfigurationSpec) NormalizeForResponse() {
	if s == nil {
		return
	}
	if s.Services == nil {
		s.Services = map[string]Service{}
	}
	if s.Volumes == nil {
		s.Volumes = map[string]SetVolume{}
	}
	if s.Options.Capabilities == nil {
		s.Options.Capabilities = []string{}
	}
	if s.Options.Devices == nil {
		s.Options.Devices = []string{}
	}
	for n, svc := range s.Services {
		if svc.Command == nil {
			svc.Command = []string{}
		}
		if svc.Environment == nil {
			svc.Environment = map[string]string{}
		}
		if svc.Ports == nil {
			svc.Ports = []ServicePort{}
		}
		if svc.Mounts == nil {
			svc.Mounts = []Mount{}
		}
		if svc.Volumes == nil {
			svc.Volumes = []ServiceVolume{}
		}
		if svc.Secrets == nil {
			svc.Secrets = []string{}
		}
		s.Services[n] = svc
	}
}

// Validate checks the version-2 invariants (the container.ServiceSet rules
// plus the backend-only ones) and canonicalises a few fields (version,
// desiredState, port protocols, image whitespace). Returns *FieldError.
// Rules that need data outside the spec are separate: SecretWarnings
// (secret files in scope) and ValidateMemoryCeiling (device memory).
func (s *ConfigurationSpec) Validate() error {
	if s == nil {
		return fieldErrorf("spec", "is required")
	}
	if err := s.validateCounts(); err != nil {
		return err
	}
	if s.Version == 0 {
		s.Version = SpecVersion2
	}
	if s.Version != SpecVersion2 {
		return fieldErrorf("spec.version", "must be %d, got %d", SpecVersion2, s.Version)
	}
	s.DesiredState = strings.ToUpper(strings.TrimSpace(s.DesiredState))
	switch s.DesiredState {
	case "":
		s.DesiredState = DesiredStateRunning
	case DesiredStateRunning, DesiredStateStopped:
	default:
		return fieldErrorf("spec.desiredState", "must be %q or %q, got %q", DesiredStateRunning, DesiredStateStopped, s.DesiredState)
	}
	if s.Network != nil {
		switch s.Network.Mode {
		case "", container.NetworkModeBridge, container.NetworkModeHost:
		default:
			return fieldErrorf("spec.network.mode", "must be %q or %q, got %q", container.NetworkModeBridge, container.NetworkModeHost, s.Network.Mode)
		}
	}
	if len(s.Services) == 0 {
		return fieldErrorf("spec.services", "at least one service is required")
	}
	for name := range s.Volumes {
		if strings.TrimSpace(name) == "" {
			return fieldErrorf("spec.volumes", "volume names must not be empty")
		}
	}

	type portKey struct {
		proto string
		port  PortNumber
	}
	hostPorts := map[portKey]string{}
	containerPorts := map[portKey]string{}
	host := s.EffectiveNetworkMode() == container.NetworkModeHost
	var ttys []string
	for _, name := range s.ServiceNames() {
		f := "spec.services." + name
		if err := container.ValidateServiceName(name); err != nil {
			return fieldErrorf(f, "%v", err)
		}
		svc := s.Services[name]
		svc.Image = strings.TrimSpace(svc.Image)
		if svc.Image == "" {
			return fieldErrorf(f+".image", "is required")
		}
		for i := range svc.Ports {
			p := &svc.Ports[i]
			pf := fmt.Sprintf("%s.ports[%d]", f, i)
			if p.Port == 0 {
				return fieldErrorf(pf+".port", "must be an integer between 1 and 65535")
			}
			p.Protocol = strings.ToLower(strings.TrimSpace(p.Protocol))
			if p.Protocol == "" {
				p.Protocol = "tcp"
			}
			if p.Protocol != "tcp" && p.Protocol != "udp" {
				return fieldErrorf(pf+".protocol", "must be \"tcp\" or \"udp\", got %q", p.Protocol)
			}
			hp := p.HostPort
			if hp == 0 {
				hp = p.Port
			}
			hk := portKey{p.Protocol, hp}
			if other, dup := hostPorts[hk]; dup {
				return fieldErrorf(pf, "host port %s/%s is already published by service %q", hp.String(), p.Protocol, other)
			}
			hostPorts[hk] = name
			if host {
				ck := portKey{p.Protocol, p.Port}
				if other, dup := containerPorts[ck]; dup {
					return fieldErrorf(pf, "port %s/%s is already used by service %q (host network mode shares one port space)", p.Port.String(), p.Protocol, other)
				}
				containerPorts[ck] = name
			}
		}
		seenVol := map[string]bool{}
		for i, vm := range svc.Volumes {
			vf := fmt.Sprintf("%s.volumes[%d]", f, i)
			vol, ok := s.Volumes[vm.Name]
			if !ok {
				return fieldErrorf(vf+".name", "volume %q is not defined in spec.volumes", vm.Name)
			}
			if !strings.HasPrefix(vm.Destination, "/") {
				return fieldErrorf(vf+".destination", "must be an absolute path, got %q", vm.Destination)
			}
			if seenVol[vm.Name] {
				return fieldErrorf(vf+".name", "volume %q is attached twice", vm.Name)
			}
			seenVol[vm.Name] = true
			if slices.Contains(vol.Options, "ro") && !vm.ReadOnly {
				return fieldErrorf(vf+".readOnly", "must be true: spec.volumes.%s.options contains \"ro\"", vm.Name)
			}
		}
		if err := validateSecrets(f+".secrets", svc.Secrets); err != nil {
			return err
		}
		if svc.Resources != nil && svc.Resources.Memory != "" {
			n, err := ParseMemory(svc.Resources.Memory)
			if err != nil {
				return fieldErrorf(f+".resources.memory", "%v", err)
			}
			if n < MinServiceMemoryBytes {
				return fieldErrorf(f+".resources.memory", "must be at least %d bytes (4Mi), got %d", MinServiceMemoryBytes, n)
			}
			if n > MaxServiceMemoryBytes {
				return fieldErrorf(f+".resources.memory", "must be at most %d bytes (1Ti), got %d", MaxServiceMemoryBytes, n)
			}
		}
		if svc.Healthcheck != nil {
			if _, err := svc.Healthcheck.wire(); err != nil {
				return fieldErrorf(f+".healthcheck", "%v", err)
			}
		}
		if svc.TTY {
			ttys = append(ttys, name)
		}
		if !container.ValidGPURuntime(svc.GPURuntime) {
			return fieldErrorf(f+".gpuRuntime", "must be %q or %q, got %q", container.GPURuntimeAdmiral, container.GPURuntimeCUDA, svc.GPURuntime)
		}
		if err := svc.validateComposeFields(f); err != nil {
			return err
		}
		s.Services[name] = svc
	}
	if len(ttys) > 1 {
		return fieldErrorf("spec.services", "at most one service may set tty, got %s", strings.Join(ttys, ", "))
	}
	if !container.ValidGPURuntime(s.Options.GPURuntime) {
		return fieldErrorf("spec.options.gpuRuntime", "must be %q or %q, got %q", container.GPURuntimeAdmiral, container.GPURuntimeCUDA, s.Options.GPURuntime)
	}
	if err := s.EdgeWire.Validate(); err != nil {
		return err
	}
	if s.EdgeWire != nil {
		for i, e := range s.EdgeWire.Services {
			ef := fmt.Sprintf("spec.edgewire.services[%d].service", i)
			if e.Service == "" {
				if len(s.Services) > 1 {
					return fieldErrorf(ef, "is required when the set has more than one service")
				}
				continue
			}
			if _, ok := s.Services[e.Service]; !ok {
				return fieldErrorf(ef, "unknown service %q", e.Service)
			}
		}
	}
	if err := ValidateSignaturePolicy(SignaturePolicyField, s.SignaturePolicy); err != nil {
		return err
	}
	if err := s.validateConfigs(); err != nil {
		return err
	}
	// The wire type is the single source of the set rules shared with the
	// device (dependsOn targets and cycles, healthcheck conditions, restart
	// policy). Anything the precise checks above missed fails here.
	set, err := s.validationSet()
	if err != nil {
		return err
	}
	if err := set.Validate(); err != nil {
		return fieldErrorf("spec.services", "%v", err)
	}
	return nil
}

// validateSecrets: "*" alone, or absolute secret-file paths without duplicates.
func validateSecrets(field string, secrets []string) error {
	seen := map[string]bool{}
	for i, p := range secrets {
		switch {
		case p == SecretsAll:
			if len(secrets) != 1 {
				return fieldErrorf(field, "%q must be the only entry", SecretsAll)
			}
		case !strings.HasPrefix(p, "/"):
			return fieldErrorf(fmt.Sprintf("%s[%d]", field, i), "must be an absolute secret-file path or %q, got %q", SecretsAll, p)
		}
		if seen[p] {
			return fieldErrorf(fmt.Sprintf("%s[%d]", field, i), "duplicate path %q", p)
		}
		seen[p] = true
	}
	return nil
}

// SecretWarnings lists every services.<n>.secrets path that matches no
// secret file in scope (the configuration's and, at render time, the
// device's). A warning, not an error: device-scoped files can be added later.
func (s *ConfigurationSpec) SecretWarnings(inScope []string) []string {
	have := map[string]bool{}
	for _, p := range inScope {
		have[p] = true
	}
	var out []string
	for _, n := range s.ServiceNames() {
		for _, p := range s.Services[n].Secrets {
			if p != SecretsAll && !have[p] {
				out = append(out, fmt.Sprintf("spec.services.%s.secrets: no secret file %q in scope yet", n, p))
			}
		}
	}
	return out
}

// ValidateMemoryCeiling checks every services.<n>.resources.memory against
// the set ceiling (the device's host-sized workload limit), which only the
// render path knows.
func (s *ConfigurationSpec) ValidateMemoryCeiling(ceilingBytes int64) error {
	for _, n := range s.ServiceNames() {
		r := s.Services[n].Resources
		if r == nil || r.Memory == "" {
			continue
		}
		b, err := ParseMemory(r.Memory)
		if err != nil {
			return fieldErrorf("spec.services."+n+".resources.memory", "%v", err)
		}
		if ceilingBytes > 0 && b >= ceilingBytes {
			return fieldErrorf("spec.services."+n+".resources.memory", "%d bytes is not below the set ceiling of %d bytes", b, ceilingBytes)
		}
	}
	return nil
}

// validationSet converts the spec to the wire set for container.ServiceSet
// rule checks only (WireSet without topological ordering).
func (s *ConfigurationSpec) validationSet() (container.ServiceSet, error) {
	set, err := s.wireSet()
	if err != nil {
		return container.ServiceSet{}, err
	}
	return *set, nil
}

// Wire is the device wire form of the healthcheck (whole seconds), validated.
func (h *ServiceHealthcheck) Wire() (*container.Healthcheck, error) { return h.wire() }

// wire converts durations ("30s") to the wire's whole seconds.
func (h *ServiceHealthcheck) wire() (*container.Healthcheck, error) {
	sec := func(name, v string) (int, error) {
		if v == "" {
			return 0, nil
		}
		d, err := time.ParseDuration(v)
		if err != nil {
			return 0, fmt.Errorf("%s: %q is not a duration such as 30s", name, v)
		}
		if d <= 0 || d%time.Second != 0 {
			return 0, fmt.Errorf("%s: %q must be a positive whole number of seconds", name, v)
		}
		return int(d / time.Second), nil
	}
	out := &container.Healthcheck{Test: slices.Clone(h.Test), Retries: h.Retries, OnUnhealthy: h.OnUnhealthy}
	var err error
	if out.IntervalSeconds, err = sec("interval", h.Interval); err != nil {
		return nil, err
	}
	if out.TimeoutSeconds, err = sec("timeout", h.Timeout); err != nil {
		return nil, err
	}
	if out.StartPeriodSeconds, err = sec("startPeriod", h.StartPeriod); err != nil {
		return nil, err
	}
	if err := out.Validate(); err != nil {
		return nil, err
	}
	return out, nil
}

// ErrSpecVersion is returned for stored specs of an unknown version.
var ErrSpecVersion = errors.New("configuration spec: unknown spec.version")
