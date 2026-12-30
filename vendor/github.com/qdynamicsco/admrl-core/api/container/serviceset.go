package container

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

// This file is the wire contract for multi-service workloads (compose-style
// sets). Additive only: every new field on an existing type lives in api.go at
// the next free CBOR key, and every type here numbers its keys from 1 in field
// order. Never renumber; append only.
//
// Services are addressed by name. Container id = <instanceID>-<service>.

// Workload (and set) states reported in ContainerStatus.State. For a set the
// value is the set state: RUNNING when every service that should run is
// running (and healthy if it has a healthcheck); CRASHING when any service is
// in restart backoff; DEGRADED when a service is down without backoff (for
// example restart "no" exited non-zero) and nothing is crashing.
const (
	WorkloadStateRunning  = "RUNNING"
	WorkloadStateStopped  = "STOPPED"
	WorkloadStateError    = "ERROR"
	WorkloadStateCrashing = "CRASHING"
	WorkloadStateStaging  = "STAGING"
	WorkloadStateStaged   = "STAGED"
	WorkloadStateDegraded = "DEGRADED"
)

// Service restart policies (Service.Restart). Empty means RestartAlways, which
// is the behaviour of every pre-set workload; see Service.EffectiveRestart.
const (
	RestartAlways    = "always"
	RestartOnFailure = "on-failure"
	RestartNo        = "no"
)

// Dependency conditions (Dependency.Condition). Empty means DependencyStarted.
const (
	DependencyStarted = "service_started"
	DependencyHealthy = "service_healthy"
	// DependencyCompleted waits for the target to exit 0. The target must not
	// be RestartAlways (explicitly or by default).
	DependencyCompleted = "service_completed_successfully"
)

// Set network modes (SetNetwork.Mode). Empty means NetworkModeBridge. In host
// mode every service shares the host network namespace and peer names resolve
// to 127.0.0.1.
const (
	NetworkModeBridge = "bridge"
	NetworkModeHost   = "host"
)

// Service health states (ServiceHealth.Status).
const (
	HealthStarting  = "starting"
	HealthHealthy   = "healthy"
	HealthUnhealthy = "unhealthy"
)

// Service name rules.
const (
	// MaxServiceNameLen is the longest valid service name.
	MaxServiceNameLen = 32
	// ServiceNamePattern is the grammar of a service name.
	ServiceNamePattern = `^[a-z][a-z0-9_-]{0,31}$`
)

// Healthcheck limits and defaults, in seconds (the wire carries whole seconds,
// like state's *Seconds fields, not time.Duration nanoseconds).
const (
	MinHealthcheckIntervalSeconds     = 5
	DefaultHealthcheckIntervalSeconds = 30
	DefaultHealthcheckTimeoutSeconds  = 5
	DefaultHealthcheckRetries         = 3
	// MaxHealthOutputBytes caps ServiceHealth.Last.
	MaxHealthOutputBytes = 1024
)

// Healthcheck test forms (Healthcheck.Test[0]).
const (
	HealthTestCmd      = "CMD"
	HealthTestCmdShell = "CMD-SHELL"
)

var serviceNameRe = regexp.MustCompile(ServiceNamePattern)

// ReservedServiceNames are not valid service names: they are EdgeWire targets.
func ReservedServiceNames() []string { return []string{"debug", "exec", "ssh"} }

func isReservedServiceName(name string) bool {
	for _, r := range ReservedServiceNames() {
		if name == r {
			return true
		}
	}
	return false
}

// ValidateServiceName checks the name grammar and the reserved names.
func ValidateServiceName(name string) error {
	if !serviceNameRe.MatchString(name) {
		return fmt.Errorf("name %q: must match %s", name, ServiceNamePattern)
	}
	if isReservedServiceName(name) {
		return fmt.Errorf("name %q: reserved", name)
	}
	return nil
}

// ServiceSet is the workload of one device instance: several services run as
// separate containers on one network, with start order and restart policy.
// Identified by (ConfigurationName, Version) exactly like Configuration.
type ServiceSet struct {
	ConfigurationName string    `json:"configurationName,omitempty" cbor:"1,keyasint,omitempty,omitzero"`
	Version           int       `json:"version,omitempty" cbor:"2,keyasint,omitempty,omitzero"`
	UpdatedAt         time.Time `json:"updatedAt,omitzero" cbor:"3,keyasint,omitempty,omitzero"`
	DesiredState      string    `json:"desiredState,omitempty" cbor:"4,keyasint,omitempty,omitzero"` // "RUNNING" (default) or "STOPPED"
	// StageOnly pre-pulls every image and prepares resources without
	// activating, as Configuration.StageOnly.
	StageOnly bool `json:"stageOnly,omitempty" cbor:"5,keyasint,omitempty,omitzero"`
	// Services is emitted by the backend in dependency order; the agent
	// re-sorts (TopoOrder) and re-validates.
	Services []Service `json:"services,omitempty" cbor:"6,keyasint,omitempty,omitzero"`
	// Volumes are the set-level named volumes, keyed by name. Volume.Destination
	// is unused here; services attach them with VolumeMounts.
	Volumes map[string]Volume `json:"volumes,omitempty" cbor:"7,keyasint,omitempty,omitzero"`
	Network *SetNetwork       `json:"network,omitempty" cbor:"8,keyasint,omitempty,omitzero"`
	// Options is the set-level subset of Options. Interactive, ReadOnlyRoot and
	// EphemeralRoot are per service and ignored here.
	Options *Options `json:"options,omitempty" cbor:"9,keyasint,omitempty,omitzero"`
	// Signature applies to every image in the set.
	Signature *SignaturePolicy `json:"signature,omitempty" cbor:"10,keyasint,omitempty,omitzero"`
	// SecretFiles carry content only on the device-private subject, as
	// Configuration.SecretFiles. Services select them with Service.Secrets.
	SecretFiles []SecretFile           `json:"secretFiles,omitempty" cbor:"11,keyasint,omitempty,omitzero"`
	EdgeWire    *EdgeWireConfiguration `json:"edgewire,omitempty" cbor:"12,keyasint,omitempty,omitzero"`
	// ConfigFiles are managed, non-secret config files (compose top-level
	// configs). Services mount them with Service.Configs. Reports carry
	// them without Content (StripConfigContent).
	ConfigFiles []ConfigFile `json:"configFiles,omitempty" cbor:"13,keyasint,omitempty,omitzero"`
}

// Service is one container of a ServiceSet.
type Service struct {
	// Name matches ServiceNamePattern, is unique in the set and is not one of ReservedServiceNames.
	Name         string            `json:"name" cbor:"1,keyasint,omitempty,omitzero"`
	Image        string            `json:"image,omitempty" cbor:"2,keyasint,omitempty,omitzero"`
	Command      []string          `json:"command,omitempty" cbor:"3,keyasint,omitempty,omitzero"`
	Environment  map[string]string `json:"env,omitempty" cbor:"4,keyasint,omitempty,omitzero"`
	Mounts       []Mount           `json:"mounts,omitempty" cbor:"5,keyasint,omitempty,omitzero"`
	VolumeMounts []VolumeMount     `json:"volumeMounts,omitempty" cbor:"6,keyasint,omitempty,omitzero"`
	Ports        []Port            `json:"ports,omitempty" cbor:"7,keyasint,omitempty,omitzero"`
	// Auth is the registry credential for this service's image.
	Auth      *AuthConfig  `json:"auth,omitempty" cbor:"8,keyasint,omitempty,omitzero"`
	Resources *Resources   `json:"resources,omitempty" cbor:"9,keyasint,omitempty,omitzero"`
	DependsOn []Dependency `json:"dependsOn,omitempty" cbor:"10,keyasint,omitempty,omitzero"`
	// Restart is RestartAlways, RestartOnFailure or RestartNo; empty = RestartAlways.
	Restart     string       `json:"restart,omitempty" cbor:"11,keyasint,omitempty,omitzero"`
	Healthcheck *Healthcheck `json:"healthcheck,omitempty" cbor:"12,keyasint,omitempty,omitzero"`
	// Secrets lists the secret-file paths this service sees; "*" means every
	// file in scope; empty means none.
	Secrets []string `json:"secrets,omitempty" cbor:"13,keyasint,omitempty,omitzero"`
	// Interactive (tty) owns the screen/inputs; at most one service per set.
	Interactive   bool `json:"interactive,omitempty" cbor:"14,keyasint,omitempty,omitzero"`
	ReadOnlyRoot  bool `json:"readOnlyRoot,omitempty" cbor:"15,keyasint,omitempty,omitzero"`
	EphemeralRoot bool `json:"ephemeralRoot,omitempty" cbor:"16,keyasint,omitempty,omitzero"`

	// Compose round-trip fields (specs/compose-roundtrip.md section 1.1).
	// Every one of them needs an agent feature (see desired.ServiceFeatures);
	// agents that predate them ignore the keys, which is why the backend
	// gates on PullRequest.Features and stamps Requires.

	// Args overrides the image CMD; the image ENTRYPOINT is prepended on the
	// device. Mutually exclusive with Command (the full argv).
	Args []string `json:"args,omitempty" cbor:"17,keyasint,omitempty,omitzero"`
	// User is "uid[:gid]" or "name[:group]", resolved in the rootfs.
	User     string   `json:"user,omitempty" cbor:"18,keyasint,omitempty,omitzero"`
	GroupAdd []string `json:"groupAdd,omitempty" cbor:"19,keyasint,omitempty,omitzero"`
	// WorkingDir is an absolute path; created when missing.
	WorkingDir string `json:"workingDir,omitempty" cbor:"20,keyasint,omitempty,omitzero"`
	// ProcessDefaults is ProcessDefaultsRoot (empty, today's behaviour) or
	// ProcessDefaultsImage (honour the image USER, WORKDIR and STOPSIGNAL).
	ProcessDefaults string `json:"processDefaults,omitempty" cbor:"21,keyasint,omitempty,omitzero"`
	// Hostname is the UTS name (an RFC 1123 label); empty = container id.
	Hostname string `json:"hostname,omitempty" cbor:"22,keyasint,omitempty,omitzero"`
	// Aliases are extra names for this service in the set hosts file.
	Aliases    []string    `json:"aliases,omitempty" cbor:"23,keyasint,omitempty,omitzero"`
	ExtraHosts []ExtraHost `json:"extraHosts,omitempty" cbor:"24,keyasint,omitempty,omitzero"`
	// DNS gives the service its own resolv.conf (overrides hostResolv).
	DNS    *DNSConfig        `json:"dns,omitempty" cbor:"25,keyasint,omitempty,omitzero"`
	Labels map[string]string `json:"labels,omitempty" cbor:"26,keyasint,omitempty,omitzero"`
	// RestartMaxAttempts bounds consecutive failed restarts; 0 = unlimited.
	// Only with RestartOnFailure.
	RestartMaxAttempts int      `json:"restartMaxAttempts,omitempty" cbor:"27,keyasint,omitempty,omitzero"`
	Privileged         bool     `json:"privileged,omitempty" cbor:"28,keyasint,omitempty,omitzero"`
	CapAdd             []string `json:"capAdd,omitempty" cbor:"29,keyasint,omitempty,omitzero"`  // CAP_* or CapabilityAll
	CapDrop            []string `json:"capDrop,omitempty" cbor:"30,keyasint,omitempty,omitzero"` // CAP_* or CapabilityAll
	Devices            []Device `json:"devices,omitempty" cbor:"31,keyasint,omitempty,omitzero"`
	// Ulimits replace the default rlimits by name (UlimitNames).
	Ulimits map[string]Ulimit `json:"ulimits,omitempty" cbor:"32,keyasint,omitempty,omitzero"`
	// Sysctls are namespaced kernel parameters only (see ValidateSysctl).
	Sysctls      map[string]string `json:"sysctls,omitempty" cbor:"33,keyasint,omitempty,omitzero"`
	ShmSizeBytes int64             `json:"shmSizeBytes,omitempty" cbor:"34,keyasint,omitempty,omitzero"`
	// StopSignal is a "SIGTERM"-style name; empty = SIGTERM.
	StopSignal string `json:"stopSignal,omitempty" cbor:"35,keyasint,omitempty,omitzero"`
	// StopGraceSeconds is the wait before SIGKILL; 0 = DefaultStopGraceSeconds.
	StopGraceSeconds int  `json:"stopGraceSeconds,omitempty" cbor:"36,keyasint,omitempty,omitzero"`
	Init             bool `json:"init,omitempty" cbor:"37,keyasint,omitempty,omitzero"`
	// Requires lists the agent features this service uses, sorted. Rendered
	// by the backend (desired.StampRequires); an agent refuses the set when
	// it lacks one (desired.CheckSetFeatures).
	Requires []string `json:"requires,omitempty" cbor:"38,keyasint,omitempty,omitzero"`
	// Configs mount set-level ConfigFiles read-only into this service.
	Configs []ConfigMount `json:"configs,omitempty" cbor:"39,keyasint,omitempty,omitzero"`
	// Systemd runs the image's systemd as PID 1 (a captured OS, see
	// device onboard): tmpfs /run and /tmp, a delegated cgroup namespace
	// and SIGRTMIN+3 as the default stop signal. Needs a writable root.
	Systemd bool `json:"systemd,omitempty" cbor:"40,keyasint,omitempty,omitzero"`
	// IPC shares one IPC namespace and one /dev/shm between services:
	// "" is private, IPCShareable marks a service others may join, and
	// "service:<name>" joins <name>'s. The owner's ShmSizeBytes sizes the
	// shared /dev/shm; a joiner sets none. Compose: ipc.
	IPC string `json:"ipc,omitempty" cbor:"41,keyasint,omitempty,omitzero"`
	// Wifi lets the service see and manage the device's Wi-Fi through the
	// agent's workload socket: "" none, WifiRead (scan, status, saved
	// networks) or WifiConfig (also join and forget). Gated by the fleet
	// security policy (HostAccessWifi). Compose: x-admrl.wifi.
	Wifi string `json:"wifi,omitempty" cbor:"42,keyasint,omitempty,omitzero"`
	// GPURuntime overrides Options.GPURuntime for this service: "" inherits
	// Options.GPURuntime (default GPURuntimeAdmiral), GPURuntimeAdmiral ("admrl")
	// forces Admiral Runtime, and GPURuntimeCUDA ("cuda") runs stock CUDA.
	// Compose: x-admrl.gpuRuntime.
	GPURuntime string `json:"gpuRuntime,omitempty" cbor:"43,keyasint,omitempty,omitzero"`
	// UpdateHold lets the service tell the agent, over its agent socket, that
	// the device must not restart or replace the workload now (a robot on a
	// mission). Compose: x-admrl.updateHold.
	UpdateHold bool `json:"updateHold,omitempty" cbor:"44,keyasint,omitempty,omitzero"`
	// NoNewPrivileges stops every process of the service from gaining rights
	// through a setuid program or file capabilities (sudo, ping).
	// Compose: security_opt no-new-privileges.
	NoNewPrivileges bool `json:"noNewPrivileges,omitempty" cbor:"45,keyasint,omitempty,omitzero"`
}

// Wifi access levels (Service.Wifi). WifiConfig includes WifiRead.
const (
	WifiRead   = "read"
	WifiConfig = "config"
)

// ValidWifi reports whether w is a Service.Wifi value ("" included).
func ValidWifi(w string) bool { return w == "" || w == WifiRead || w == WifiConfig }

// IPC values (Service.IPC).
const (
	IPCShareable     = "shareable"
	IPCServicePrefix = "service:"
)

// IPCOwner returns the service whose IPC namespace and /dev/shm svc uses
// when svc joins one ("service:<name>"), else "".
func (svc Service) IPCOwner() string {
	name, ok := strings.CutPrefix(svc.IPC, IPCServicePrefix)
	if !ok {
		return ""
	}
	return name
}

// IPCGroup returns the owner of the shared IPC group svc belongs to: the
// owner a joiner names, or svc itself when it is shareable or another
// service joins it. "" means svc keeps a private IPC namespace.
func (s ServiceSet) IPCGroup(svc Service) string {
	if o := svc.IPCOwner(); o != "" {
		return o
	}
	if svc.IPC == IPCShareable {
		return svc.Name
	}
	for _, m := range s.Services {
		if m.IPCOwner() == svc.Name {
			return svc.Name
		}
	}
	return ""
}

// VolumeMount attaches a set-level named volume to a service.
type VolumeMount struct {
	Name        string `json:"name" cbor:"1,keyasint,omitempty,omitzero"` // key in ServiceSet.Volumes
	Destination string `json:"destination" cbor:"2,keyasint,omitempty,omitzero"`
	ReadOnly    bool   `json:"readOnly,omitempty" cbor:"3,keyasint,omitempty,omitzero"`
}

// Resources are per-service limits. The set-level ceiling still applies.
type Resources struct {
	MemoryBytes int64 `json:"memoryBytes,omitempty" cbor:"1,keyasint,omitempty,omitzero"`
	// MilliCPUs is the CPU limit in thousandths of a CPU (cpu.max); 0 = none.
	MilliCPUs int64 `json:"milliCpus,omitempty" cbor:"2,keyasint,omitempty,omitzero"`
	// PidsLimit is pids.max; 0 = none.
	PidsLimit int64 `json:"pidsLimit,omitempty" cbor:"3,keyasint,omitempty,omitzero"`
	// MemoryLowBytes is memory.low (compose mem_reservation); 0 = none.
	MemoryLowBytes int64 `json:"memoryLowBytes,omitempty" cbor:"4,keyasint,omitempty,omitzero"`
}

// Dependency orders a service after another one.
type Dependency struct {
	Service   string `json:"service" cbor:"1,keyasint,omitempty,omitzero"`
	Condition string `json:"condition,omitempty" cbor:"2,keyasint,omitempty,omitzero"` // DependencyStarted (default), DependencyHealthy or DependencyCompleted
}

// Healthcheck is a per-service probe run on the device. Durations are whole
// seconds; zero means the Default* value.
type Healthcheck struct {
	// Test is ["CMD", arg...] (exec form) or ["CMD-SHELL", "command"] (run via /bin/sh -c).
	Test               []string `json:"test,omitempty" cbor:"1,keyasint,omitempty,omitzero"`
	IntervalSeconds    int      `json:"intervalSeconds,omitempty" cbor:"2,keyasint,omitempty,omitzero"`    // >= MinHealthcheckIntervalSeconds
	TimeoutSeconds     int      `json:"timeoutSeconds,omitempty" cbor:"3,keyasint,omitempty,omitzero"`     // <= IntervalSeconds
	StartPeriodSeconds int      `json:"startPeriodSeconds,omitempty" cbor:"4,keyasint,omitempty,omitzero"` // failures inside the start period do not count
	Retries            int      `json:"retries,omitempty" cbor:"5,keyasint,omitempty,omitzero"`            // consecutive failures before unhealthy
	// OnUnhealthy is OnUnhealthyRestart (empty) or OnUnhealthyNone.
	OnUnhealthy string `json:"onUnhealthy,omitempty" cbor:"6,keyasint,omitempty,omitzero"`
}

// SetNetwork is the set-level network configuration.
type SetNetwork struct {
	Mode string `json:"mode,omitempty" cbor:"1,keyasint,omitempty,omitzero"` // NetworkModeBridge (default) or NetworkModeHost
}

// ServiceStatus is the observed state of one service. Reported in
// ContainerStatus.Services.
type ServiceStatus struct {
	Name        string               `json:"name" cbor:"1,keyasint,omitempty,omitzero"`
	State       string               `json:"state,omitempty" cbor:"2,keyasint,omitempty,omitzero"` // same words as ContainerStatus.State
	StartedAt   time.Time            `json:"startedAt,omitzero" cbor:"3,keyasint,omitempty,omitzero"`
	Error       string               `json:"error,omitempty" cbor:"4,keyasint,omitempty,omitzero"`
	Image       string               `json:"image,omitempty" cbor:"5,keyasint,omitempty,omitzero"`
	ImageDigest string               `json:"imageDigest,omitempty" cbor:"6,keyasint,omitempty,omitzero"`
	ExitCode    *int                 `json:"exitCode,omitempty" cbor:"7,keyasint,omitempty,omitzero"`
	Restarts    int                  `json:"restarts,omitempty" cbor:"8,keyasint,omitempty,omitzero"`
	Health      *ServiceHealth       `json:"health,omitempty" cbor:"9,keyasint,omitempty,omitzero"` // nil when the service has no healthcheck
	Transition  *ContainerTransition `json:"transition,omitempty" cbor:"10,keyasint,omitempty,omitzero"`
}

// ServiceHealth is the latest healthcheck verdict of a service.
type ServiceHealth struct {
	Status        string    `json:"status,omitempty" cbor:"1,keyasint,omitempty,omitzero"` // HealthStarting, HealthHealthy or HealthUnhealthy
	FailingStreak int       `json:"failingStreak,omitempty" cbor:"2,keyasint,omitempty,omitzero"`
	CheckedAt     time.Time `json:"checkedAt,omitzero" cbor:"3,keyasint,omitempty,omitzero"`
	// Last is the output of the latest probe, capped at MaxHealthOutputBytes.
	Last string `json:"last,omitempty" cbor:"4,keyasint,omitempty,omitzero"`
}

// EffectivePort returns the container port as an unsigned value. Port.Port is
// an int16 that carries values above 32767 bit-preserving.
func (p Port) EffectivePort() uint16 { return uint16(p.Port) }

// EffectiveProtocol returns the port protocol, "tcp" when empty.
func (p Port) EffectiveProtocol() string {
	if p.Protocol == "" {
		return "tcp"
	}
	return p.Protocol
}

// EffectiveHostPort returns the published host port: HostPort, or the
// container port when HostPort is 0.
func (p Port) EffectiveHostPort() uint16 {
	if p.HostPort != 0 {
		return p.HostPort
	}
	return p.EffectivePort()
}

// EffectiveRestart returns Restart, or RestartAlways when empty.
func (s Service) EffectiveRestart() string {
	if s.Restart == "" {
		return RestartAlways
	}
	return s.Restart
}

// EffectiveCondition returns Condition, or DependencyStarted when empty.
func (d Dependency) EffectiveCondition() string {
	if d.Condition == "" {
		return DependencyStarted
	}
	return d.Condition
}

// EffectiveIntervalSeconds returns IntervalSeconds or its default.
func (h Healthcheck) EffectiveIntervalSeconds() int {
	if h.IntervalSeconds == 0 {
		return DefaultHealthcheckIntervalSeconds
	}
	return h.IntervalSeconds
}

// EffectiveTimeoutSeconds returns TimeoutSeconds or its default.
func (h Healthcheck) EffectiveTimeoutSeconds() int {
	if h.TimeoutSeconds == 0 {
		return DefaultHealthcheckTimeoutSeconds
	}
	return h.TimeoutSeconds
}

// EffectiveRetries returns Retries or its default.
func (h Healthcheck) EffectiveRetries() int {
	if h.Retries == 0 {
		return DefaultHealthcheckRetries
	}
	return h.Retries
}

// EffectiveNetworkMode returns the set network mode, NetworkModeBridge when unset.
func (s ServiceSet) EffectiveNetworkMode() string {
	if s.Network == nil || s.Network.Mode == "" {
		return NetworkModeBridge
	}
	return s.Network.Mode
}

// Validate checks the rules that can be decided on the wire type alone and
// returns the first violation, in a deterministic order. It is the single
// source of truth for both device and backend; rules that need data outside
// the set (secret files in scope, memory ceiling, image resolution) are the
// caller's. Replicas are not representable, so there is nothing to reject.
func (s ServiceSet) Validate() error {
	if len(s.Services) == 0 {
		return errors.New("services: at least one service required")
	}
	switch mode := s.EffectiveNetworkMode(); mode {
	case NetworkModeBridge, NetworkModeHost:
	default:
		return fmt.Errorf("network.mode: unknown value %q (bridge or host)", mode)
	}
	if s.Options != nil && !ValidGPURuntime(s.Options.GPURuntime) {
		return fmt.Errorf("options.gpuRuntime: %q is not supported (admrl or cuda)", s.Options.GPURuntime)
	}

	byName := make(map[string]*Service, len(s.Services))
	for i := range s.Services {
		svc := &s.Services[i]
		if err := ValidateServiceName(svc.Name); err != nil {
			return fmt.Errorf("services[%d]: %w", i, err)
		}
		if _, dup := byName[svc.Name]; dup {
			return fmt.Errorf("service %q: duplicate name", svc.Name)
		}
		byName[svc.Name] = svc
	}

	if err := validateConfigFiles(s.ConfigFiles); err != nil {
		return err
	}
	if err := validateAliases(s.Services); err != nil {
		return err
	}
	host := s.EffectiveNetworkMode() == NetworkModeHost
	// Ports are unique per (protocol, port): tcp/53 and udp/53 may coexist.
	type portKey struct {
		proto string
		port  uint16
	}
	hostPorts := map[portKey]string{}
	containerPorts := map[portKey]string{}
	var interactive []string
	for i := range s.Services {
		svc := &s.Services[i]
		if err := s.validateService(svc, byName); err != nil {
			return fmt.Errorf("service %q: %w", svc.Name, err)
		}
		if svc.Interactive {
			interactive = append(interactive, svc.Name)
		}
		for _, p := range svc.Ports {
			proto := p.EffectiveProtocol()
			hk := portKey{proto, p.EffectiveHostPort()}
			if other, dup := hostPorts[hk]; dup {
				return fmt.Errorf("service %q: hostPort %d/%s already used by service %q", svc.Name, hk.port, proto, other)
			}
			hostPorts[hk] = svc.Name
			if host {
				ck := portKey{proto, p.EffectivePort()}
				if other, dup := containerPorts[ck]; dup {
					return fmt.Errorf("service %q: port %d/%s already used by service %q (host network mode shares one port space)", svc.Name, ck.port, proto, other)
				}
				containerPorts[ck] = svc.Name
			}
		}
	}
	if len(interactive) > 1 {
		return fmt.Errorf("interactive: at most one service may be interactive, got %s", strings.Join(interactive, ", "))
	}

	if _, err := topoOrder(s.Services); err != nil {
		return fmt.Errorf("dependsOn: %w", err)
	}

	if s.EdgeWire != nil {
		for i, e := range s.EdgeWire.Services {
			switch {
			case e.Service == "":
				if len(s.Services) > 1 {
					return fmt.Errorf("edgewire.services[%d] %q: service required when the set has more than one service", i, e.Name)
				}
			default:
				if _, ok := byName[e.Service]; !ok {
					return fmt.Errorf("edgewire.services[%d] %q: unknown service %q", i, e.Name, e.Service)
				}
			}
		}
	}
	return nil
}

// validateService checks one service against the set it belongs to.
func (s ServiceSet) validateService(svc *Service, byName map[string]*Service) error {
	if svc.Image == "" {
		return errors.New("image: required")
	}
	switch svc.Restart {
	case "", RestartAlways, RestartOnFailure, RestartNo:
	default:
		return fmt.Errorf("restart: unknown value %q (always, on-failure or no)", svc.Restart)
	}
	if !ValidWifi(svc.Wifi) {
		return fmt.Errorf("wifi: %q is not supported (read or config)", svc.Wifi)
	}
	if !ValidGPURuntime(svc.GPURuntime) {
		return fmt.Errorf("gpuRuntime: %q is not supported (admrl or cuda)", svc.GPURuntime)
	}
	if svc.Systemd && svc.ReadOnlyRoot {
		return errors.New("systemd: needs a writable root (readOnlyRoot is set)")
	}
	if svc.Systemd && svc.Init {
		return errors.New("systemd: runs as PID 1 itself and cannot be combined with init")
	}

	for i, p := range svc.Ports {
		if p.EffectivePort() == 0 {
			return fmt.Errorf("ports[%d]: port required", i)
		}
		switch p.Protocol {
		case "", "tcp", "udp":
		default:
			return fmt.Errorf("ports[%d]: protocol %q must be tcp or udp", i, p.Protocol)
		}
	}

	for i, vm := range svc.VolumeMounts {
		if _, ok := s.Volumes[vm.Name]; !ok {
			return fmt.Errorf("volumeMounts[%d]: volume %q is not defined in volumes", i, vm.Name)
		}
		if !strings.HasPrefix(vm.Destination, "/") {
			return fmt.Errorf("volumeMounts[%d]: destination %q must be an absolute path", i, vm.Destination)
		}
	}

	for i, sec := range svc.Secrets {
		if sec == "" {
			return fmt.Errorf("secrets[%d]: empty path", i)
		}
	}

	if svc.Resources != nil && svc.Resources.MemoryBytes < 0 {
		return fmt.Errorf("resources.memoryBytes: %d must not be negative", svc.Resources.MemoryBytes)
	}

	seen := map[string]bool{}
	for i, d := range svc.DependsOn {
		target, ok := byName[d.Service]
		if !ok {
			return fmt.Errorf("dependsOn[%d]: unknown service %q", i, d.Service)
		}
		if seen[d.Service] {
			return fmt.Errorf("dependsOn[%d]: service %q listed twice", i, d.Service)
		}
		seen[d.Service] = true
		switch d.Condition {
		case "", DependencyStarted:
		case DependencyHealthy:
			if target.Healthcheck == nil {
				return fmt.Errorf("dependsOn[%d]: %s on %q requires a healthcheck on %q", i, DependencyHealthy, d.Service, d.Service)
			}
		case DependencyCompleted:
			if target.EffectiveRestart() == RestartAlways {
				return fmt.Errorf("dependsOn[%d]: %s on %q requires %q to have restart %s or %s", i, DependencyCompleted, d.Service, d.Service, RestartOnFailure, RestartNo)
			}
		default:
			return fmt.Errorf("dependsOn[%d]: unknown condition %q (%s, %s or %s)", i, d.Condition, DependencyStarted, DependencyHealthy, DependencyCompleted)
		}
	}

	if svc.Healthcheck != nil {
		if err := svc.Healthcheck.Validate(); err != nil {
			return fmt.Errorf("healthcheck: %w", err)
		}
	}
	return s.validateComposeFields(svc)
}

// Validate checks the probe form, the interval floor, the timeout ceiling
// and the upper bounds (MaxHealthcheckDurationSeconds, MaxHealthcheckRetries).
func (h Healthcheck) Validate() error {
	if len(h.Test) == 0 {
		return errors.New("test: required")
	}
	switch h.Test[0] {
	case HealthTestCmd, HealthTestCmdShell:
	default:
		return fmt.Errorf("test: first element %q must be %s or %s", h.Test[0], HealthTestCmd, HealthTestCmdShell)
	}
	if len(h.Test) < 2 {
		return fmt.Errorf("test: %s needs a command", h.Test[0])
	}
	if h.Test[0] == HealthTestCmdShell && len(h.Test) != 2 {
		return fmt.Errorf("test: %s takes exactly one command string", HealthTestCmdShell)
	}
	if h.IntervalSeconds < 0 || h.TimeoutSeconds < 0 || h.StartPeriodSeconds < 0 || h.Retries < 0 {
		return errors.New("intervalSeconds, timeoutSeconds, startPeriodSeconds and retries must not be negative")
	}
	interval, timeout := h.EffectiveIntervalSeconds(), h.EffectiveTimeoutSeconds()
	if interval < MinHealthcheckIntervalSeconds {
		return fmt.Errorf("intervalSeconds: %d is below the minimum %d", interval, MinHealthcheckIntervalSeconds)
	}
	if timeout > interval {
		return fmt.Errorf("timeoutSeconds: %d exceeds intervalSeconds %d", timeout, interval)
	}
	if interval > MaxHealthcheckDurationSeconds || h.StartPeriodSeconds > MaxHealthcheckDurationSeconds {
		return fmt.Errorf("intervalSeconds and startPeriodSeconds must be at most %d", MaxHealthcheckDurationSeconds)
	}
	if h.Retries > MaxHealthcheckRetries {
		return fmt.Errorf("retries: %d exceeds the maximum %d", h.Retries, MaxHealthcheckRetries)
	}
	switch h.OnUnhealthy {
	case "", OnUnhealthyRestart, OnUnhealthyNone:
	default:
		return fmt.Errorf("onUnhealthy: unknown value %q (%s or %s)", h.OnUnhealthy, OnUnhealthyRestart, OnUnhealthyNone)
	}
	return nil
}

// TopoOrder returns the services in dependency order: a service appears after
// every service it depends on. Ties are broken by name, so the result is
// deterministic. It fails on an unknown dependency target, a duplicate name or
// a dependency cycle. The input is not modified.
func (s ServiceSet) TopoOrder() ([]Service, error) {
	return topoOrder(s.Services)
}

func topoOrder(services []Service) ([]Service, error) {
	idx := make(map[string]int, len(services))
	for i, svc := range services {
		if _, dup := idx[svc.Name]; dup {
			return nil, fmt.Errorf("duplicate service %q", svc.Name)
		}
		idx[svc.Name] = i
	}
	remaining := make([]int, len(services)) // unmet dependency count per service
	dependents := make([][]int, len(services))
	for i, svc := range services {
		seen := map[string]bool{}
		for _, d := range svc.DependsOn {
			j, ok := idx[d.Service]
			if !ok {
				return nil, fmt.Errorf("service %q depends on unknown service %q", svc.Name, d.Service)
			}
			if seen[d.Service] {
				continue
			}
			seen[d.Service] = true
			remaining[i]++
			dependents[j] = append(dependents[j], i)
		}
	}

	out := make([]Service, 0, len(services))
	var ready []int
	for i := range services {
		if remaining[i] == 0 {
			ready = append(ready, i)
		}
	}
	for len(ready) > 0 {
		sort.Slice(ready, func(a, b int) bool { return services[ready[a]].Name < services[ready[b]].Name })
		i := ready[0]
		ready = ready[1:]
		out = append(out, services[i])
		for _, j := range dependents[i] {
			remaining[j]--
			if remaining[j] == 0 {
				ready = append(ready, j)
			}
		}
	}
	if len(out) != len(services) {
		var stuck []string
		for i, svc := range services {
			if remaining[i] > 0 {
				stuck = append(stuck, svc.Name)
			}
		}
		sort.Strings(stuck)
		return nil, fmt.Errorf("dependency cycle involving %s", strings.Join(stuck, ", "))
	}
	return out, nil
}
