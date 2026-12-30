package desired

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/qdynamicsco/admrl-core/api/container"
)

// Agent features (PullRequest.Features, container.Service.Requires). A
// feature names an optional piece of agent behaviour that a service may
// depend on. Names are wire contract: never rename one; add new ones.
// specs/compose-roundtrip.md section 1.1 maps every field to its feature.
const (
	FeatureProcessArgs        = "process.args"        // Service.Args
	FeatureProcessUser        = "process.user"        // User, GroupAdd, WorkingDir, ProcessDefaults image
	FeatureNetNames           = "net.names"           // Hostname, Aliases, ExtraHosts
	FeatureNetDNS             = "net.dns"             // DNS
	FeatureLabels             = "labels"              // Labels
	FeatureRestartMax         = "restart.max"         // RestartMaxAttempts
	FeatureSecurityPrivileged = "security.privileged" // Privileged
	FeatureSSHSupportKeys     = "ssh.supportkeys"     // SSHAccess.SupportKeys (not a service feature)
	FeatureSecurityCaps       = "security.caps"       // CapAdd, CapDrop
	FeatureDevices            = "devices"             // Devices
	FeatureLimitsUlimits      = "limits.ulimits"      // Ulimits
	FeatureLimitsSysctls      = "limits.sysctls"      // Sysctls
	FeatureLimitsShm          = "limits.shm"          // ShmSizeBytes
	FeatureIPCShare           = "ipc.share"           // IPC
	FeatureStop               = "stop"                // StopSignal, StopGraceSeconds
	FeatureInit               = "init"                // Init
	FeatureLimitsCPU          = "limits.cpu"          // Resources.MilliCPUs
	FeatureLimitsPids         = "limits.pids"         // Resources.PidsLimit
	FeatureLimitsMemLow       = "limits.memlow"       // Resources.MemoryLowBytes
	FeatureHealth             = "health"              // Healthcheck (any), OnUnhealthy
	FeatureDepsHealthy        = "deps.healthy"        // DependsOn service_healthy
	FeatureDepsCompleted      = "deps.completed"      // DependsOn service_completed_successfully
	FeatureConfigs            = "configs"             // Configs (amended D6)
	FeatureSystemd            = "systemd"             // Systemd (device onboard)
	FeatureWifi               = "wifi"                // Wifi (workload Wi-Fi socket)
	FeatureUpdateHold         = "update.hold"         // UpdateHold (workload agent socket)
	FeatureSecurityNoNewPrivs = "security.nonewprivs" // NoNewPrivileges
	FeatureEnvelope           = "envelope"            // verifies signed envelopes, api/envelope (not a service feature)
	FeatureBootloaderPolicy   = "bootloader.policy"   // DevicePolicy.Bootloader (not a service feature)
)

// FeatureNamePattern is the grammar of a feature name.
const FeatureNamePattern = `^[a-z][a-z0-9]*(\.[a-z][a-z0-9]*)*$`

var featureNameRe = regexp.MustCompile(FeatureNamePattern)

// KnownFeatures returns every feature this version of the contract defines,
// sorted.
func KnownFeatures() []string {
	return []string{
		FeatureBootloaderPolicy, FeatureConfigs, FeatureDepsCompleted, FeatureDepsHealthy, FeatureDevices, FeatureEnvelope, FeatureHealth,
		FeatureInit, FeatureIPCShare, FeatureLabels, FeatureLimitsCPU, FeatureLimitsMemLow, FeatureLimitsPids,
		FeatureLimitsShm, FeatureLimitsSysctls, FeatureLimitsUlimits, FeatureNetDNS, FeatureNetNames,
		FeatureProcessArgs, FeatureProcessUser, FeatureRestartMax, FeatureSecurityCaps, FeatureSecurityNoNewPrivs,
		FeatureSecurityPrivileged, FeatureSSHSupportKeys, FeatureStop, FeatureSystemd, FeatureUpdateHold, FeatureWifi,
	}
}

// IsKnownFeature reports whether f is one of KnownFeatures.
func IsKnownFeature(f string) bool {
	known := KnownFeatures()
	i := sort.SearchStrings(known, f)
	return i < len(known) && known[i] == f
}

// ValidFeatureName reports whether f matches FeatureNamePattern. Unknown but
// well-formed names are valid: they come from newer peers.
func ValidFeatureName(f string) bool { return featureNameRe.MatchString(f) }

// NormalizeFeatures returns the well-formed names of fs, sorted and
// deduplicated. Nil when none remain. Agents send this form; backends store
// it.
func NormalizeFeatures(fs []string) []string {
	set := map[string]bool{}
	for _, f := range fs {
		if ValidFeatureName(f) {
			set[f] = true
		}
	}
	return sortedSet(set)
}

func sortedSet(set map[string]bool) []string {
	if len(set) == 0 {
		return nil
	}
	out := make([]string, 0, len(set))
	for f := range set {
		out = append(out, f)
	}
	sort.Strings(out)
	return out
}

// ServiceFeatures derives the features a service needs from the fields it
// sets, sorted; nil for a service that only uses baseline fields. It ignores
// svc.Requires. This is the single derivation for backend gating, render
// (StampRequires) and the agent check.
func ServiceFeatures(svc container.Service) []string {
	set := map[string]bool{}
	add := func(cond bool, f string) {
		if cond {
			set[f] = true
		}
	}
	add(len(svc.Args) > 0, FeatureProcessArgs)
	add(svc.User != "" || len(svc.GroupAdd) > 0 || svc.WorkingDir != "" ||
		svc.ProcessDefaults == container.ProcessDefaultsImage, FeatureProcessUser)
	add(svc.Hostname != "" || len(svc.Aliases) > 0 || len(svc.ExtraHosts) > 0, FeatureNetNames)
	add(!svc.DNS.IsZero(), FeatureNetDNS)
	add(len(svc.Labels) > 0, FeatureLabels)
	add(svc.RestartMaxAttempts > 0, FeatureRestartMax)
	add(svc.Privileged, FeatureSecurityPrivileged)
	add(len(svc.CapAdd) > 0 || len(svc.CapDrop) > 0, FeatureSecurityCaps)
	add(len(svc.Devices) > 0, FeatureDevices)
	add(len(svc.Ulimits) > 0, FeatureLimitsUlimits)
	add(len(svc.Sysctls) > 0, FeatureLimitsSysctls)
	add(svc.ShmSizeBytes > 0, FeatureLimitsShm)
	add(svc.IPC != "", FeatureIPCShare)
	add(svc.StopSignal != "" || svc.StopGraceSeconds > 0, FeatureStop)
	add(svc.Init, FeatureInit)
	if r := svc.Resources; r != nil {
		add(r.MilliCPUs > 0, FeatureLimitsCPU)
		add(r.PidsLimit > 0, FeatureLimitsPids)
		add(r.MemoryLowBytes > 0, FeatureLimitsMemLow)
	}
	add(svc.Healthcheck != nil, FeatureHealth)
	for _, d := range svc.DependsOn {
		add(d.Condition == container.DependencyHealthy, FeatureDepsHealthy)
		add(d.Condition == container.DependencyCompleted, FeatureDepsCompleted)
	}
	add(len(svc.Configs) > 0, FeatureConfigs)
	add(svc.Systemd, FeatureSystemd)
	add(svc.Wifi != "", FeatureWifi)
	add(svc.UpdateHold, FeatureUpdateHold)
	add(svc.NoNewPrivileges, FeatureSecurityNoNewPrivs)
	return sortedSet(set)
}

// SetFeatures is the union of ServiceFeatures over the set, sorted.
func SetFeatures(set container.ServiceSet) []string {
	all := map[string]bool{}
	for _, svc := range set.Services {
		for _, f := range ServiceFeatures(svc) {
			all[f] = true
		}
	}
	return sortedSet(all)
}

// StampRequires sets every service's Requires to its derived features. The
// backend calls it on render, after which Requires is part of the bundle
// revision.
func StampRequires(set *container.ServiceSet) {
	for i := range set.Services {
		set.Services[i].Requires = ServiceFeatures(set.Services[i])
	}
}

// MissingFeatures returns the entries of need absent from have, sorted and
// deduplicated; nil when have covers need.
func MissingFeatures(have, need []string) []string {
	h := map[string]bool{}
	for _, f := range have {
		h[f] = true
	}
	miss := map[string]bool{}
	for _, f := range need {
		if !h[f] {
			miss[f] = true
		}
	}
	return sortedSet(miss)
}

// ServiceMissingFeatures is the features one service needs that the agent
// lacks.
type ServiceMissingFeatures struct {
	Service string   `json:"service"`
	Missing []string `json:"missing"`
}

// UnsupportedFeaturesError is returned by CheckSetFeatures.
type UnsupportedFeaturesError struct {
	Services []ServiceMissingFeatures // sorted by service name
}

func (e *UnsupportedFeaturesError) Error() string {
	parts := make([]string, len(e.Services))
	for i, s := range e.Services {
		parts[i] = fmt.Sprintf("service %q needs %s", s.Service, strings.Join(s.Missing, ", "))
	}
	return "unsupported agent features: " + strings.Join(parts, "; ")
}

// Missing returns the union of the missing features, sorted.
func (e *UnsupportedFeaturesError) Missing() []string {
	all := map[string]bool{}
	for _, s := range e.Services {
		for _, f := range s.Missing {
			all[f] = true
		}
	}
	return sortedSet(all)
}

// CheckSetFeatures reports, as *UnsupportedFeaturesError, every service whose
// Requires or derived features (covering a backend that did not stamp
// Requires) name a feature outside have. Nil when have covers the set. The
// agent passes the features it implements; the backend passes a host's
// stored features to explain a refusal.
func CheckSetFeatures(set container.ServiceSet, have []string) error {
	var out []ServiceMissingFeatures
	for _, svc := range set.Services {
		need := append(append([]string(nil), svc.Requires...), ServiceFeatures(svc)...)
		if m := MissingFeatures(have, need); m != nil {
			out = append(out, ServiceMissingFeatures{Service: svc.Name, Missing: m})
		}
	}
	if out == nil {
		return nil
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Service < out[j].Service })
	return &UnsupportedFeaturesError{Services: out}
}

// HostFeatures is the effective feature list of a host from what it
// reported: nil below ProtocolServices (the legacy path has no optional
// features), otherwise the normalised list (nil = baseline).
func HostFeatures(protocol int, reported []string) []string {
	if protocol < ProtocolServices {
		return nil
	}
	return NormalizeFeatures(reported)
}
