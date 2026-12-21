package compose

import (
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"

	"github.com/qdynamicsco/admrl-core/api/container"
)

// MigrationIssue is one finding of a v1 -> v2 migration.
type MigrationIssue struct {
	Field   string   `json:"field"`
	Message string   `json:"message"`
	Values  []string `json:"values,omitempty"`
}

// MigrationReport lists what MigrateSpecV1 could not carry into the
// canonical version-2 shape.
//
// Rejections are version-1 settings version 2 does not accept (host
// namespaces other than network). A rejected spec is still migrated
// losslessly in memory (the residue renders exactly as before), but it is
// refused on API input and the backfill leaves its row in version 1.
//
// Notes are non-canonical but representable forms (the "net" alias, a
// duplicated namespace) that keep a stored row in version 1 so its device
// bytes stay identical; API input is canonicalised instead.
type MigrationReport struct {
	Rejections []MigrationIssue `json:"rejections,omitempty"`
	Notes      []MigrationIssue `json:"notes,omitempty"`
}

// Rejected reports whether any rejection was recorded.
func (r *MigrationReport) Rejected() bool { return r != nil && len(r.Rejections) > 0 }

// Err returns the first rejection as a *FieldError, or nil.
func (r *MigrationReport) Err() error {
	if !r.Rejected() {
		return nil
	}
	i := r.Rejections[0]
	return &FieldError{Field: i.Field, Message: i.Message}
}

// canonicalHostNamespaces: absent, or exactly ["network"].
func canonicalHostNamespaces(ns []string) bool {
	return ns == nil || (len(ns) == 1 && ns[0] == "network")
}

// MigrateSpecV1 converts a version-1 spec to version 2 (spec section 4.1):
//
//   - image, command, environment, ports, mounts, registry_credential_id,
//     options.tty/read_only_root/ephemeral_root -> services.app.*
//   - volumes.<n>{source, destination, options} -> volumes.<n>{source,
//     options} + services.app.volumes[]{name, destination, readOnly: "ro" in
//     options}, sorted by name
//   - options.host_namespaces ["network"|"net"] -> network.mode host,
//     otherwise network.mode bridge; any other namespace is a rejection
//   - remaining options.* -> options.* (all_devices_allowed becomes
//     isolateDevices, inverted)
//   - edgewire.services[] -> same with service: app
//   - signature_policy, desiredState -> same
//   - services.app.secrets = ["*"] (every file in scope, as today)
//
// It never fails: whatever version 2 cannot hold is kept in memory so
// LegacyFromV2(MigrateSpecV1(x)) equals x exactly, and reported. A nil input
// returns nil.
func MigrateSpecV1(v1 *SpecV1) (*ConfigurationSpec, *MigrationReport) {
	rep := &MigrationReport{}
	if v1 == nil {
		return nil, rep
	}
	o := v1.Options
	svc := Service{
		Image:                v1.Image,
		Command:              slices.Clone(v1.Command),
		Environment:          maps.Clone(v1.Environment),
		Mounts:               cloneMounts(v1.Mounts),
		RegistryCredentialID: v1.RegistryCredentialID,
		Secrets:              []string{SecretsAll},
		TTY:                  o.TTY,
		ReadOnlyRoot:         o.ReadOnlyRoot,
		EphemeralRoot:        o.EphemeralRoot,
	}
	if v1.Ports != nil {
		svc.Ports = make([]ServicePort, len(v1.Ports))
		for i, p := range v1.Ports {
			svc.Ports[i] = ServicePort{Port: p.Port, Protocol: p.Protocol}
		}
	}
	out := &ConfigurationSpec{
		Version:         SpecVersion2,
		DesiredState:    v1.DesiredState,
		Network:         &SetNetwork{Mode: container.NetworkModeBridge},
		SignaturePolicy: v1.SignaturePolicy,
		Options: SetOptions{
			HostResolv:           o.HostResolvconf,
			HostHosts:            o.HostHostsFile,
			IsolateDevices:       !o.AllDevicesAllowed,
			ExposeDBus:           o.ExposeDBus,
			DisableHostBluetooth: o.DisableHostBluetooth,
			GPURuntime:           o.GPURuntime,
			ImageCleaning:        imageCleaningV2(o.ImageCleaning),
			NewPrivileges:        o.NewPrivileges,
			Privileged:           o.Privileged,
			ParentCgroupDevices:  o.ParentCgroupDevices,
			Cgroup:               o.Cgroup,
			MaskedPaths:          slices.Clone(o.MaskedPaths),
			ReadonlyPaths:        slices.Clone(o.ReadonlyPaths),
			Capabilities:         slices.Clone(o.Capabilities),
			Devices:              slices.Clone(o.Devices),
		},
	}

	host := false
	var other []string
	for _, ns := range o.HostNamespaces {
		switch ns {
		case "network", "net":
			host = true
		default:
			other = append(other, ns)
		}
	}
	if host {
		out.Network.Mode = container.NetworkModeHost
	}
	if !canonicalHostNamespaces(o.HostNamespaces) {
		out.legacy = &legacyResidue{HostNamespaces: slices.Clone(o.HostNamespaces)}
		if len(other) > 0 {
			rep.Rejections = append(rep.Rejections, MigrationIssue{
				Field:   "spec.options.host_namespaces",
				Message: fmt.Sprintf("host namespaces other than network are not supported by multi-service sets: %s", strings.Join(other, ", ")),
				Values:  slices.Clone(o.HostNamespaces),
			})
		} else {
			rep.Notes = append(rep.Notes, MigrationIssue{
				Field:   "spec.options.host_namespaces",
				Message: "non-canonical host network form; network.mode host",
				Values:  slices.Clone(o.HostNamespaces),
			})
		}
	}

	if v1.Volumes != nil {
		out.Volumes = make(map[string]SetVolume, len(v1.Volumes))
		names := make([]string, 0, len(v1.Volumes))
		for n := range v1.Volumes {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			v := v1.Volumes[n]
			out.Volumes[n] = SetVolume{Source: v.Source, Options: slices.Clone(v.Options)}
			svc.Volumes = append(svc.Volumes, ServiceVolume{Name: n, Destination: v.Destination, ReadOnly: slices.Contains(v.Options, "ro")})
		}
	}

	if v1.EdgeWire != nil {
		ew := &EdgeWireConfiguration{LAN: cloneLAN(v1.EdgeWire.LAN)}
		if v1.EdgeWire.Services != nil {
			ew.Services = make([]container.EdgeWireService, len(v1.EdgeWire.Services))
			for i, e := range v1.EdgeWire.Services {
				if e.Service != "" {
					rep.Rejections = append(rep.Rejections, MigrationIssue{
						Field:   fmt.Sprintf("spec.edgewire.services[%d].service", i),
						Message: "is not a version-1 field; send a version-2 spec to address services",
						Values:  []string{e.Service},
					})
				}
				e.Service = MigratedServiceName
				ew.Services[i] = e
			}
		}
		out.EdgeWire = ew
	}

	out.Services = map[string]Service{MigratedServiceName: svc}
	return out, rep
}

func legacyGPURuntime(svcRuntime, optsRuntime string) string {
	if svcRuntime != "" {
		return svcRuntime
	}
	return optsRuntime
}

// LegacyFromV2 converts a version-2 spec back to version 1, the shape the
// device wire is rendered from for agents without multi-service support. ok
// is false when version 1 cannot express the set (LegacyBlockers says why).
// For every migrated spec, LegacyFromV2(MigrateSpecV1(x)) equals x.
func LegacyFromV2(s *ConfigurationSpec) (*SpecV1, bool) {
	out, blockers := legacyFromV2(s)
	return out, len(blockers) == 0
}

// LegacyBlockers lists why a version-2 spec has no version-1 form (empty when
// it has one).
func LegacyBlockers(s *ConfigurationSpec) []string {
	_, b := legacyFromV2(s)
	return b
}

func legacyFromV2(s *ConfigurationSpec) (*SpecV1, []string) {
	if s == nil {
		return nil, []string{"spec is nil"}
	}
	name, svc, ok := s.SoleService()
	if !ok {
		return nil, []string{fmt.Sprintf("spec.services: %d services; version 1 runs exactly one", len(s.Services))}
	}
	f := "spec.services." + name
	var blockers []string
	block := func(format string, args ...any) { blockers = append(blockers, fmt.Sprintf(format, args...)) }

	if svc.Restart != "" && svc.Restart != container.RestartAlways {
		block("%s.restart: %q (version 1 always restarts)", f, svc.Restart)
	}
	if svc.Resources != nil && svc.Resources.Memory != "" {
		block("%s.resources.memory: per-service limits need multi-service support", f)
	}
	if len(svc.DependsOn) > 0 {
		block("%s.dependsOn: needs multi-service support", f)
	}
	if svc.Healthcheck != nil {
		block("%s.healthcheck: needs multi-service support", f)
	}
	if len(svc.Secrets) != 1 || svc.Secrets[0] != SecretsAll {
		block("%s.secrets: version 1 exposes every secret file; only [\"*\"] is expressible", f)
	}
	if len(svc.Args) > 0 {
		block("%s.args: needs multi-service support", f)
	}
	if len(s.Configs) > 0 {
		block("spec.configs: needs multi-service support")
	}
	// Every compose round-trip field needs an agent feature, which only
	// multi-service agents report.
	if fs := RequiredFeatures(s)[name]; len(fs) > 0 {
		block("%s: needs agent features %s", f, strings.Join(fs, ", "))
	}

	o := s.Options
	out := &SpecV1{
		Image:                svc.Image,
		DesiredState:         s.DesiredState,
		Command:              slices.Clone(svc.Command),
		Environment:          maps.Clone(svc.Environment),
		Mounts:               cloneMounts(svc.Mounts),
		RegistryCredentialID: svc.RegistryCredentialID,
		SignaturePolicy:      s.SignaturePolicy,
		Options: ContainerOptions{
			TTY:                  svc.TTY,
			HostResolvconf:       o.HostResolv,
			HostHostsFile:        o.HostHosts,
			NewPrivileges:        o.NewPrivileges,
			Privileged:           o.Privileged,
			ParentCgroupDevices:  o.ParentCgroupDevices,
			Cgroup:               o.Cgroup,
			MaskedPaths:          slices.Clone(o.MaskedPaths),
			ReadonlyPaths:        slices.Clone(o.ReadonlyPaths),
			AllDevicesAllowed:    !o.IsolateDevices,
			Capabilities:         slices.Clone(o.Capabilities),
			Devices:              slices.Clone(o.Devices),
			ReadOnlyRoot:         svc.ReadOnlyRoot,
			EphemeralRoot:        svc.EphemeralRoot,
			ImageCleaning:        imageCleaningV1(o.ImageCleaning),
			ExposeDBus:           o.ExposeDBus,
			DisableHostBluetooth: o.DisableHostBluetooth,
			GPURuntime:           legacyGPURuntime(svc.GPURuntime, o.GPURuntime),
		},
	}
	switch {
	case s.legacy != nil:
		out.Options.HostNamespaces = slices.Clone(s.legacy.HostNamespaces)
	case s.EffectiveNetworkMode() == container.NetworkModeHost:
		out.Options.HostNamespaces = []string{"network"}
	}

	if svc.Ports != nil {
		out.Ports = make([]Port, len(svc.Ports))
		for i, p := range svc.Ports {
			if p.HostPort != 0 && p.HostPort != p.Port {
				block("%s.ports[%d].hostPort: version 1 publishes the container port only", f, i)
			}
			out.Ports[i] = Port{Port: p.Port, Protocol: p.Protocol}
		}
	}

	if s.Volumes != nil {
		out.Volumes = make(map[string]VolumeMount, len(s.Volumes))
	}
	attached := map[string]int{}
	for i, a := range svc.Volumes {
		vol, ok := s.Volumes[a.Name]
		if !ok {
			block("%s.volumes[%d]: volume %q is not defined", f, i, a.Name)
			continue
		}
		attached[a.Name]++
		opts := slices.Clone(vol.Options)
		if a.ReadOnly && !slices.Contains(opts, "ro") {
			opts = append(opts, "ro")
		}
		if !a.ReadOnly && slices.Contains(opts, "ro") {
			block("%s.volumes[%d].readOnly: volume %q options contain \"ro\"", f, i, a.Name)
		}
		out.Volumes[a.Name] = VolumeMount{Source: vol.Source, Destination: a.Destination, Options: opts}
	}
	for _, n := range sortedKeys(s.Volumes) {
		switch {
		case attached[n] == 0:
			block("spec.volumes.%s: not attached to the service (version 1 mounts every volume)", n)
		case attached[n] > 1:
			block("spec.volumes.%s: attached more than once", n)
		}
		if s.Volumes[n].Backup != nil {
			block("spec.volumes.%s.backup: needs multi-service support", n)
		}
	}

	if s.EdgeWire != nil {
		ew := &EdgeWireConfiguration{LAN: cloneLAN(s.EdgeWire.LAN)}
		if s.EdgeWire.Services != nil {
			ew.Services = make([]container.EdgeWireService, len(s.EdgeWire.Services))
			for i, e := range s.EdgeWire.Services {
				if e.Service != "" && e.Service != name {
					block("spec.edgewire.services[%d].service: unknown service %q", i, e.Service)
				}
				e.Service = ""
				ew.Services[i] = e
			}
		}
		out.EdgeWire = ew
	}
	return out, blockers
}

func cloneMounts(in []Mount) []Mount {
	if in == nil {
		return nil
	}
	out := make([]Mount, len(in))
	for i, m := range in {
		m.Options = slices.Clone(m.Options)
		out[i] = m
	}
	return out
}

func imageCleaningV2(p *ImageCleaningPolicy) *SetImageCleaning {
	if p == nil {
		return nil
	}
	return &SetImageCleaning{Enabled: p.Enabled, RetentionCount: p.RetentionCount, MaxAgeDays: p.MaxAgeDays,
		PruneOnUpdate: p.PruneOnUpdate, PruneDangling: p.PruneDangling, IntervalHours: p.IntervalHours}
}

func imageCleaningV1(p *SetImageCleaning) *ImageCleaningPolicy {
	if p == nil {
		return nil
	}
	return &ImageCleaningPolicy{Enabled: p.Enabled, RetentionCount: p.RetentionCount, MaxAgeDays: p.MaxAgeDays,
		PruneOnUpdate: p.PruneOnUpdate, PruneDangling: p.PruneDangling, IntervalHours: p.IntervalHours}
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// FromV1 is MigrateSpecV1 without the report, for callers (and tests) that
// hold a known-good version-1 spec.
func FromV1(v1 *SpecV1) *ConfigurationSpec {
	s, _ := MigrateSpecV1(v1)
	return s
}

// GetDefaultConfigurationSpec returns the default fleet configuration (a
// fleet without a configuration): a one-service set, network.mode host, the
// migration of DefaultSpecV1 so devices keep receiving the same workload.
func GetDefaultConfigurationSpec() *ConfigurationSpec {
	s, _ := MigrateSpecV1(DefaultSpecV1())
	return s
}

// LegacySpec is LegacyFromV2 for callers that only run version-1 delivery
// (render, provisioning preload, rollouts) and treat an inexpressible set as
// an error until multi-service delivery lands.
func LegacySpec(s *ConfigurationSpec) (*SpecV1, error) {
	out, blockers := legacyFromV2(s)
	if len(blockers) > 0 {
		return nil, &FieldError{Field: "spec", Message: "not deliverable to version-1 agents: " + strings.Join(blockers, "; ")}
	}
	return out, nil
}

// RequireLegacyExpressible reports, as a *FieldError naming the blockers,
// that a spec has no version-1 form. Configuration writes no longer call it:
// a multi-service configuration may be created, and assigning it to devices
// whose agents lack desired.ProtocolServices is refused by the capability
// gate (services/setsupport) instead.
func RequireLegacyExpressible(s *ConfigurationSpec) error {
	_, err := LegacySpec(s)
	return err
}
