package compose

import (
	"fmt"
	"maps"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/qdynamicsco/admrl-core/api/container"
	"github.com/qdynamicsco/admrl-core/api/desired"
)

// Spec fields added for the compose round trip (specs/compose-roundtrip.md
// section 1.1 and 1.1a). JSON/BSON keys are the spec YAML keys. Every field
// is optional: an existing spec decodes and renders byte-for-byte as before.

// ServiceExtraHost is one extra hosts-file entry.
type ServiceExtraHost struct {
	// Host name.
	Host string `bson:"host" json:"host" example:"printer.local"`
	// IP address, or host-gateway for the set gateway.
	IP string `bson:"ip" json:"ip" example:"192.168.1.20"`
}

// ServiceDNS is a per-service resolver configuration.
type ServiceDNS struct {
	// Name server addresses.
	Servers []string `bson:"servers,omitempty" json:"servers,omitempty"`
	// Search domains.
	Search []string `bson:"search,omitempty" json:"search,omitempty"`
	// resolv.conf options (ndots:2, ...).
	Options []string `bson:"options,omitempty" json:"options,omitempty"`
}

// ServiceDevice exposes a host device node.
type ServiceDevice struct {
	// Host path under /dev.
	Source string `bson:"source" json:"source" example:"/dev/ttyUSB0"`
	// Path in the container; the source path when omitted.
	Target string `bson:"target,omitempty" json:"target,omitempty"`
	// Cgroup access, a subset of rwm (rwm when omitted).
	Permissions string `bson:"permissions,omitempty" json:"permissions,omitempty" example:"rw"`
}

// ServiceUlimit is one rlimit; -1 is unlimited.
type ServiceUlimit struct {
	// Soft limit the kernel enforces; -1 is unlimited.
	Soft int64 `bson:"soft" json:"soft" example:"65536"`
	// Hard ceiling the soft limit may be raised to; -1 is unlimited.
	Hard int64 `bson:"hard" json:"hard" example:"65536"`
}

// ServiceConfig mounts a set-level config file read-only.
type ServiceConfig struct {
	// Name of a config in the set's configs.
	Source string `bson:"source" json:"source" example:"mosquitto.conf"`
	// Absolute file path in the container.
	Target string `bson:"target" json:"target" example:"/mosquitto/config/mosquitto.conf"`
	// File mode (0444 when omitted), at most 0777.
	Mode uint32 `bson:"mode,omitempty" json:"mode,omitempty" example:"292"`
	// File owner; the service's effective user when omitted.
	UID *int `bson:"uid,omitempty" json:"uid,omitempty"`
	// File group; that user's primary group when omitted.
	GID *int `bson:"gid,omitempty" json:"gid,omitempty"`
}

// SetConfig is a managed, non-secret config file (UTF-8 text).
type SetConfig struct {
	// File content; may be empty.
	Content string `bson:"content" json:"content"`
}

// EffectiveProcessDefaults is processDefaults, root when unset.
func (svc *Service) EffectiveProcessDefaults() string {
	if svc == nil || svc.ProcessDefaults == "" {
		return container.ProcessDefaultsRoot
	}
	return svc.ProcessDefaults
}

// ParseCPUs parses a decimal CPU count ("1.5") into thousandths of a CPU.
func ParseCPUs(s string) (int64, error) {
	v := strings.TrimSpace(s)
	whole, frac, hasFrac := strings.Cut(v, ".")
	if v == "" || (whole == "" && !hasFrac) || len(frac) > 3 || (hasFrac && frac == "") {
		return 0, fmt.Errorf("%q is not a CPU count such as 1.5 (at most 3 decimals)", s)
	}
	if whole == "" {
		whole = "0"
	}
	w, err := strconv.ParseInt(whole, 10, 32)
	if err != nil || w < 0 {
		return 0, fmt.Errorf("%q is not a CPU count such as 1.5", s)
	}
	f := int64(0)
	if frac != "" {
		for len(frac) < 3 {
			frac += "0"
		}
		if f, err = strconv.ParseInt(frac, 10, 32); err != nil || f < 0 {
			return 0, fmt.Errorf("%q is not a CPU count such as 1.5", s)
		}
	}
	m := w*1000 + f
	if m <= 0 {
		return 0, fmt.Errorf("%q must be more than 0", s)
	}
	return m, nil
}

// FormatMilliCPUs is the canonical decimal form of a CPU count ("1.5").
func FormatMilliCPUs(m int64) string {
	s := strconv.FormatInt(m/1000, 10)
	if r := m % 1000; r != 0 {
		s += strings.TrimRight(fmt.Sprintf(".%03d", r), "0")
	}
	return s
}

// ParseWholeSeconds parses a positive duration of whole seconds ("30s").
func ParseWholeSeconds(v string) (int, error) {
	d, err := time.ParseDuration(strings.TrimSpace(v))
	if err != nil {
		return 0, fmt.Errorf("%q is not a duration such as 30s", v)
	}
	if d <= 0 || d%time.Second != 0 {
		return 0, fmt.Errorf("%q must be a positive whole number of seconds", v)
	}
	return int(d / time.Second), nil
}

// validateComposeFields checks the backend form of the compose round-trip
// fields of one service (quantities, durations, enums); the structural
// rules are container.ServiceSet.Validate's.
func (svc *Service) validateComposeFields(f string) error {
	if svc.Systemd && svc.ReadOnlyRoot {
		return fieldErrorf(f+".systemd", "systemd needs a writable root (readOnlyRoot is set)")
	}
	if len(svc.Args) > 0 && len(svc.Command) > 0 {
		return fieldErrorf(f+".args", "is mutually exclusive with command (command is the full argv; args keeps the image ENTRYPOINT)")
	}
	switch svc.ProcessDefaults {
	case "", container.ProcessDefaultsRoot, container.ProcessDefaultsImage:
	default:
		return fieldErrorf(f+".processDefaults", "must be %q or %q, got %q", container.ProcessDefaultsRoot, container.ProcessDefaultsImage, svc.ProcessDefaults)
	}
	if r := svc.Resources; r != nil {
		if r.CPUs != "" {
			if _, err := ParseCPUs(r.CPUs); err != nil {
				return fieldErrorf(f+".resources.cpus", "%v", err)
			}
		}
		if r.Pids < 0 {
			return fieldErrorf(f+".resources.pids", "must not be negative")
		}
		if r.MemoryReservation != "" {
			if _, err := ParseMemory(r.MemoryReservation); err != nil {
				return fieldErrorf(f+".resources.memoryReservation", "%v", err)
			}
		}
	}
	if svc.ShmSize != "" {
		if _, err := ParseMemory(svc.ShmSize); err != nil {
			return fieldErrorf(f+".shmSize", "%v", err)
		}
	}
	if svc.StopGracePeriod != "" {
		n, err := ParseWholeSeconds(svc.StopGracePeriod)
		if err != nil {
			return fieldErrorf(f+".stopGracePeriod", "%v", err)
		}
		if n > container.MaxStopGraceSeconds {
			return fieldErrorf(f+".stopGracePeriod", "must be at most %ds", container.MaxStopGraceSeconds)
		}
	}
	if svc.StopSignal != "" {
		if n, err := container.NormalizeSignal(svc.StopSignal); err != nil || n != svc.StopSignal {
			return fieldErrorf(f+".stopSignal", "%q must be a signal name such as SIGTERM", svc.StopSignal)
		}
	}
	for i, c := range svc.CapAdd {
		if n, err := container.NormalizeCapability(c); err != nil || n != c {
			return fieldErrorf(fmt.Sprintf("%s.capAdd[%d]", f, i), "%q must be a capability name such as CAP_NET_ADMIN, or ALL", c)
		}
	}
	for i, c := range svc.CapDrop {
		if n, err := container.NormalizeCapability(c); err != nil || n != c {
			return fieldErrorf(fmt.Sprintf("%s.capDrop[%d]", f, i), "%q must be a capability name such as CAP_NET_ADMIN, or ALL", c)
		}
	}
	if hc := svc.Healthcheck; hc != nil {
		switch hc.OnUnhealthy {
		case "", container.OnUnhealthyRestart, container.OnUnhealthyNone:
		default:
			return fieldErrorf(f+".healthcheck.onUnhealthy", "must be %q or %q, got %q", container.OnUnhealthyRestart, container.OnUnhealthyNone, hc.OnUnhealthy)
		}
	}
	return nil
}

// validateConfigs checks the set-level configs (the content must be UTF-8;
// sizes and names are container.ServiceSet.Validate's).
func (s *ConfigurationSpec) validateConfigs() error {
	for _, name := range sortedKeys(s.Configs) {
		if !utf8.ValidString(s.Configs[name].Content) {
			return fieldErrorf("spec.configs."+name+".content", "must be UTF-8 text (binary files belong in secret files)")
		}
	}
	for _, n := range s.ServiceNames() {
		for i, c := range s.Services[n].Configs {
			if _, ok := s.Configs[c.Source]; !ok {
				return fieldErrorf(fmt.Sprintf("spec.services.%s.configs[%d].source", n, i), "config %q is not defined in spec.configs", c.Source)
			}
		}
	}
	return nil
}

// WireSet is the pure version-2 spec -> wire mapping (no credentials,
// signature merge, secret content or Requires), services in dependency
// order (ties by name), validated. The renderer adds the rest.
func (s *ConfigurationSpec) WireSet() (*container.ServiceSet, error) {
	if s == nil {
		return nil, fmt.Errorf("spec is nil")
	}
	if err := s.validateCounts(); err != nil {
		return nil, err // before the per-service mapping and TopoOrder
	}
	set, err := s.wireSet()
	if err != nil {
		return nil, err
	}
	ordered, err := set.TopoOrder()
	if err != nil {
		return nil, err
	}
	set.Services = ordered
	if err := set.Validate(); err != nil {
		return nil, err
	}
	return set, nil
}

// wireSet maps every field, services sorted by name, without validation.
func (s *ConfigurationSpec) wireSet() (*container.ServiceSet, error) {
	set := &container.ServiceSet{
		DesiredState: s.DesiredState,
		Network:      &container.SetNetwork{Mode: s.EffectiveNetworkMode()},
	}
	o := s.Options
	set.Options = &container.Options{
		HostResolvconf:       o.HostResolv,
		HostHostsFile:        o.HostHosts,
		IsolateDevices:       o.IsolateDevices,
		ExposeDBus:           o.ExposeDBus,
		DisableHostBluetooth: o.DisableHostBluetooth,
		GPURuntime:           o.GPURuntime,
	}
	if ic := o.ImageCleaning; ic != nil {
		set.Options.ImageCleaning = &container.ImageCleaningPolicy{
			Enabled: ic.Enabled, RetentionCount: ic.RetentionCount, MaxAgeDays: ic.MaxAgeDays,
			PruneOnUpdate: ic.PruneOnUpdate, PruneDangling: ic.PruneDangling, IntervalHours: ic.IntervalHours,
		}
		// Same as the single workload: older agents read RetentionLimit.
		if ic.RetentionCount > 0 {
			set.Options.RetentionLimit = ic.RetentionCount
		}
	}
	if len(s.Volumes) > 0 {
		set.Volumes = make(map[string]container.Volume, len(s.Volumes))
		for name, v := range s.Volumes {
			wv := container.Volume{Source: v.Source, Options: slices.Clone(v.Options)}
			if v.Backup != nil {
				wv.Backup = &container.BackupPolicy{Enabled: v.Backup.Enabled}
			}
			set.Volumes[name] = wv
		}
	}
	for _, name := range sortedKeys(s.Configs) {
		set.ConfigFiles = append(set.ConfigFiles, container.ConfigFile{Name: name, Content: []byte(s.Configs[name].Content)})
	}
	names := s.ServiceNames()
	for _, name := range names {
		w, err := s.Services[name].wire(name)
		if err != nil {
			return nil, err
		}
		set.Services = append(set.Services, w)
	}
	if s.EdgeWire != nil {
		ew := &container.EdgeWireConfiguration{Services: make([]container.EdgeWireService, len(s.EdgeWire.Services)), LAN: cloneLAN(s.EdgeWire.LAN)}
		for i, e := range s.EdgeWire.Services {
			// A single-service set may omit the target; the wire always
			// names it so the agent pins the right network namespace.
			if e.Service == "" && len(names) == 1 {
				e.Service = names[0]
			}
			ew.Services[i] = e
		}
		set.EdgeWire = ew
	}
	return set, nil
}

// wire maps one service.
func (svc Service) wire(name string) (container.Service, error) {
	w := container.Service{
		Name:          name,
		Image:         svc.Image,
		Command:       slices.Clone(svc.Command),
		Environment:   maps.Clone(svc.Environment),
		Restart:       svc.Restart,
		Secrets:       slices.Clone(svc.Secrets),
		Interactive:   svc.TTY,
		ReadOnlyRoot:  svc.ReadOnlyRoot,
		EphemeralRoot: svc.EphemeralRoot,

		Args:               slices.Clone(svc.Args),
		User:               svc.User,
		GroupAdd:           slices.Clone(svc.GroupAdd),
		WorkingDir:         svc.WorkingDir,
		ProcessDefaults:    svc.ProcessDefaults,
		Hostname:           svc.Hostname,
		Aliases:            slices.Clone(svc.Aliases),
		Labels:             maps.Clone(svc.Labels),
		RestartMaxAttempts: svc.RestartMaxAttempts,
		Privileged:         svc.Privileged,
		CapAdd:             slices.Clone(svc.CapAdd),
		CapDrop:            slices.Clone(svc.CapDrop),
		Sysctls:            maps.Clone(svc.Sysctls),
		StopSignal:         svc.StopSignal,
		Init:               svc.Init,
		Systemd:            svc.Systemd,
		Wifi:               svc.Wifi,
		GPURuntime:         svc.GPURuntime,
		UpdateHold:         svc.UpdateHold,
		NoNewPrivileges:    svc.NoNewPrivileges,
	}
	f := "spec.services." + name
	for _, m := range svc.Mounts {
		w.Mounts = append(w.Mounts, container.Mount{Type: m.Type, Source: m.Source, Destination: m.Destination, Options: slices.Clone(m.Options)})
	}
	for _, v := range svc.Volumes {
		w.VolumeMounts = append(w.VolumeMounts, container.VolumeMount{Name: v.Name, Destination: v.Destination, ReadOnly: v.ReadOnly})
	}
	for _, p := range svc.Ports {
		w.Ports = append(w.Ports, container.Port{Port: p.Port.WireInt16(), Protocol: p.Protocol, HostPort: uint16(p.HostPort)})
	}
	if r := svc.Resources; r != nil {
		var wr container.Resources
		if r.Memory != "" {
			n, err := ParseMemory(r.Memory)
			if err != nil {
				return w, fieldErrorf(f+".resources.memory", "%v", err)
			}
			wr.MemoryBytes = n
		}
		if r.CPUs != "" {
			n, err := ParseCPUs(r.CPUs)
			if err != nil {
				return w, fieldErrorf(f+".resources.cpus", "%v", err)
			}
			wr.MilliCPUs = n
		}
		wr.PidsLimit = r.Pids
		if r.MemoryReservation != "" {
			n, err := ParseMemory(r.MemoryReservation)
			if err != nil {
				return w, fieldErrorf(f+".resources.memoryReservation", "%v", err)
			}
			wr.MemoryLowBytes = n
		}
		if wr != (container.Resources{}) {
			w.Resources = &wr
		}
	}
	deps := make([]string, 0, len(svc.DependsOn))
	for d := range svc.DependsOn {
		deps = append(deps, d)
	}
	sort.Strings(deps)
	for _, d := range deps {
		w.DependsOn = append(w.DependsOn, container.Dependency{Service: d, Condition: svc.DependsOn[d].Condition})
	}
	if svc.Healthcheck != nil {
		hc, err := svc.Healthcheck.wire()
		if err != nil {
			return w, fieldErrorf(f+".healthcheck", "%v", err)
		}
		w.Healthcheck = hc
	}
	for _, h := range svc.ExtraHosts {
		w.ExtraHosts = append(w.ExtraHosts, container.ExtraHost{Host: h.Host, IP: h.IP})
	}
	if d := svc.DNS; d != nil && (len(d.Servers) > 0 || len(d.Search) > 0 || len(d.Options) > 0) {
		w.DNS = &container.DNSConfig{Servers: slices.Clone(d.Servers), Search: slices.Clone(d.Search), Options: slices.Clone(d.Options)}
	}
	for _, d := range svc.Devices {
		w.Devices = append(w.Devices, container.Device{Source: d.Source, Target: d.Target, Permissions: d.Permissions})
	}
	if len(svc.Ulimits) > 0 {
		w.Ulimits = make(map[string]container.Ulimit, len(svc.Ulimits))
		for k, u := range svc.Ulimits {
			w.Ulimits[k] = container.Ulimit{Soft: u.Soft, Hard: u.Hard}
		}
	}
	if svc.ShmSize != "" {
		n, err := ParseMemory(svc.ShmSize)
		if err != nil {
			return w, fieldErrorf(f+".shmSize", "%v", err)
		}
		w.ShmSizeBytes = n
	}
	w.IPC = svc.IPC
	if svc.StopGracePeriod != "" {
		n, err := ParseWholeSeconds(svc.StopGracePeriod)
		if err != nil {
			return w, fieldErrorf(f+".stopGracePeriod", "%v", err)
		}
		w.StopGraceSeconds = n
	}
	for _, c := range svc.Configs {
		w.Configs = append(w.Configs, container.ConfigMount{Source: c.Source, Target: c.Target, Mode: c.Mode, UID: cloneIntPtr(c.UID), GID: cloneIntPtr(c.GID)})
	}
	return w, nil
}

func cloneIntPtr(p *int) *int {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

// RequiredFeatures lists, per service, the agent features (desired.Feature*)
// the spec needs: the wire derivation desired.ServiceFeatures on the
// rendered set, so the backend gate, the render stamp and the agent check
// cannot drift. Services without features are absent; nil when none.
func RequiredFeatures(s *ConfigurationSpec) map[string][]string {
	if s == nil {
		return nil
	}
	set, err := s.wireSet()
	if err != nil {
		return nil
	}
	var out map[string][]string
	for _, svc := range set.Services {
		if fs := desired.ServiceFeatures(svc); len(fs) > 0 {
			if out == nil {
				out = map[string][]string{}
			}
			out[svc.Name] = fs
		}
	}
	return out
}

// SetFeatures is the union of RequiredFeatures, sorted; nil when none.
func SetFeatures(s *ConfigurationSpec) []string {
	if s == nil {
		return nil
	}
	set, err := s.wireSet()
	if err != nil {
		return nil
	}
	return desired.SetFeatures(*set)
}

// HostAccess lists the spec's host access uses for the fleet security
// policy gate (amended D9): container.ServiceSet.HostAccess on the wire
// form, plus the version-1 host namespaces (pid, ipc) a stored row keeps as
// legacy residue, plus whole-/dev (and root) binds. Deterministic; nil when
// none, and nil when the spec cannot be mapped: gates use HostAccessUses,
// which reports that error (fail closed).
func HostAccess(s *ConfigurationSpec) []container.HostAccessUse {
	u, _ := HostAccessUses(s)
	return u
}

// HostAccessUses is HostAccess with the mapping error: a spec whose host
// access cannot be classified must be refused by a gate, never treated as
// using none.
func HostAccessUses(s *ConfigurationSpec) ([]container.HostAccessUse, error) {
	if s == nil {
		return nil, nil
	}
	set, err := s.wireSet()
	if err != nil {
		return nil, fmt.Errorf("classify host access: %w", err)
	}
	if ns := s.ExtraHostNamespaces(); len(ns) > 0 {
		set.Options.HostNamespaces = ns
	}
	return append(set.HostAccess(), wholeDevBindUses(set)...), nil
}

// wholeDevBindUses are the bind mounts of the whole device tree (/dev, or
// the host root, which contains it) in a set with isolateDevices: the core
// classifier counts binds under /dev/ only, and such a bind undoes the
// isolation, exposing every device node. Without isolateDevices the agent
// already gives services all of /dev (the default spec binds it too), which
// the contract does not count as a use. Legacy (existing field).
func wholeDevBindUses(set *container.ServiceSet) []container.HostAccessUse {
	if set.Options == nil || !set.Options.IsolateDevices {
		return nil
	}
	var out []container.HostAccessUse
	svcs := append([]container.Service(nil), set.Services...)
	sort.SliceStable(svcs, func(i, j int) bool { return svcs[i].Name < svcs[j].Name })
	for _, svc := range svcs {
		for _, m := range svc.Mounts {
			src := path.Clean(m.Source)
			if !strings.HasPrefix(m.Source, "/") || (src != "/dev" && src != "/") || !isBindMount(m) {
				continue
			}
			out = append(out, container.HostAccessUse{Service: svc.Name, Kind: container.HostAccessDevice, Detail: src, Legacy: true})
		}
	}
	return out
}

func isBindMount(m container.Mount) bool {
	if m.Type == "bind" {
		return true
	}
	for _, o := range m.Options {
		if o == "bind" || o == "rbind" {
			return true
		}
	}
	return false
}

// HostAccessKinds is the sorted, deduplicated list of the kinds of
// HostAccess (for the configuration.version.created audit detail).
func HostAccessKinds(s *ConfigurationSpec) []string {
	seen := map[string]bool{}
	var out []string
	for _, u := range HostAccess(s) {
		if !seen[u.Kind] {
			seen[u.Kind] = true
			out = append(out, u.Kind)
		}
	}
	sort.Strings(out)
	return out
}

// HasLegacyHostAccess reports whether the spec uses host access through a
// field that predates the gate (a /dev bind mount or pid/ipc host
// namespaces): the grandfathering criterion of the one-time migration.
func HasLegacyHostAccess(s *ConfigurationSpec) bool {
	for _, u := range HostAccess(s) {
		if u.Legacy {
			return true
		}
	}
	return false
}
