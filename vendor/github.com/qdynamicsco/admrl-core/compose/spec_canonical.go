package compose

import (
	"encoding/json"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/qdynamicsco/admrl-core/api/container"
)

// Canonical returns a normalised deep copy of s in which every effective
// default is explicit and every equivalent spelling has one form, so that
// two specs that mean the same thing are reflect.DeepEqual (compose
// round-trip invariant 2, the update diff and "unchanged" detection):
//
//   - desiredState RUNNING, network mode bridge, restart always,
//     dependsOn condition service_started, processDefaults root;
//   - port protocol tcp, hostPort equal to port -> 0;
//   - healthcheck interval, timeout and retries filled with the device
//     defaults, durations as whole seconds ("60s"), onUnhealthy restart;
//   - memory quantities (memory, memoryReservation, shmSize) as bytes, CPUs
//     in their shortest decimal form, stopGracePeriod as "Ns";
//   - devices with target == source or permissions rwm drop them, config
//     mounts with mode 0444 drop it, config mounts sorted by target;
//   - capability lists and DNS options sorted (they are sets);
//   - nil and empty collections are the same (nil);
//   - mounts in the order compose export writes them (bind-like before
//     tmpfs) unless their destinations nest, where order matters.
//
// The legacy residue of a stored version-1 row is kept. nil for nil.
func Canonical(s *ConfigurationSpec) *ConfigurationSpec {
	if s == nil {
		return nil
	}
	out := *s
	out.Version = SpecVersion2
	out.DesiredState = strings.ToUpper(strings.TrimSpace(s.DesiredState))
	if out.DesiredState == "" {
		out.DesiredState = DesiredStateRunning
	}
	out.Network = &SetNetwork{Mode: s.EffectiveNetworkMode()}
	out.Services = nil
	if len(s.Services) > 0 {
		out.Services = make(map[string]Service, len(s.Services))
		for name, svc := range s.Services {
			out.Services[name] = canonicalService(svc)
		}
	}
	out.Volumes = nil
	if len(s.Volumes) > 0 {
		out.Volumes = make(map[string]SetVolume, len(s.Volumes))
		for name, v := range s.Volumes {
			v.Options = nilIfEmpty(slices.Clone(v.Options))
			if v.Backup != nil {
				b := *v.Backup
				v.Backup = &b
			}
			out.Volumes[name] = v
		}
	}
	out.Configs = nil
	if len(s.Configs) > 0 {
		out.Configs = make(map[string]SetConfig, len(s.Configs))
		for name, c := range s.Configs {
			out.Configs[name] = c
		}
	}
	if s.EdgeWire != nil {
		ew := &EdgeWireConfiguration{Services: slices.Clone(s.EdgeWire.Services), LAN: cloneLAN(s.EdgeWire.LAN)}
		out.EdgeWire = ew
	}
	out.Options = canonicalOptions(s.Options)
	if s.SignaturePolicy != nil {
		// A JSON round trip folds nil and empty members the way export and
		// import do.
		var sp container.SignaturePolicy
		if b, err := json.Marshal(s.SignaturePolicy); err == nil && json.Unmarshal(b, &sp) == nil {
			out.SignaturePolicy = &sp
		}
	}
	return &out
}

func canonicalOptions(o SetOptions) SetOptions {
	if o.GPURuntime == container.GPURuntimeAdmiral {
		o.GPURuntime = ""
	}
	o.MaskedPaths = nilIfEmpty(slices.Clone(o.MaskedPaths))
	o.ReadonlyPaths = nilIfEmpty(slices.Clone(o.ReadonlyPaths))
	o.Capabilities = nilIfEmpty(slices.Clone(o.Capabilities))
	o.Devices = nilIfEmpty(slices.Clone(o.Devices))
	if o.ImageCleaning != nil {
		ic := *o.ImageCleaning
		o.ImageCleaning = &ic
	}
	return o
}

func canonicalService(svc Service) Service {
	svc.Image = strings.TrimSpace(svc.Image)
	svc.Command = nilIfEmpty(slices.Clone(svc.Command))
	svc.Args = nilIfEmpty(slices.Clone(svc.Args))
	svc.Environment = nilMapIfEmpty(cloneStringMap(svc.Environment))
	svc.Labels = nilMapIfEmpty(cloneStringMap(svc.Labels))
	svc.Sysctls = nilMapIfEmpty(cloneStringMap(svc.Sysctls))
	svc.Secrets = nilIfEmpty(slices.Clone(svc.Secrets))
	svc.GroupAdd = nilIfEmpty(slices.Clone(svc.GroupAdd))
	svc.Aliases = nilIfEmpty(slices.Clone(svc.Aliases))
	svc.ExtraHosts = nilIfEmpty(slices.Clone(svc.ExtraHosts))
	if svc.Restart == "" {
		svc.Restart = container.RestartAlways
	}
	if svc.ProcessDefaults == "" {
		svc.ProcessDefaults = container.ProcessDefaultsRoot
	}

	var ports []ServicePort
	for _, p := range svc.Ports {
		p.Protocol = strings.ToLower(strings.TrimSpace(p.Protocol))
		if p.Protocol == "" {
			p.Protocol = "tcp"
		}
		if p.HostPort == p.Port {
			p.HostPort = 0
		}
		ports = append(ports, p)
	}
	svc.Ports = ports

	var vols []ServiceVolume
	for _, v := range svc.Volumes {
		v.Destination = path.Clean(v.Destination)
		vols = append(vols, v)
	}
	svc.Volumes = vols

	svc.Mounts = canonicalMounts(svc.Mounts)

	if r := svc.Resources; r != nil {
		c := ServiceResources{Pids: r.Pids}
		c.Memory = canonicalQuantity(r.Memory)
		c.MemoryReservation = canonicalQuantity(r.MemoryReservation)
		if r.CPUs != "" {
			if m, err := ParseCPUs(r.CPUs); err == nil {
				c.CPUs = FormatMilliCPUs(m)
			} else {
				c.CPUs = r.CPUs
			}
		}
		svc.Resources = nil
		if c != (ServiceResources{}) {
			svc.Resources = &c
		}
	}
	svc.ShmSize = canonicalQuantity(svc.ShmSize)
	svc.StopGracePeriod = canonicalSeconds(svc.StopGracePeriod)

	if len(svc.DependsOn) == 0 {
		svc.DependsOn = nil
	} else {
		deps := make(map[string]ServiceDependency, len(svc.DependsOn))
		for n, d := range svc.DependsOn {
			if d.Condition == "" {
				d.Condition = container.DependencyStarted
			}
			deps[n] = d
		}
		svc.DependsOn = deps
	}

	if hc := svc.Healthcheck; hc != nil {
		c := *hc
		c.Test = slices.Clone(hc.Test)
		c.Interval = canonicalSeconds(c.Interval)
		if c.Interval == "" {
			c.Interval = strconv.Itoa(container.DefaultHealthcheckIntervalSeconds) + "s"
		}
		c.Timeout = canonicalSeconds(c.Timeout)
		if c.Timeout == "" {
			c.Timeout = strconv.Itoa(container.DefaultHealthcheckTimeoutSeconds) + "s"
		}
		if c.Retries == 0 {
			c.Retries = container.DefaultHealthcheckRetries
		}
		c.StartPeriod = canonicalSeconds(c.StartPeriod)
		if c.OnUnhealthy == "" {
			c.OnUnhealthy = container.OnUnhealthyRestart
		}
		svc.Healthcheck = &c
	}

	if len(svc.CapAdd) > 0 {
		svc.CapAdd = slices.Clone(svc.CapAdd)
		sort.Strings(svc.CapAdd)
	} else {
		svc.CapAdd = nil
	}
	if len(svc.CapDrop) > 0 {
		svc.CapDrop = slices.Clone(svc.CapDrop)
		sort.Strings(svc.CapDrop)
	} else {
		svc.CapDrop = nil
	}
	if d := svc.DNS; d != nil {
		c := ServiceDNS{Servers: nilIfEmpty(slices.Clone(d.Servers)), Search: nilIfEmpty(slices.Clone(d.Search)), Options: nilIfEmpty(slices.Clone(d.Options))}
		sort.Strings(c.Options)
		svc.DNS = nil
		if c.Servers != nil || c.Search != nil || c.Options != nil {
			svc.DNS = &c
		}
	}
	var devs []ServiceDevice
	for _, d := range svc.Devices {
		if d.Target == d.Source {
			d.Target = ""
		}
		if d.Permissions == container.DefaultDevicePermissions {
			d.Permissions = ""
		}
		devs = append(devs, d)
	}
	svc.Devices = devs
	if len(svc.Ulimits) == 0 {
		svc.Ulimits = nil
	} else {
		u := make(map[string]ServiceUlimit, len(svc.Ulimits))
		for k, v := range svc.Ulimits {
			u[k] = v
		}
		svc.Ulimits = u
	}
	var cfgs []ServiceConfig
	for _, c := range svc.Configs {
		if c.Mode == container.DefaultConfigMode {
			c.Mode = 0
		}
		c.UID, c.GID = cloneIntPtr(c.UID), cloneIntPtr(c.GID)
		cfgs = append(cfgs, c)
	}
	sort.SliceStable(cfgs, func(i, j int) bool { return cfgs[i].Target < cfgs[j].Target })
	svc.Configs = cfgs
	return svc
}

// isTmpfsMount reports a tmpfs mount (exported under compose tmpfs).
func isTmpfsMount(m Mount) bool { return m.Type == "tmpfs" }

// mountsNest reports whether any two mount destinations are equal or one
// lies under the other (then their order matters).
func mountsNest(ms []Mount) bool {
	for i := range ms {
		for j := range ms {
			if i == j {
				continue
			}
			a, b := path.Clean(ms[i].Destination), path.Clean(ms[j].Destination)
			if a == b || strings.HasPrefix(b, strings.TrimSuffix(a, "/")+"/") {
				return true
			}
		}
	}
	return false
}

// exportMountOrder is the order compose export writes mounts in (bind-like
// mounts from volumes:, then tmpfs: entries), each group in spec order.
func exportMountOrder(ms []Mount) []Mount {
	var out []Mount
	for _, m := range ms {
		if !isTmpfsMount(m) {
			out = append(out, m)
		}
	}
	for _, m := range ms {
		if isTmpfsMount(m) {
			out = append(out, m)
		}
	}
	return out
}

func canonicalMounts(in []Mount) []Mount {
	if len(in) == 0 {
		return nil
	}
	ms := make([]Mount, len(in))
	for i, m := range in {
		m.Options = nilIfEmpty(slices.Clone(m.Options))
		if m.Type == "" && (slices.Contains(m.Options, "bind") || slices.Contains(m.Options, "rbind")) {
			m.Type = "bind"
		}
		if isTmpfsMount(m) {
			m.Source = "tmpfs"
		}
		ms[i] = m
	}
	if mountsNest(ms) {
		return ms
	}
	return exportMountOrder(ms)
}

// canonicalQuantity is a memory quantity as plain bytes ("" stays "";
// an unparsable value is kept for Validate to report).
func canonicalQuantity(q string) string {
	if strings.TrimSpace(q) == "" {
		return ""
	}
	n, err := ParseMemory(q)
	if err != nil {
		return q
	}
	return strconv.FormatInt(n, 10)
}

// canonicalSeconds is a whole-seconds duration as "Ns" ("" and "0s" -> "").
func canonicalSeconds(d string) string {
	if strings.TrimSpace(d) == "" {
		return ""
	}
	n, err := ParseWholeSeconds(d)
	if err != nil {
		if strings.TrimSpace(d) == "0s" || strings.TrimSpace(d) == "0" {
			return ""
		}
		return d
	}
	return strconv.Itoa(n) + "s"
}

func nilIfEmpty[T any](s []T) []T {
	if len(s) == 0 {
		return nil
	}
	return s
}

func nilMapIfEmpty(m map[string]string) map[string]string {
	if len(m) == 0 {
		return nil
	}
	return m
}

func cloneStringMap(m map[string]string) map[string]string {
	if m == nil {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}
