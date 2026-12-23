package compose

import (
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/qdynamicsco/admrl-core/api/container"
)

// svcConv collects one service while its keys are read.
type svcConv struct {
	p                   string
	svc                 Service
	entrypoint, command []string
	haveEntry, haveCmd  bool
	binds, tmpfs        []Mount
	host                bool
	restartSeen         bool
	x                   *composeServiceXAdmrl
}

// service converts one compose service; host reports network_mode: host.
func (c *composeConv) service(p string, raw map[string]any) (Service, bool) {
	s := &svcConv{p: p}
	var dropped []string
	for _, k := range sortedAnyKeys(raw) {
		v := raw[k]
		kp := p + "." + k
		if strings.HasPrefix(k, "x-") && k != "x-admrl" {
			dropped = append(dropped, k)
			continue
		}
		row, known := composeKeyIndex[k]
		if !known {
			c.errorf(kp, "unknown service key %q", k)
			continue
		}
		switch row.Action {
		case ComposeWarn:
			c.warnf(kp, "ignored: %s", row.Hint)
			continue
		case ComposeRefuse:
			if c.refusedHandled(s, k, kp, v, raw) {
				continue
			}
			c.errorf(kp, "%s is not supported: %s", k, row.Hint)
			continue
		}
		c.serviceKey(s, k, kp, v)
	}
	c.warnDroppedX(p, dropped)
	if raw["image"] == nil {
		c.errorf(p+".image", "image is required")
	}
	switch {
	case s.haveEntry:
		if len(s.entrypoint) == 0 && !s.haveCmd {
			c.errorf(p+".entrypoint", "an empty entrypoint without command leaves nothing to run")
		}
		s.svc.Command = append(s.entrypoint, s.command...)
	case s.haveCmd:
		s.svc.Args = s.command
	}
	if !s.restartSeen {
		s.svc.Restart = container.RestartAlways
		c.warnf(p+".restart", "restart is not set: Admiral restarts the service always (the compose default is no)")
	}
	s.svc.ProcessDefaults = container.ProcessDefaultsImage
	c.applyServiceX(s)
	if len(s.svc.Configs) > 0 {
		slices.SortStableFunc(s.svc.Configs, func(a, b ServiceConfig) int { return strings.Compare(a.Target, b.Target) })
	}
	return s.svc, s.host
}

// refusedHandled covers the refused keys with accepted values (build with
// image, scale 1, security_opt no-new-privileges).
func (c *composeConv) refusedHandled(s *svcConv, k, kp string, v any, raw map[string]any) bool {
	switch k {
	case "env_file":
		c.serviceKey(s, k, kp, v)
		return true
	case "build":
		if raw["image"] != nil {
			c.warnf(kp, "ignored: the image is pulled, build is not run")
			return true
		}
	case "scale":
		if n, _ := c.scalar(kp, v); n == "1" {
			return true
		}
	case "security_opt":
		list, ok := v.([]any)
		if !ok {
			return false
		}
		for i, e := range list {
			o, _ := c.scalar(fmt.Sprintf("%s[%d]", kp, i), e)
			switch strings.ReplaceAll(o, "=", ":") {
			case "no-new-privileges", "no-new-privileges:true":
				c.warnf(fmt.Sprintf("%s[%d]", kp, i), "ignored: services never gain new privileges")
			default:
				c.errorf(fmt.Sprintf("%s[%d]", kp, i), "security_opt %q is not supported (only no-new-privileges:true)", o)
			}
		}
		return true
	}
	return false
}

func (c *composeConv) serviceKey(s *svcConv, k, kp string, v any) {
	svc := &s.svc
	switch k {
	case "image":
		if str, ok := c.scalar(kp, v); ok {
			svc.Image = str
		}
	case "command":
		s.command, s.haveCmd = c.argv(kp, v), true
	case "entrypoint":
		s.entrypoint, s.haveEntry = c.argv(kp, v), true
	case "environment":
		svc.Environment = c.environment(kp, v)
	case "env_file":
		if composeEmpty(v) {
			c.warnf(kp, "ignored: no files listed")
		} else {
			c.errorf(kp, "env_file cannot be read by the server: inline the variables under environment, or use admrl apply --compose (the CLI inlines env_file)")
		}
	case "ports":
		svc.Ports = c.ports(kp, v)
	case "volumes":
		c.volumes(s, kp, v)
	case "tmpfs":
		s.tmpfs = append(s.tmpfs, c.tmpfsList(kp, v)...)
	case "configs":
		c.serviceConfigs(s, kp, v)
	case "depends_on":
		svc.DependsOn = c.dependsOn(kp, v)
	case "restart":
		s.restartSeen = true
		svc.Restart, svc.RestartMaxAttempts = c.restart(kp, v)
	case "healthcheck":
		svc.Healthcheck = c.healthcheck(kp, v)
	case "deploy":
		c.deploy(s, kp, v)
	case "mem_limit":
		if q, ok := c.quantity(kp, v); ok {
			resources(svc).Memory = q
		}
	case "cpus":
		if q, ok := c.cpus(kp, v); ok {
			resources(svc).CPUs = q
		}
	case "pids_limit":
		if n, ok := c.integer(kp, v); ok && n > 0 {
			resources(svc).Pids = n
		}
	case "mem_reservation":
		if q, ok := c.quantity(kp, v); ok {
			resources(svc).MemoryReservation = q
		}
	case "network_mode":
		str, _ := c.scalar(kp, v)
		switch str {
		case "host":
			s.host = true
		case "bridge", "":
		default:
			c.errorf(kp, "network_mode %q is not supported: services share one bridge network (or host)", str)
		}
	case "networks":
		c.networks(s, kp, v)
	case "read_only":
		svc.ReadOnlyRoot = composeBool(v)
	case "secrets":
		svc.Secrets = c.serviceSecrets(kp, v)
	case "profiles":
		// Selection happened in profileSelected.
	case "user":
		if str, ok := c.scalar(kp, v); ok {
			svc.User = str
		}
	case "group_add":
		svc.GroupAdd = c.stringList(kp, v)
	case "working_dir":
		if str, ok := c.scalar(kp, v); ok {
			svc.WorkingDir = str
		}
	case "hostname":
		if str, ok := c.scalar(kp, v); ok {
			svc.Hostname = str
		}
	case "labels":
		svc.Labels = c.keyValues(kp, v)
	case "devices":
		svc.Devices = c.devices(kp, v)
	case "privileged":
		svc.Privileged = composeBool(v)
	case "cap_add":
		svc.CapAdd = c.capabilities(kp, v)
	case "cap_drop":
		svc.CapDrop = c.capabilities(kp, v)
	case "extra_hosts":
		svc.ExtraHosts = c.extraHosts(kp, v)
	case "dns":
		dns(svc).Servers = c.stringList(kp, v)
	case "dns_search":
		dns(svc).Search = c.stringList(kp, v)
	case "dns_opt":
		dns(svc).Options = c.stringList(kp, v)
	case "ulimits":
		svc.Ulimits = c.ulimits(kp, v)
	case "sysctls":
		svc.Sysctls = c.keyValues(kp, v)
	case "shm_size":
		if q, ok := c.quantity(kp, v); ok {
			svc.ShmSize = q
		}
	case "ipc":
		if str, ok := c.scalar(kp, v); ok {
			switch {
			case str == "private":
			case str == container.IPCShareable || strings.HasPrefix(str, container.IPCServicePrefix):
				svc.IPC = str
			default:
				c.errorf(kp, "ipc %q is not supported: use shareable or service:<name> (the host IPC namespace is never shared)", str)
			}
		}
	case "stop_signal":
		if str, ok := c.scalar(kp, v); ok {
			n, err := container.NormalizeSignal(str)
			if err != nil {
				c.errorf(kp, "%v", err)
			} else {
				svc.StopSignal = n
			}
		}
	case "stop_grace_period":
		if n, ok := c.seconds(kp, v, false); ok {
			svc.StopGracePeriod = strconv.Itoa(n) + "s"
		}
	case "init":
		svc.Init = composeBool(v)
	case "x-admrl":
		var x composeServiceXAdmrl
		if c.decodeX(kp, v, &x) {
			s.x = &x
		}
	default:
		c.errorf(kp, "unknown service key %q", k)
	}
}

func resources(svc *Service) *ServiceResources {
	if svc.Resources == nil {
		svc.Resources = &ServiceResources{}
	}
	return svc.Resources
}

func dns(svc *Service) *ServiceDNS {
	if svc.DNS == nil {
		svc.DNS = &ServiceDNS{}
	}
	return svc.DNS
}

// applyServiceX applies services.<s>.x-admrl and assembles the mounts.
func (c *composeConv) applyServiceX(s *svcConv) {
	svc := &s.svc
	mounts := append(append([]Mount(nil), s.binds...), s.tmpfs...)
	x := s.x
	if x == nil {
		svc.Mounts = mounts
		return
	}
	xp := s.p + ".x-admrl"
	svc.RegistryCredentialID = x.RegistryCredentialID
	switch x.Secrets {
	case "":
	case composeSecretsAll:
		if len(svc.Secrets) > 0 {
			c.errorf(xp+".secrets", "secrets: all and a secrets list are mutually exclusive")
		}
		svc.Secrets = []string{SecretsAll}
	default:
		c.errorf(xp+".secrets", "must be %q", composeSecretsAll)
	}
	svc.TTY = x.TTY
	svc.EphemeralRoot = x.EphemeralRoot
	svc.Systemd = x.Systemd
	svc.UpdateHold = x.UpdateHold
	if !container.ValidWifi(x.Wifi) {
		c.errorf(xp+".wifi", "must be %q or %q", container.WifiRead, container.WifiConfig)
	} else {
		svc.Wifi = x.Wifi
	}
	if !container.ValidGPURuntime(x.GPURuntime) {
		c.errorf(xp+".gpuRuntime", "must be %q or %q", container.GPURuntimeAdmiral, container.GPURuntimeCUDA)
	} else {
		svc.GPURuntime = x.GPURuntime
	}
	if svc.Systemd && svc.ReadOnlyRoot {
		c.errorf(xp+".systemd", "systemd needs a writable root (remove read_only)")
	}
	switch x.ProcessDefaults {
	case "":
	case container.ProcessDefaultsRoot, container.ProcessDefaultsImage:
		svc.ProcessDefaults = x.ProcessDefaults
	default:
		c.errorf(xp+".processDefaults", "must be %q or %q", container.ProcessDefaultsRoot, container.ProcessDefaultsImage)
	}
	switch x.OnUnhealthy {
	case "":
	case container.OnUnhealthyNone, container.OnUnhealthyRestart:
		if svc.Healthcheck == nil {
			c.errorf(xp+".onUnhealthy", "needs a healthcheck")
		} else {
			svc.Healthcheck.OnUnhealthy = x.OnUnhealthy
		}
	default:
		c.errorf(xp+".onUnhealthy", "must be %q or %q", container.OnUnhealthyRestart, container.OnUnhealthyNone)
	}
	for _, target := range sortedKeys(x.MountOptions) {
		found := false
		for i := range mounts {
			if mounts[i].Destination == target && !isTmpfsMount(mounts[i]) {
				mounts[i].Options = slices.Clone(x.MountOptions[target])
				found = true
			}
		}
		if !found {
			c.errorf(xp+".mountOptions."+target, "no bind mount has target %q", target)
		}
	}
	if len(x.MountOrder) > 0 {
		if len(x.MountOrder) != len(mounts) {
			c.errorf(xp+".mountOrder", "must list each of the %d mount targets once", len(mounts))
		} else {
			ordered := make([]Mount, 0, len(mounts))
			used := make([]bool, len(mounts))
			for i, t := range x.MountOrder {
				j := slices.IndexFunc(mounts, func(m Mount) bool { return m.Destination == t })
				for j >= 0 && used[j] {
					k := slices.IndexFunc(mounts[j+1:], func(m Mount) bool { return m.Destination == t })
					if k < 0 {
						j = -1
						break
					}
					j += k + 1
				}
				if j < 0 {
					c.errorf(fmt.Sprintf("%s.mountOrder[%d]", xp, i), "no mount has target %q", t)
					break
				}
				used[j] = true
				ordered = append(ordered, mounts[j])
			}
			if len(ordered) == len(mounts) {
				mounts = ordered
			}
		}
	}
	svc.Mounts = mounts
}

func (c *composeConv) environment(p string, v any) map[string]string {
	out := map[string]string{}
	set := func(ip, k string, val any, hasVal bool) {
		if !hasVal || val == nil {
			c.errorf(ip, "%s has no value (compose would read it from the shell): set the value explicitly", k)
			return
		}
		if s, ok := c.scalar(ip, val); ok {
			out[k] = s
		}
	}
	switch x := v.(type) {
	case map[string]any:
		for _, k := range sortedAnyKeys(x) {
			set(p+"."+k, k, x[k], true)
		}
	case []any:
		for i, e := range x {
			ip := fmt.Sprintf("%s[%d]", p, i)
			s, ok := e.(string)
			if !ok {
				c.errorf(ip, "must be KEY=value")
				continue
			}
			k, val, has := strings.Cut(s, "=")
			if has {
				set(ip, k, val, true)
			} else {
				set(ip, k, nil, false)
			}
		}
	case nil:
	default:
		c.errorf(p, "must be a mapping or a list of KEY=value")
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (c *composeConv) ports(p string, v any) []ServicePort {
	list, ok := v.([]any)
	if !ok {
		if v != nil {
			c.errorf(p, "must be a list")
		}
		return nil
	}
	var out []ServicePort
	for i, e := range list {
		ip := fmt.Sprintf("%s[%d]", p, i)
		switch x := e.(type) {
		case map[string]any:
			if sp, ok := c.longPort(ip, x); ok {
				out = append(out, sp)
			}
		default:
			s, ok := c.scalar(ip, e)
			if !ok {
				continue
			}
			if sp, ok := c.shortPort(ip, s); ok {
				out = append(out, sp)
			}
		}
	}
	return out
}

func (c *composeConv) portNumber(p, s string) (PortNumber, bool) {
	if strings.Contains(s, "-") {
		c.errorf(p, "port ranges are not supported: list each port")
		return 0, false
	}
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 1 || n > 65535 {
		c.errorf(p, "%q is not a port between 1 and 65535", s)
		return 0, false
	}
	return PortNumber(n), true
}

// shortPort parses [HOST:]CONTAINER[/PROTOCOL]; a host IP is rejected.
func (c *composeConv) shortPort(p, s string) (ServicePort, bool) {
	spec, proto, _ := strings.Cut(s, "/")
	if proto == "" {
		proto = "tcp"
	}
	parts := strings.Split(spec, ":")
	if strings.HasPrefix(spec, "[") || len(parts) > 2 {
		c.errorf(p, "binding a port to a host IP is not supported: publish %q without the address", s)
		return ServicePort{}, false
	}
	sp := ServicePort{Protocol: proto}
	var ok bool
	if len(parts) == 2 {
		if parts[0] == "" {
			c.errorf(p, "empty host port in %q", s)
			return ServicePort{}, false
		}
		if sp.HostPort, ok = c.portNumber(p, parts[0]); !ok {
			return ServicePort{}, false
		}
		if sp.Port, ok = c.portNumber(p, parts[1]); !ok {
			return ServicePort{}, false
		}
		if sp.HostPort == sp.Port {
			sp.HostPort = 0
		}
		return sp, true
	}
	if sp.Port, ok = c.portNumber(p, parts[0]); !ok {
		return ServicePort{}, false
	}
	c.warnf(p, "published on host port %d (compose would pick a random host port)", sp.Port)
	return sp, true
}

func (c *composeConv) longPort(p string, m map[string]any) (ServicePort, bool) {
	sp := ServicePort{Protocol: "tcp"}
	ok := true
	for _, k := range sortedAnyKeys(m) {
		kp := p + "." + k
		s, _ := c.scalar(kp, m[k])
		switch k {
		case "target":
			var good bool
			if sp.Port, good = c.portNumber(kp, s); !good {
				ok = false
			}
		case "published":
			if s == "" {
				continue
			}
			var good bool
			if sp.HostPort, good = c.portNumber(kp, s); !good {
				ok = false
			}
		case "protocol":
			sp.Protocol = s
		case "host_ip":
			c.errorf(kp, "binding a port to a host IP is not supported")
			ok = false
		case "mode", "name", "app_protocol":
			c.warnf(kp, "ignored: ports publish on every host address")
		default:
			if !strings.HasPrefix(k, "x-") {
				c.errorf(kp, "unknown port key %q", k)
				ok = false
			}
		}
	}
	if sp.Port == 0 {
		if ok {
			c.errorf(p+".target", "is required")
		}
		return ServicePort{}, false
	}
	if sp.HostPort == 0 {
		c.warnf(p, "published on host port %d (compose would pick a random host port)", sp.Port)
	}
	if sp.HostPort == sp.Port {
		sp.HostPort = 0
	}
	return sp, ok
}

// isRelativeSource reports a compose bind source relative to the project.
func isRelativeSource(src string) bool {
	return strings.HasPrefix(src, ".") || strings.HasPrefix(src, "~")
}

func isHostPath(src string) bool {
	return strings.HasPrefix(src, "/") || isRelativeSource(src) || strings.Contains(src, "/")
}

// relativeIsFile is the server-side file-vs-directory rule (amended D6):
// a basename with an extension is a file.
func relativeIsFile(src string) bool {
	base := path.Base(path.Clean(strings.TrimPrefix(src, "~")))
	ext := path.Ext(base)
	return ext != "" && ext != base && ext != "."
}

// uniqueName returns base, or base-2, base-3, ... when taken.
func uniqueName(base string, taken func(string) bool) string {
	if !taken(base) {
		return base
	}
	for i := 2; ; i++ {
		n := fmt.Sprintf("%s-%d", base, i)
		if !taken(n) {
			return n
		}
	}
}

// sanitizeConfigName makes a basename a valid config name.
func sanitizeConfigName(base string) string {
	var b strings.Builder
	for i := 0; i < len(base); i++ {
		ch := base[i]
		if ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '.' || ch == '_' || ch == '-' {
			b.WriteByte(ch)
		} else {
			b.WriteByte('-')
		}
	}
	n := strings.TrimLeft(b.String(), "._-")
	if n == "" {
		n = "config"
	}
	if len(n) > 60 {
		n = n[:60]
	}
	return n
}

// bind handles a bind mount (short or long form); ip is the item path.
func (c *composeConv) bind(s *svcConv, ip, src, dst string, ro, rw bool) {
	if !strings.HasPrefix(dst, "/") {
		c.errorf(ip, "the container path must be absolute, got %q", dst)
		return
	}
	switch {
	case isRelativeSource(src):
		if relativeIsFile(src) {
			name, ok := c.bindConfigs[src]
			if !ok {
				name = uniqueName(sanitizeConfigName(path.Base(src)), func(n string) bool { _, t := c.spec.Configs[n]; return t })
				c.bindConfigs[src] = name
				if c.spec.Configs == nil {
					c.spec.Configs = map[string]SetConfig{}
				}
				c.spec.Configs[name] = SetConfig{}
				c.warnf(ip, "config %s was created empty from bind %s; fill it in the dashboard (Configs) or with `admrl apply --compose --resolve`", name, src)
			}
			if rw {
				c.warnf(ip, "mounted read-only: configs are always read-only")
			}
			c.usedConfigs[name] = true
			s.svc.Configs = append(s.svc.Configs, ServiceConfig{Source: name, Target: path.Clean(dst)})
			return
		}
		name, ok := c.bindVolumes[src]
		if !ok {
			base := path.Base(path.Clean(strings.TrimPrefix(src, "~")))
			if base == "." || base == "/" || base == ".." || base == "" {
				base = "data"
			}
			name = uniqueName(base, func(n string) bool { _, t := c.spec.Volumes[n]; return t })
			c.bindVolumes[src] = name
			if c.spec.Volumes == nil {
				c.spec.Volumes = map[string]SetVolume{}
			}
			c.spec.Volumes[name] = SetVolume{}
		}
		c.warnf(ip, "bind %s became the named volume %s: the contents of %s are not uploaded; the volume starts empty", src, name, src)
		s.svc.Volumes = append(s.svc.Volumes, ServiceVolume{Name: name, Destination: path.Clean(dst), ReadOnly: ro})
	case src == "/etc/localtime" || src == "/etc/timezone":
		c.warnf(ip, "dropped: the device clock is shared; set the TZ environment variable for the time zone")
	case src == "/run/dbus" || src == "/var/run/dbus" || strings.HasPrefix(src, "/run/dbus/") || strings.HasPrefix(src, "/var/run/dbus/"):
		c.exposeDBus = true
		c.warnf(ip, "became the set option exposeDBus: the host system D-Bus socket is exposed to every service")
	case path.Clean(src) == "/dev" || strings.HasPrefix(path.Clean(src), "/dev/"):
		opts := []string{"rbind"}
		if ro {
			opts = append(opts, "ro")
		}
		s.binds = append(s.binds, Mount{Type: "bind", Source: path.Clean(src), Destination: dst, Options: opts})
	default:
		c.errorf(ip, "bind mounts of host paths are not supported (only /dev, /etc/localtime and /run/dbus): use a named volume, or a config for a file")
	}
}

// volumes converts service volumes: named volumes become attachments of set
// volumes, binds become device mounts, volumes or configs (bind), tmpfs a
// tmpfs mount.
func (c *composeConv) volumes(s *svcConv, p string, v any) {
	list, ok := v.([]any)
	if !ok {
		if v != nil {
			c.errorf(p, "must be a list")
		}
		return
	}
	attach := func(ip, name, dest string, ro bool) {
		if !c.topVolumes[name] {
			c.errorf(ip, "volume %q is not defined in the top-level volumes", name)
			return
		}
		if !strings.HasPrefix(dest, "/") {
			c.errorf(ip, "the container path must be absolute, got %q", dest)
			return
		}
		s.svc.Volumes = append(s.svc.Volumes, ServiceVolume{Name: name, Destination: path.Clean(dest), ReadOnly: ro})
	}
	for i, e := range list {
		ip := fmt.Sprintf("%s[%d]", p, i)
		switch x := e.(type) {
		case string:
			str, ok := c.interpolate(ip, x)
			if !ok {
				continue
			}
			parts := strings.Split(str, ":")
			if len(parts) == 1 {
				c.errorf(ip, "anonymous volumes are not supported: name the volume and declare it under the top-level volumes")
				continue
			}
			if len(parts) > 3 {
				c.errorf(ip, "%q is not source:/path[:options]", str)
				continue
			}
			ro, rw := false, false
			if len(parts) == 3 {
				for _, o := range strings.Split(parts[2], ",") {
					switch o {
					case "ro":
						ro = true
					case "rw":
						rw = true
					case "":
					default:
						c.warnf(ip, "volume option %q ignored", o)
					}
				}
			}
			if isHostPath(parts[0]) {
				c.bind(s, ip, parts[0], parts[1], ro, rw)
			} else {
				attach(ip, parts[0], parts[1], ro)
			}
		case map[string]any:
			typ, _ := c.scalar(ip+".type", x["type"])
			src, _ := c.scalar(ip+".source", x["source"])
			dst, _ := c.scalar(ip+".target", x["target"])
			ro := composeBool(x["read_only"])
			for _, k := range sortedAnyKeys(x) {
				switch k {
				case "type", "source", "target", "read_only", "tmpfs":
				case "volume":
					if vo, _ := x[k].(map[string]any); len(vo) > 0 {
						c.errorf(ip+".volume", "volume options (nocopy, subpath) are not supported")
					}
				case "bind", "consistency":
					c.warnf(ip+"."+k, "ignored")
				default:
					if !strings.HasPrefix(k, "x-") {
						c.errorf(ip+"."+k, "unknown volume key %q", k)
					}
				}
			}
			switch typ {
			case "volume", "":
				if src == "" {
					c.errorf(ip+".source", "anonymous volumes are not supported: name the volume")
					continue
				}
				attach(ip, src, dst, ro)
			case "tmpfs":
				m := Mount{Type: "tmpfs", Source: "tmpfs", Destination: dst}
				if t, ok := x["tmpfs"].(map[string]any); ok {
					if sz, ok := c.scalar(ip+".tmpfs.size", t["size"]); ok && sz != "" {
						m.Options = append(m.Options, "size="+sz)
					}
					if mode, ok := c.scalar(ip+".tmpfs.mode", t["mode"]); ok && mode != "" {
						m.Options = append(m.Options, "mode="+mode)
					}
				}
				if !strings.HasPrefix(dst, "/") {
					c.errorf(ip+".target", "the container path must be absolute, got %q", dst)
					continue
				}
				s.tmpfs = append(s.tmpfs, m)
			case "bind":
				c.bind(s, ip, src, dst, ro, false)
			default:
				c.errorf(ip+".type", "volume type %q is not supported", typ)
			}
		default:
			c.errorf(ip, "must be a string or a mapping")
		}
	}
}

func (c *composeConv) tmpfsList(p string, v any) []Mount {
	var items []string
	switch x := v.(type) {
	case string:
		if s, ok := c.interpolate(p, x); ok {
			items = []string{s}
		}
	case []any:
		for i, e := range x {
			s, ok := c.scalar(fmt.Sprintf("%s[%d]", p, i), e)
			if ok {
				items = append(items, s)
			}
		}
	default:
		c.errorf(p, "must be a path or a list of paths")
		return nil
	}
	var out []Mount
	for _, it := range items {
		dst, opts, _ := strings.Cut(it, ":")
		if !strings.HasPrefix(dst, "/") {
			c.errorf(p, "tmpfs path must be absolute, got %q", dst)
			continue
		}
		m := Mount{Type: "tmpfs", Source: "tmpfs", Destination: dst}
		if opts != "" {
			m.Options = strings.Split(opts, ",")
		}
		out = append(out, m)
	}
	return out
}

// serviceConfigs reads service configs (short and long form, amended D6).
func (c *composeConv) serviceConfigs(s *svcConv, p string, v any) {
	list, ok := v.([]any)
	if !ok {
		c.errorf(p, "must be a list")
		return
	}
	for i, e := range list {
		ip := fmt.Sprintf("%s[%d]", p, i)
		var mnt ServiceConfig
		switch x := e.(type) {
		case string:
			mnt.Source = x
		case map[string]any:
			for _, k := range sortedAnyKeys(x) {
				kp := ip + "." + k
				switch k {
				case "source":
					mnt.Source, _ = c.scalar(kp, x[k])
				case "target":
					mnt.Target, _ = c.scalar(kp, x[k])
				case "mode":
					if m, ok := c.fileMode(kp, x[k]); ok {
						mnt.Mode = m
					}
				case "uid", "gid":
					n, ok := c.integer(kp, x[k])
					if !ok {
						continue
					}
					id := int(n)
					if k == "uid" {
						mnt.UID = &id
					} else {
						mnt.GID = &id
					}
				default:
					if !strings.HasPrefix(k, "x-") {
						c.errorf(kp, "unknown config key %q", k)
					}
				}
			}
		default:
			c.errorf(ip, "must be a config name or a mapping")
			continue
		}
		if _, ok := c.spec.Configs[mnt.Source]; !ok {
			c.errorf(ip, "config %q is not defined in the top-level configs", mnt.Source)
			continue
		}
		if mnt.Target == "" {
			mnt.Target = "/" + mnt.Source
		}
		if mnt.Mode == container.DefaultConfigMode {
			mnt.Mode = 0
		}
		c.usedConfigs[mnt.Source] = true
		s.svc.Configs = append(s.svc.Configs, mnt)
	}
}

// fileMode reads an octal file mode: a string ("0440") is octal, a YAML
// number is taken as decoded.
func (c *composeConv) fileMode(p string, v any) (uint32, bool) {
	var n uint64
	var err error
	switch x := v.(type) {
	case string:
		n, err = strconv.ParseUint(strings.TrimPrefix(strings.TrimPrefix(x, "0o"), "0O"), 8, 32)
	case int:
		if x < 0 {
			err = fmt.Errorf("negative")
		}
		n = uint64(x)
	default:
		err = fmt.Errorf("not a mode")
	}
	if err != nil || n > 0o777 {
		c.errorf(p, "must be an octal file mode such as \"0440\"")
		return 0, false
	}
	return uint32(n), true
}

func (c *composeConv) integer(p string, v any) (int64, bool) {
	s, ok := c.scalar(p, v)
	if !ok {
		return 0, false
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		c.errorf(p, "must be an integer")
		return 0, false
	}
	return n, true
}

func (c *composeConv) cpus(p string, v any) (string, bool) {
	s, ok := c.scalar(p, v)
	if !ok || s == "" {
		return "", false
	}
	m, err := ParseCPUs(s)
	if err != nil {
		c.errorf(p, "%v", err)
		return "", false
	}
	return FormatMilliCPUs(m), true
}

func (c *composeConv) dependsOn(p string, v any) map[string]ServiceDependency {
	out := map[string]ServiceDependency{}
	switch x := v.(type) {
	case []any:
		for i, e := range x {
			s, ok := c.scalar(fmt.Sprintf("%s[%d]", p, i), e)
			if ok {
				out[s] = ServiceDependency{Condition: container.DependencyStarted}
			}
		}
	case map[string]any:
		for _, name := range sortedAnyKeys(x) {
			ip := p + "." + name
			d := ServiceDependency{Condition: container.DependencyStarted}
			m, _ := x[name].(map[string]any)
			for _, k := range sortedAnyKeys(m) {
				switch k {
				case "condition":
					cond, _ := c.scalar(ip+".condition", m[k])
					switch cond {
					case container.DependencyStarted, container.DependencyHealthy, container.DependencyCompleted:
						d.Condition = cond
					default:
						c.errorf(ip+".condition", "unknown condition %q", cond)
					}
				case "restart", "required":
					c.warnf(ip+"."+k, "ignored: a dependency restart does not restart this service, and every dependency is required")
				default:
					c.errorf(ip+"."+k, "unknown depends_on key %q", k)
				}
			}
			out[name] = d
		}
	default:
		c.errorf(p, "must be a list or a mapping")
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// restart maps the compose restart policy (D4: unless-stopped -> always,
// on-failure:N -> restartMaxAttempts).
func (c *composeConv) restart(p string, v any) (string, int) {
	var s string
	switch x := v.(type) {
	case bool:
		// YAML 1.1 readers turn an unquoted no into false.
		if !x {
			s = "no"
		} else {
			s = "always"
		}
	default:
		s, _ = c.scalar(p, v)
	}
	base, max, hasMax := strings.Cut(s, ":")
	switch base {
	case "no", "always":
		if hasMax {
			c.errorf(p, "restart %q: only on-failure takes a retry limit", s)
		}
		return base, 0
	case "unless-stopped":
		c.warnf(p, "unless-stopped became always: Admiral restarts the service until the configuration stops it")
		return "always", 0
	case "on-failure":
		if hasMax {
			n, err := strconv.Atoi(max)
			if err != nil || n < 0 {
				c.errorf(p, "restart %q: the retry limit must be a non-negative integer", s)
				return "", 0
			}
			return "on-failure", n
		}
		return "on-failure", 0
	default:
		c.errorf(p, "restart %q is not one of no, always, on-failure[:N], unless-stopped", s)
		return "", 0
	}
}

// Compose healthcheck defaults (D11).
const (
	composeHealthIntervalSeconds = 30
	composeHealthTimeoutSeconds  = 30
	composeHealthRetries         = 3
)

func (c *composeConv) healthcheck(p string, v any) *ServiceHealthcheck {
	m, ok := v.(map[string]any)
	if !ok {
		c.errorf(p, "must be a mapping")
		return nil
	}
	if composeBool(m["disable"]) {
		return nil
	}
	hc := &ServiceHealthcheck{}
	interval, timeout, start, retries := composeHealthIntervalSeconds, composeHealthTimeoutSeconds, 0, composeHealthRetries
	for _, k := range sortedAnyKeys(m) {
		kp := p + "." + k
		switch k {
		case "test":
			switch x := m[k].(type) {
			case string:
				s, ok := c.interpolate(kp, x)
				if ok {
					if s == "NONE" {
						return nil
					}
					hc.Test = []string{container.HealthTestCmdShell, s}
				}
			case []any:
				hc.Test = c.argv(kp, x)
			default:
				c.errorf(kp, "must be a string or a list")
			}
		case "interval":
			if n, ok := c.seconds(kp, m[k], false); ok {
				interval = n
			}
		case "timeout":
			if n, ok := c.seconds(kp, m[k], false); ok {
				timeout = n
			}
		case "start_period":
			if n, ok := c.seconds(kp, m[k], true); ok {
				start = n
			}
		case "retries":
			s, _ := c.scalar(kp, m[k])
			n, err := strconv.Atoi(s)
			if err != nil || n < 0 {
				c.errorf(kp, "must be a non-negative integer")
				continue
			}
			if n > 0 {
				retries = n
			}
		case "start_interval":
			c.warnf(kp, "ignored: probes run at interval from the start")
		case "disable":
		default:
			c.errorf(kp, "unknown healthcheck key %q", k)
		}
	}
	if len(hc.Test) > 0 && hc.Test[0] == "NONE" {
		return nil
	}
	if len(hc.Test) == 0 {
		c.errorf(p+".test", "is required (Admiral cannot read the image's own HEALTHCHECK)")
		return nil
	}
	if hc.Test[0] != container.HealthTestCmd && hc.Test[0] != container.HealthTestCmdShell {
		c.errorf(p+".test", "must start with CMD or CMD-SHELL, got %q", hc.Test[0])
		return nil
	}
	if interval < container.MinHealthcheckIntervalSeconds {
		c.warnf(p+".interval", "raised to the minimum of %ds", container.MinHealthcheckIntervalSeconds)
		interval = container.MinHealthcheckIntervalSeconds
	}
	if timeout > interval {
		c.warnf(p+".timeout", "lowered to the interval (%ds): a probe cannot outlast its interval", interval)
		timeout = interval
	}
	hc.Interval = strconv.Itoa(interval) + "s"
	hc.Timeout = strconv.Itoa(timeout) + "s"
	hc.Retries = retries
	if start > 0 {
		hc.StartPeriod = strconv.Itoa(start) + "s"
	}
	return hc
}

// deploy maps deploy.resources, restart_policy and replicas.
func (c *composeConv) deploy(s *svcConv, p string, v any) {
	m, ok := v.(map[string]any)
	if !ok {
		c.errorf(p, "must be a mapping")
		return
	}
	svc := &s.svc
	for _, k := range sortedAnyKeys(m) {
		kp := p + "." + k
		switch k {
		case "resources":
			r, _ := m[k].(map[string]any)
			for _, rk := range sortedAnyKeys(r) {
				rp := kp + "." + rk
				l, _ := r[rk].(map[string]any)
				switch rk {
				case "limits":
					for _, lk := range sortedAnyKeys(l) {
						lp := rp + "." + lk
						switch lk {
						case "memory":
							if q, ok := c.quantity(lp, l[lk]); ok {
								resources(svc).Memory = q
							}
						case "cpus":
							if q, ok := c.cpus(lp, l[lk]); ok {
								resources(svc).CPUs = q
							}
						case "pids":
							if n, ok := c.integer(lp, l[lk]); ok && n > 0 {
								resources(svc).Pids = n
							}
						default:
							c.errorf(lp, "deploy.resources.limits.%s is not supported (memory, cpus, pids)", lk)
						}
					}
				case "reservations":
					for _, lk := range sortedAnyKeys(l) {
						lp := rp + "." + lk
						switch lk {
						case "memory":
							if q, ok := c.quantity(lp, l[lk]); ok {
								resources(svc).MemoryReservation = q
							}
						case "devices", "generic_resources":
							c.warnf(lp, "ignored: NVIDIA devices are exposed automatically on NVIDIA platforms")
						default:
							c.errorf(lp, "deploy.resources.reservations.%s is not supported (memory)", lk)
						}
					}
				default:
					c.errorf(rp, "deploy.resources.%s is not supported", rk)
				}
			}
		case "restart_policy":
			rp, _ := m[k].(map[string]any)
			cond, _ := c.scalar(kp+".condition", rp["condition"])
			switch cond {
			case "any", "":
				svc.Restart = container.RestartAlways
			case "on-failure":
				svc.Restart = container.RestartOnFailure
				if rp["max_attempts"] != nil {
					if n, ok := c.integer(kp+".max_attempts", rp["max_attempts"]); ok && n >= 0 {
						svc.RestartMaxAttempts = int(n)
					}
				}
			case "none":
				svc.Restart = container.RestartNo
			default:
				c.errorf(kp+".condition", "unknown restart condition %q", cond)
			}
			s.restartSeen = true
			c.warnf(kp, "became restart %s", svc.Restart)
			for _, dk := range []string{"delay", "window"} {
				if rp[dk] != nil {
					c.warnf(kp+"."+dk, "ignored: restarts use the agent's backoff")
				}
			}
		case "replicas":
			if n, _ := c.scalar(kp, m[k]); n != "1" {
				c.errorf(kp, "deploy.replicas is not supported: a service runs exactly one container")
			}
		case "mode":
			if mode, _ := c.scalar(kp, m[k]); mode != "replicated" && mode != "" {
				c.errorf(kp, "deploy.mode %q is not supported", mode)
			}
		case "update_config", "rollback_config", "labels", "endpoint_mode":
			c.warnf(kp, "ignored: Admiral rolls out configuration versions itself")
		default:
			c.errorf(kp, "deploy.%s is not supported", k)
		}
	}
}

func (c *composeConv) networks(s *svcConv, p string, v any) {
	var aliases []string
	other := false
	switch x := v.(type) {
	case []any:
		for i, e := range x {
			n, _ := c.scalar(fmt.Sprintf("%s[%d]", p, i), e)
			if n != "default" {
				other = true
			}
		}
	case map[string]any:
		for _, n := range sortedAnyKeys(x) {
			np := p + "." + n
			if n != "default" {
				other = true
			}
			m, _ := x[n].(map[string]any)
			for _, k := range sortedAnyKeys(m) {
				switch k {
				case "aliases":
					for _, a := range c.stringList(np+".aliases", m[k]) {
						if !slices.Contains(aliases, a) {
							aliases = append(aliases, a)
						}
					}
				case "ipv4_address", "ipv6_address", "link_local_ips", "mac_address":
					c.errorf(np+"."+k, "fixed addresses are not supported")
				default:
					c.warnf(np+"."+k, "ignored")
				}
			}
		}
	case nil:
	default:
		c.errorf(p, "must be a list or a mapping")
	}
	if other {
		c.warnf(p, "custom networks are flattened: the service joins the one set network; only aliases are kept")
	}
	s.svc.Aliases = aliases
}

func (c *composeConv) devices(p string, v any) []ServiceDevice {
	list, ok := v.([]any)
	if !ok {
		c.errorf(p, "must be a list")
		return nil
	}
	var out []ServiceDevice
	for i, e := range list {
		ip := fmt.Sprintf("%s[%d]", p, i)
		var d ServiceDevice
		switch x := e.(type) {
		case map[string]any:
			d.Source, _ = c.scalar(ip+".source", x["source"])
			d.Target, _ = c.scalar(ip+".target", x["target"])
			d.Permissions, _ = c.scalar(ip+".permissions", x["permissions"])
		default:
			s, ok := c.scalar(ip, e)
			if !ok {
				continue
			}
			parts := strings.Split(s, ":")
			if len(parts) > 3 {
				c.errorf(ip, "%q is not /dev/source[:target[:permissions]]", s)
				continue
			}
			d.Source = parts[0]
			if len(parts) > 1 {
				d.Target = parts[1]
			}
			if len(parts) > 2 {
				d.Permissions = parts[2]
			}
		}
		if !strings.HasPrefix(d.Source, "/") {
			c.errorf(ip, "CDI device names are not supported: use a /dev path")
			continue
		}
		if d.Target == d.Source {
			d.Target = ""
		}
		if d.Permissions == container.DefaultDevicePermissions {
			d.Permissions = ""
		}
		out = append(out, d)
	}
	return out
}

func (c *composeConv) capabilities(p string, v any) []string {
	var out []string
	for i, s := range c.stringList(p, v) {
		n, err := container.NormalizeCapability(s)
		if err != nil {
			c.errorf(fmt.Sprintf("%s[%d]", p, i), "%v", err)
			continue
		}
		if !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out
}

func (c *composeConv) extraHosts(p string, v any) []ServiceExtraHost {
	var out []ServiceExtraHost
	add := func(ip, host, addr string) {
		host, addr = strings.TrimSpace(host), strings.Trim(strings.TrimSpace(addr), "[]")
		if host == "" || addr == "" {
			c.errorf(ip, "must be host:ip")
			return
		}
		out = append(out, ServiceExtraHost{Host: host, IP: addr})
	}
	switch x := v.(type) {
	case []any:
		for i, e := range x {
			ip := fmt.Sprintf("%s[%d]", p, i)
			s, ok := c.scalar(ip, e)
			if !ok {
				continue
			}
			sep := strings.IndexAny(s, "=:")
			if sep < 0 {
				c.errorf(ip, "must be host:ip")
				continue
			}
			add(ip, s[:sep], s[sep+1:])
		}
	case map[string]any:
		for _, h := range sortedAnyKeys(x) {
			for _, a := range c.stringList(p+"."+h, x[h]) {
				add(p+"."+h, h, a)
			}
		}
	case nil:
	default:
		c.errorf(p, "must be a list or a mapping")
	}
	return out
}

func (c *composeConv) ulimits(p string, v any) map[string]ServiceUlimit {
	m, ok := v.(map[string]any)
	if !ok {
		c.errorf(p, "must be a mapping")
		return nil
	}
	out := map[string]ServiceUlimit{}
	for _, name := range sortedAnyKeys(m) {
		np := p + "." + name
		switch x := m[name].(type) {
		case map[string]any:
			soft, ok1 := c.integer(np+".soft", x["soft"])
			hard, ok2 := c.integer(np+".hard", x["hard"])
			if ok1 && ok2 {
				out[name] = ServiceUlimit{Soft: soft, Hard: hard}
			}
		default:
			if n, ok := c.integer(np, x); ok {
				out[name] = ServiceUlimit{Soft: n, Hard: n}
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (c *composeConv) serviceSecrets(p string, v any) []string {
	list, ok := v.([]any)
	if !ok {
		c.errorf(p, "must be a list")
		return nil
	}
	var out []string
	for i, e := range list {
		ip := fmt.Sprintf("%s[%d]", p, i)
		var src, target string
		switch x := e.(type) {
		case string:
			src = x
		case map[string]any:
			src, _ = c.scalar(ip+".source", x["source"])
			target, _ = c.scalar(ip+".target", x["target"])
			for _, k := range []string{"uid", "gid", "mode"} {
				if x[k] != nil {
					c.warnf(ip+"."+k, "ignored: secret files are mounted read-only as uploaded")
				}
			}
		default:
			c.errorf(ip, "must be a name or a mapping")
			continue
		}
		if !c.topSecrets[src] {
			c.errorf(ip, "secret %q is not defined in the top-level secrets", src)
			continue
		}
		var full string
		switch {
		case target == "":
			full = ComposeSecretsDir + "/" + src
			c.warnf(ip, "upload secret %q as the secret file %s", src, full)
		case strings.HasPrefix(target, "/"):
			full = target
		default:
			full = ComposeSecretsDir + "/" + target
		}
		if path.Clean(full) != full || strings.Contains(full, "..") || full == ComposeSecretsDir+"/" {
			c.errorf(ip, "invalid secret path %q", full)
			continue
		}
		out = append(out, full)
	}
	return out
}
