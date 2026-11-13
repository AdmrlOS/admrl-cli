package onboard

import (
	"fmt"
	"path"
	"strings"
	"time"

	yaml "go.yaml.in/yaml/v2"
)

// The pre-admiral configuration (design spec 2 "The workload", contract
// 1.5 and 6.1): one service running the captured OS on host networking.

// PreAdmiralService is the service name of the captured OS.
const PreAdmiralService = "pre-admiral"

// TagHostname is the hostname as used in image tags and names: lowercased,
// every character outside [a-z0-9-] replaced by "-", at most 40 characters
// (contract 1.5). An empty result is "host".
func TagHostname(h string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(h) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
		if b.Len() >= 40 {
			break
		}
	}
	s := strings.Trim(b.String(), "-")
	if s == "" {
		return "host"
	}
	return s
}

// ImageRef is admrl.local/pre-admiral:<hostname>-<yyyymmdd>.
func ImageRef(hostname string, t time.Time) string {
	return LocalImageHost + "/" + PreAdmiralService + ":" + TagHostname(hostname) + "-" + t.UTC().Format("20060102")
}

// PreAdmiralCurrentRef is the reference every captured OS also gets on its
// device (the agent aliases the dated capture to it at first boot), so one
// shared pre-admiral configuration runs each device's own capture
// (contract addendum C1, C2). Same literal as admiral-init's
// onboard.PreAdmiralCurrentRef.
const PreAdmiralCurrentRef = LocalImageHost + "/" + PreAdmiralService + ":current"

// ComposeOptions are the inputs of the generated compose file. Nothing
// device-specific goes in: the configuration is shared by every device of
// the pre-admiral fleet (addendum C2).
type ComposeOptions struct {
	Systemd bool     // the capture boots systemd
	TTY     bool     // --tty: the service owns the screen and keyboard
	Devices []string // --devices: host device paths passed through
}

// PreAdmiralCompose renders the compose YAML sent to the configuration
// route.
func PreAdmiralCompose(o ComposeOptions) ([]byte, error) {
	for _, d := range o.Devices {
		if err := ValidDevicePath(d); err != nil {
			return nil, err
		}
	}
	x := yaml.MapSlice{{Key: "processDefaults", Value: "root"}}
	if o.Systemd {
		x = append(x, yaml.MapItem{Key: "systemd", Value: true})
	}
	if o.TTY {
		x = append(x, yaml.MapItem{Key: "tty", Value: true})
	}
	svc := yaml.MapSlice{
		{Key: "image", Value: PreAdmiralCurrentRef},
		{Key: "network_mode", Value: "host"},
		// Nested Docker/containerd need mount(2), including overlay snapshots.
		// Keep this explicit so the existing host-access policy gates it;
		// do not make all systemd services privileged or change their caps.
		{Key: "cap_add", Value: []string{"SYS_ADMIN"}},
		{Key: "restart", Value: "always"},
		{Key: "stop_grace_period", Value: "90s"},
	}
	if len(o.Devices) > 0 {
		svc = append(svc, yaml.MapItem{Key: "devices", Value: append([]string(nil), o.Devices...)})
	}
	svc = append(svc, yaml.MapItem{Key: "x-admrl", Value: x})
	doc := yaml.MapSlice{
		{Key: "name", Value: PreAdmiralService},
		{Key: "x-admrl", Value: yaml.MapSlice{{Key: "version", Value: 1}}},
		{Key: "services", Value: yaml.MapSlice{{Key: PreAdmiralService, Value: svc}}},
	}
	return yaml.Marshal(doc)
}

// ValidDevicePath accepts a clean absolute path under /dev.
func ValidDevicePath(d string) error {
	if !strings.HasPrefix(d, "/dev/") || path.Clean(d) != d || strings.ContainsAny(d, ": \t\n") {
		return fmt.Errorf("--devices: %q must be a device path under /dev (for example /dev/ttyUSB0)", d)
	}
	return nil
}
