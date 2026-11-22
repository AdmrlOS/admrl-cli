package compose

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"slices"

	"github.com/qdynamicsco/admrl-core/api/container"
)

// EdgeWireConfiguration exposes only named services inside the workload network namespace.
// A separate input type ensures obsolete address/allow_lan/unix settings are rejected, not ignored.
type EdgeWireConfiguration struct {
	// Services is the complete named container-only service allowlist.
	Services []container.EdgeWireService `json:"services" bson:"services"`
	// LAN enables the device's offline LAN listener (EdgeWire spec lan.md
	// 8.1). It runs only when enabled and at least one service has lan set;
	// only those services are LAN targets. Nil or enabled=false: off.
	LAN *container.EdgeWireLAN `json:"lan,omitempty" bson:"lan,omitempty"`
}

// MaxLANSessions bounds edgewire.lan.maxSessions (0 = the device default 8).
const MaxLANSessions = 64

// LANEnabled reports whether the LAN listener is on: lan.enabled and at
// least one lan service.
func (e *EdgeWireConfiguration) LANEnabled() bool {
	return e != nil && e.LAN != nil && e.LAN.Enabled && slices.ContainsFunc(e.Services, func(s container.EdgeWireService) bool { return s.LAN })
}

// cloneLAN copies the LAN settings (nil stays nil).
func cloneLAN(l *container.EdgeWireLAN) *container.EdgeWireLAN {
	if l == nil {
		return nil
	}
	out := *l
	if l.Advertise != nil {
		v := *l.Advertise
		out.Advertise = &v
	}
	return &out
}

func (e *EdgeWireConfiguration) UnmarshalJSON(b []byte) error {
	type plain EdgeWireConfiguration
	var v plain
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&v); err != nil {
		return fieldErrorf("spec.edgewire", "%v", err)
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return fieldErrorf("spec.edgewire", "must contain one object")
	}
	*e = EdgeWireConfiguration(v)
	return nil
}

var serviceName = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)

func (e *EdgeWireConfiguration) Validate() error {
	if e == nil {
		return nil
	}
	if len(e.Services) > 32 {
		return fieldErrorf("spec.edgewire.services", "at most 32 services")
	}
	seen := map[string]bool{}
	for i, s := range e.Services {
		f := fmt.Sprintf("spec.edgewire.services[%d]", i)
		if !serviceName.MatchString(s.Name) || slices.Contains([]string{"ssh", "exec", "debug"}, s.Name) {
			return fieldErrorf(f+".name", "must be a non-reserved service name")
		}
		if seen[s.Name] {
			return fieldErrorf(f+".name", "duplicate service name")
		}
		seen[s.Name] = true
		if s.Protocol != "tcp" && s.Protocol != "udp" {
			return fieldErrorf(f+".protocol", "must be tcp or udp")
		}
		if s.Port == 0 {
			return fieldErrorf(f+".port", "must be an integer between 1 and 65535")
		}
	}
	if e.LAN != nil && (e.LAN.MaxSessions < 0 || e.LAN.MaxSessions > MaxLANSessions) {
		return fieldErrorf("spec.edgewire.lan.maxSessions", "must be between 0 (default 8) and %d", MaxLANSessions)
	}
	return nil
}

// EdgeWireForWorkload maps validated persisted configuration into the actual device message.
// Host-network workloads are allowed: the agent limits forwarding to listening
// sockets owned by the workload's own processes, so host daemons stay out of
// reach (admiral-init CONTAINER_FORWARDING.md).
func (s *SpecV1) EdgeWireForWorkload() *container.EdgeWireConfiguration {
	if s == nil || s.EdgeWire == nil || s.EdgeWire.Validate() != nil {
		return nil
	}
	return &container.EdgeWireConfiguration{Services: slices.Clone(s.EdgeWire.Services), LAN: cloneLAN(s.EdgeWire.LAN)}
}

func (s *SpecV1) SharesHostNetwork() bool {
	for _, ns := range s.Options.HostNamespaces {
		if ns == "net" || ns == "network" {
			return true
		}
	}
	return false
}
