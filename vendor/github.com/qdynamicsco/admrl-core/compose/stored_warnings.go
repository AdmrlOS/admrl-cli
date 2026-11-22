package compose

import (
	"fmt"
	"strings"
)

// StoredSpecWarnings lists the problems of a stored spec that today's
// rules refuse although it was accepted when saved (for example a
// healthcheck beyond the core bounds added later). Such a set is not
// delivered to multi-service agents (the device keeps what it runs), so
// the configuration shows why instead of withholding silently. Each entry
// is "spec.services.<name>.healthcheck: <reason>". nil when none.
func StoredSpecWarnings(s *ConfigurationSpec) []string {
	if s == nil {
		return nil
	}
	var out []string
	for _, name := range s.ServiceNames() {
		hc := s.Services[name].Healthcheck
		if hc == nil {
			continue
		}
		if _, err := hc.wire(); err != nil {
			out = append(out, fmt.Sprintf("spec.services.%s.healthcheck: %s; devices do not receive this version until it is fixed", name, strings.TrimSpace(err.Error())))
		}
	}
	return out
}
