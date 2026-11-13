package wire

import (
	"fmt"
	"strings"
)

// Restart policies (Hello.Restart, Apply.Restart).
const (
	RestartNever    = "never"
	RestartOnChange = "on-change"
	// RestartSignalPrefix starts the third form, "signal:<NAME>".
	RestartSignalPrefix = "signal:"
)

// RestartSignal builds the "signal:<NAME>" policy for a signal name such as
// "HUP" (an optional SIG prefix is dropped, case is folded).
func RestartSignal(name string) string {
	return RestartSignalPrefix + normalizeSignal(name)
}

// ParseRestart splits a policy into its kind (RestartNever, RestartOnChange
// or "signal") and the signal name for the signal form. The empty string
// means "unset" and returns ("", "", nil). The device additionally checks
// the name against the signals it knows.
func ParseRestart(s string) (kind, signal string, err error) {
	switch {
	case s == "":
		return "", "", nil
	case s == RestartNever, s == RestartOnChange:
		return s, "", nil
	case strings.HasPrefix(s, RestartSignalPrefix):
		name := normalizeSignal(strings.TrimPrefix(s, RestartSignalPrefix))
		if !validSignalName(name) {
			return "", "", fmt.Errorf("devsync: invalid restart signal %q", s)
		}
		return "signal", name, nil
	}
	return "", "", fmt.Errorf("devsync: invalid restart policy %q", s)
}

func normalizeSignal(name string) string {
	name = strings.ToUpper(strings.TrimSpace(name))
	return strings.TrimPrefix(name, "SIG")
}

func validSignalName(n string) bool {
	if n == "" || len(n) > 16 {
		return false
	}
	for _, c := range n {
		if (c < 'A' || c > 'Z') && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}
