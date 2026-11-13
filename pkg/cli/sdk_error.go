package cli

import (
	"errors"
	"fmt"
	"github.com/AdmrlOS/edgewire"
)

// Keep the SDK's typed cause while explaining terminal failures to the operator.
func sdkError(err error) error {
	var e *edgewire.Error
	if !errors.As(err, &e) {
		return err
	}
	var message string
	switch e.Kind {
	case "revoked":
		message = "EdgeWire session revoked; check device and service permissions"
	case "grant_expired":
		message = "EdgeWire grant expired; reconnect to obtain a new session"
	case "auth_failed":
		message = "EdgeWire authentication failed; check device identity and issuer trust"
	case "no_path":
		message = "no permitted EdgeWire path is available"
	case "session_lost":
		message = "EdgeWire connection lost; reconnect to resume"
	default:
		return err
	}
	return fmt.Errorf("%s: %w", message, err)
}
