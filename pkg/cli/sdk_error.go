package cli

import (
	"errors"
	"fmt"
	"github.com/AdmrlOS/edgewire"
)

// codeClientUpgrade is the API's 409 error_code for a session whose device
// key needs a signed-object version this build does not list in versions.
const codeClientUpgrade = "client_upgrade_required"

// errClientUpgrade is the one line for codeClientUpgrade. Retrying cannot
// help, so no caller retries it.
var errClientUpgrade = errors.New("this device needs a newer version of this CLI: update the CLI and try again")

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
	case codeClientUpgrade:
		message = errClientUpgrade.Error()
	default:
		return err
	}
	return fmt.Errorf("%s: %w", message, err)
}

// wireTargetUnreachable is TARGET_UNREACHABLE (EdgeWire spec/wire.md,
// section 9): the device could not connect the stream to the service's
// target, so nothing listens there. The SDK keeps the code in Error.Code.
const wireTargetUnreachable = 5

// targetDown reports whether err is the device refusing one stream because
// nothing listens on the target; the session itself is up.
func targetDown(err error) bool {
	var e *edgewire.Error
	return errors.As(err, &e) && e.Code == wireTargetUnreachable
}

// sdkOpenError is sdkError for an open of service.
func sdkOpenError(err error, service string) error {
	if targetDown(err) {
		return fmt.Errorf("nothing is listening on %s on the device (the device could not connect to its target): %w", service, err)
	}
	return sdkError(err)
}
