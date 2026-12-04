package edgewire

import (
	"context"
	"errors"
	"io"
	"net"
	"os"

	engine "github.com/AdmrlOS/edgewire/internal/client"
	"github.com/AdmrlOS/edgewire/internal/session"
)

// Error carries a stable machine-readable Kind. Reasons never contain credentials.
type Error struct {
	Kind, Op, Reason string
	Code             int
	RelayNotEntitled bool
	Err              error

	unreach uint8 // spec/lan.md 6.1 rule 3 class (lan.go); never compared
}

func (e *Error) Error() string {
	s := "edgewire: " + e.Kind
	if e.Op != "" {
		s += " (" + e.Op + ")"
	}
	if e.Reason != "" {
		s += ": " + e.Reason
	}
	return s
}
func (e *Error) Unwrap() error        { return e.Err }
func (e *Error) Is(target error) bool { v, ok := target.(*Error); return ok && v.Kind == e.Kind }
func (e *Error) Timeout() bool        { return e.Kind == "timeout" }
func (e *Error) Temporary() bool      { return IsRetryable(e) }

var (
	ErrInvalidArgument        = &Error{Kind: "invalid_argument"}
	ErrNotAuthenticated       = &Error{Kind: "not_authenticated"}
	ErrNotAuthorised          = &Error{Kind: "not_authorised"}
	ErrNotEntitled            = &Error{Kind: "not_entitled"}
	ErrAccountLocked          = &Error{Kind: "account_locked"}
	ErrDeviceNotFound         = &Error{Kind: "device_not_found"}
	ErrDeviceOffline          = &Error{Kind: "device_unreachable"}
	ErrDeviceUnsupported      = &Error{Kind: "device_unsupported"}
	ErrServiceNotFound        = &Error{Kind: "service_not_configured"}
	ErrServiceDenied          = &Error{Kind: "service_denied"}
	ErrReliabilityUnsupported = &Error{Kind: "reliability_unsupported"}
	ErrBusy                   = &Error{Kind: "busy"}
	ErrLimitExceeded          = &Error{Kind: "limit_exceeded"}
	ErrNoPath                 = &Error{Kind: "no_path"}
	ErrAuthFailed             = &Error{Kind: "auth_failed"}
	ErrRevoked                = &Error{Kind: "revoked"}
	ErrGrantExpired           = &Error{Kind: "grant_expired"}
	ErrSessionLost            = &Error{Kind: "session_lost"}
	ErrMessageTooLarge        = &Error{Kind: "message_too_large"}
	ErrShortBuffer            = &Error{Kind: "short_buffer"}
	ErrClosed                 = &Error{Kind: "closed"}
	ErrTimeout                = &Error{Kind: "timeout"}
	ErrUnavailable            = &Error{Kind: "unavailable"}
	ErrInternal               = &Error{Kind: "internal"}
)

// ErrClientUpgradeRequired: the device's keys need a grant version this SDK does not verify.
var ErrClientUpgradeRequired = &Error{Kind: "client_upgrade_required"}

func IsRetryable(err error) bool {
	var e *Error
	if !errors.As(err, &e) {
		return false
	}
	switch e.Kind {
	case "device_unreachable", "busy", "limit_exceeded", "no_path", "grant_expired", "session_lost", "timeout", "unavailable":
		return true
	}
	return false
}
func typed(err error) error {
	if err == nil || errors.Is(err, io.EOF) {
		return err
	}
	var e *Error
	if errors.As(err, &e) {
		return err
	}
	kind := "internal"
	var np *engine.ErrNoPath
	var se *session.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded):
		kind = "timeout"
	case errors.Is(err, net.ErrClosed), errors.Is(err, io.ErrClosedPipe), errors.Is(err, context.Canceled):
		kind = "closed"
	case errors.As(err, &np):
		return &Error{Kind: "no_path", RelayNotEntitled: np.RelayNotEntitled}
	case errors.As(err, &se):
		switch se.Code {
		case session.TargetDenied:
			kind = "service_not_configured"
		case session.RelUnsupported:
			kind = "reliability_unsupported"
		case session.LimitExceeded:
			kind = "limit_exceeded"
		case session.NoPath:
			kind = "no_path"
		case session.Revoked:
			kind = "revoked"
		case session.GrantExpired:
			kind = "grant_expired"
		case session.AuthFailed, session.GrantInvalid:
			kind = "auth_failed"
		case session.MessageTooLarge:
			kind = "message_too_large"
		case session.Busy:
			kind = "busy"
		case session.Unsupported:
			kind = "device_unsupported"
		}
		return &Error{Kind: kind, Code: int(se.Code), Reason: se.Reason, Err: err}
	}
	return &Error{Kind: kind, Err: err}
}
