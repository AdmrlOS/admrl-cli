package sessionpolicy

import "errors"

var (
	ErrTargetDenied  = errors.New("grant target denied")
	ErrLimitExceeded = errors.New("grant limit exceeded")
	ErrExpired       = errors.New("grant expired")
	// ErrUnsupported: the authority never accepts successors (LAN sessions,
	// spec/lan.md section 6.2); renew is answered UNSUPPORTED.
	ErrUnsupported = errors.New("renewal unsupported")
)
