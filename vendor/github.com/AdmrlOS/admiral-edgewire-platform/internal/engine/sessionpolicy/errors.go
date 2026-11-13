package sessionpolicy

import "errors"

var (
	ErrTargetDenied  = errors.New("grant target denied")
	ErrLimitExceeded = errors.New("grant limit exceeded")
	ErrExpired       = errors.New("grant expired")
)
