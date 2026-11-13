//go:build !linux

package cli

import (
	"context"
	"errors"
)

// onboard replaces the OS of the machine it runs on, so it only exists on
// Linux, where the target machine runs.
func (e *Env) onboard(context.Context, *onboardFlags) error {
	return &exitErr{code: exitUsage, err: errors.New("admrl onboard runs on the machine you are onboarding (Linux)")}
}
