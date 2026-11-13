package devsync

import "fmt"

// MaxAuthFailures is how many consecutive credential failures end a daemon.
const MaxAuthFailures = 3

// FatalError ends the watch loop: retrying will not help.
type FatalError struct{ Err error }

func (e *FatalError) Error() string { return e.Err.Error() }
func (e *FatalError) Unwrap() error { return e.Err }

// AuthGate counts consecutive authentication failures while redialling.
type AuthGate struct{ n int }

// Observe records the outcome of a credential attempt: err == nil resets the
// count; an authentication failure (auth) counts, and the MaxAuthFailures-th
// in a row turns err into a *FatalError. Other errors pass through unchanged
// and leave the count alone.
func (g *AuthGate) Observe(err error, auth bool) error {
	switch {
	case err == nil:
		g.n = 0
	case auth:
		g.n++
		if g.n >= MaxAuthFailures {
			return &FatalError{Err: fmt.Errorf("authentication failed %d times in a row, giving up: %w", g.n, err)}
		}
	}
	return err
}
