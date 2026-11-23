//go:build !linux

package path

// routeChanges has no notification source here: callers poll.
func routeChanges() (<-chan struct{}, func()) { return nil, func() {} }
