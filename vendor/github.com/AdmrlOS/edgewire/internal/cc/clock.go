// Adapted from apernet/hysteria ca8fbd874fd6ca82413948de6dc5924405e103e1.
// Copyright 2023 Toby. MIT license: LICENSE.hysteria.
package cc

import "time"

// A Clock returns the current time
type Clock interface {
	Now() time.Time
}

// DefaultClock implements the Clock interface using the Go stdlib clock.
type DefaultClock struct{}

var _ Clock = DefaultClock{}

// Now gets the current time
func (DefaultClock) Now() time.Time {
	return time.Now()
}
