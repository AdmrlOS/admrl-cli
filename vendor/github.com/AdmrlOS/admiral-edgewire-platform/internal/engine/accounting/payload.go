// Package accounting contains payload diagnostics without billing policy.
package accounting

import "sync"

// Payload observes successful payload events. Routes are sampled at the event,
// directions are local endpoint tx/rx. Implementations must be concurrency safe.
// Add must not block on I/O. Total is cumulative; neither method signs or emits.
type Payload interface {
	Add(route string, tx bool, n int)
	Total(tx bool) uint64
}

// Counters is a zero-value-ready diagnostic observer. Route labels come from
// the transport, never user input. Private billing adapters may implement Payload
// independently; this package knows no billing categories or applications.
type Counters struct {
	mu sync.Mutex
	n  map[string][2]uint64
}

func direction(tx bool) int {
	if tx {
		return 0
	}
	return 1
}

func (c *Counters) Add(route string, tx bool, n int) {
	if c == nil || n <= 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.n == nil {
		c.n = make(map[string][2]uint64)
	}
	v := c.n[route]
	v[direction(tx)] += uint64(n)
	c.n[route] = v
}

func (c *Counters) Bytes(route string, tx bool) uint64 {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.n[route][direction(tx)]
}

func (c *Counters) Total(tx bool) uint64 {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	var total uint64
	for _, v := range c.n {
		total += v[direction(tx)]
	}
	return total
}
