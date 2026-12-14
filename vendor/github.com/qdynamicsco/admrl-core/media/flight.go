package media

import (
	"context"
	"sync"
)

// Flights shares pulls between cancellable waiters: a pull belongs to its
// waiters, not to whichever request arrived first. Cancelling one build
// detaches it; cancelling the last waiter cancels the pull.
type Flights struct {
	mu      sync.Mutex
	entries map[string]*flight
}

type flight struct {
	readers int
	done    chan struct{}
	cancel  context.CancelFunc
	path    string
	err     error
}

// Do runs pull once per key among concurrent callers.
func (g *Flights) Do(ctx context.Context, key string, pull func(context.Context) (string, error)) (string, error) {
	g.mu.Lock()
	if g.entries == nil {
		g.entries = map[string]*flight{}
	}
	f := g.entries[key]
	if f == nil {
		pullCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
		f = &flight{done: make(chan struct{}), cancel: cancel}
		g.entries[key] = f
		go func() {
			path, err := pull(pullCtx)
			g.mu.Lock()
			f.path, f.err = path, err
			close(f.done)
			if g.entries[key] == f {
				delete(g.entries, key)
			}
			g.mu.Unlock()
			cancel()
		}()
	}
	f.readers++
	g.mu.Unlock()
	defer func() {
		g.mu.Lock()
		f.readers--
		if f.readers == 0 {
			f.cancel()
			if g.entries[key] == f {
				delete(g.entries, key)
			}
		}
		g.mu.Unlock()
	}()
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case <-f.done:
		return f.path, f.err
	}
}

// waiters returns the number of callers waiting on key (tests).
func (g *Flights) waiters(key string) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	if f := g.entries[key]; f != nil {
		return f.readers
	}
	return 0
}
