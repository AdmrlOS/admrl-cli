// Package observation owns the private producer/finalization barrier, not billing.
package observation

import (
	"context"
	"net"
	"sync"

	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/accounting"
)

type PayloadObserver interface {
	Add(string, bool, int)
	Total(bool) uint64
}
type SessionMeta struct{ SID, Org, Dev, Application string }

// ObserverFactory runs after initial verification. Finish must enqueue locally,
// not wait for network publication. Neither callback may synchronously close its owner.
type ObserverFactory func(SessionMeta) (PayloadObserver, func(), error)

type Lifecycle struct {
	ctx      context.Context
	cancel   context.CancelFunc
	mu       sync.Mutex
	closed   bool
	sockets  map[net.Conn]struct{}
	wg       sync.WaitGroup
	adds     sync.RWMutex
	final    bool
	observer PayloadObserver
	finish   func()
	once     sync.Once
}

func New(ctx context.Context, p PayloadObserver, finish func()) *Lifecycle {
	ctx, cancel := context.WithCancel(ctx)
	if p == nil {
		p = new(accounting.Counters)
	}
	return &Lifecycle{ctx: ctx, cancel: cancel, sockets: make(map[net.Conn]struct{}), observer: p, finish: finish}
}
func (l *Lifecycle) Context() context.Context { return l.ctx }
func (l *Lifecycle) Go(f func()) bool {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return false
	}
	l.wg.Add(1)
	l.mu.Unlock()
	go func() { defer l.wg.Done(); f() }()
	return true
}
func (l *Lifecycle) Track(c net.Conn) (net.Conn, error) {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		_ = c.Close()
		return nil, net.ErrClosed
	}
	tracked := &trackedConn{Conn: c, life: l}
	l.sockets[tracked] = struct{}{}
	l.mu.Unlock()
	return tracked, nil
}

type trackedConn struct {
	net.Conn
	life *Lifecycle
	once sync.Once
	err  error
}

func (c *trackedConn) Close() error {
	c.once.Do(func() {
		c.err = c.Conn.Close()
		// Keep the socket reachable by Finish until its Close has completed.
		c.life.mu.Lock()
		delete(c.life.sockets, c)
		c.life.mu.Unlock()
	})
	return c.err
}

func (c *trackedConn) Ack() error {
	if a, ok := c.Conn.(interface{ Ack() error }); ok {
		return a.Ack()
	}
	return nil
}

func (c *trackedConn) CloseWrite() error {
	if a, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return a.CloseWrite()
	}
	return c.Close()
}
func (l *Lifecycle) Add(route string, tx bool, n int) {
	l.adds.RLock()
	defer l.adds.RUnlock()
	if !l.final {
		l.observer.Add(route, tx, n)
	}
}
func (l *Lifecycle) Total(tx bool) uint64 { return l.observer.Total(tx) }

// Finish cancels producers, interrupts their sockets, joins their accounting,
// then calls the final enqueue outside locks. Every concurrent caller joins it.
func (l *Lifecycle) Finish() {
	l.once.Do(func() {
		l.mu.Lock()
		l.closed = true
		l.cancel()
		sockets := make([]net.Conn, 0, len(l.sockets))
		for c := range l.sockets {
			sockets = append(sockets, c)
		}
		l.mu.Unlock()
		for _, c := range sockets {
			_ = c.Close()
		}
		l.wg.Wait()
		l.adds.Lock()
		l.final = true
		l.adds.Unlock()
		if l.finish != nil {
			l.finish()
		}
	})
}
