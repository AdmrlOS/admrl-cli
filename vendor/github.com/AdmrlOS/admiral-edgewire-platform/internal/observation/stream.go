package observation

import "net"

// TrackStream owns external rescue service I/O, including the engine's
// successful-write accounting performed before the underlying call returns.
func (l *Lifecycle) TrackStream(c net.Conn) (net.Conn, error) {
	tracked, err := l.Track(c)
	if err != nil {
		return nil, err
	}
	return &serviceStream{Conn: tracked, life: l}, nil
}

type serviceStream struct {
	net.Conn
	life *Lifecycle
}

func (l *Lifecycle) begin() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return false
	}
	l.wg.Add(1)
	return true
}
func (c *serviceStream) Read(p []byte) (int, error) {
	if !c.life.begin() {
		return 0, net.ErrClosed
	}
	defer c.life.wg.Done()
	return c.Conn.Read(p)
}
func (c *serviceStream) Write(p []byte) (int, error) {
	if !c.life.begin() {
		return 0, net.ErrClosed
	}
	defer c.life.wg.Done()
	return c.Conn.Write(p)
}
func (c *serviceStream) Ack() error {
	if a, ok := c.Conn.(interface{ Ack() error }); ok {
		return a.Ack()
	}
	return nil
}
func (c *serviceStream) CloseWrite() error {
	if a, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return a.CloseWrite()
	}
	return c.Close()
}
