package path

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/pion/stun/v4"
	"github.com/pion/transport/v5"
	"github.com/pion/transport/v5/packetio"
	"golang.org/x/net/ipv4"
)

type socketNet struct {
	transport.Net
	p       *ICEPath
	mu      sync.Mutex
	sockets map[string]*iceSocket
}

type iceSocket struct {
	*net.UDPConn
	ice                                                                                   *packetio.Buffer
	owner                                                                                 *socketNet
	buffers                                                                               sync.Pool
	largeBuffers                                                                          sync.Pool
	done                                                                                  chan struct{}
	closeOnce                                                                             sync.Once
	recvCalls, recvMessages, groMessages, groSegments, gsoWrites, gsoSegments, queueDrops atomic.Uint64
}

type packetStorage struct {
	data []byte
	oob  [256]byte
}

type directPacket struct {
	storage     *packetStorage
	recycle     *sync.Pool
	data, oob   []byte
	flags       int
	segmentSize int
}

func (p directPacket) release() {
	if p.storage != nil {
		p.recycle.Put(p.storage)
	}
}

func (n *socketNet) ListenUDP(network string, addr *net.UDPAddr) (transport.UDPConn, error) {
	c, err := n.Net.ListenUDP(network, addr)
	if err != nil {
		return nil, err
	}
	return n.wrapUDP(c), nil
}

func (n *socketNet) wrapUDP(c transport.UDPConn) transport.UDPConn {
	udp, ok := c.(*net.UDPConn)
	addr, _ := c.LocalAddr().(*net.UDPAddr)
	if !ok || addr == nil || addr.Port == 5353 || addr.IP.IsMulticast() {
		return c
	}
	configureDirectSocket(udp)
	_ = udp.SetReadBuffer(4 << 20)
	_ = udp.SetWriteBuffer(4 << 20)
	s := &iceSocket{UDPConn: udp, ice: packetio.NewBuffer(), owner: n, done: make(chan struct{})}
	s.ice.SetLimitSize(1 << 20)
	n.mu.Lock()
	n.sockets[udp.LocalAddr().String()] = s
	n.mu.Unlock()
	go s.dispatch()
	return s
}

// Only this goroutine reads the kernel socket. Pion consumes the STUN queue;
// QUIC consumes data with the original control messages and truncation flags.
func (s *iceSocket) dispatch() {
	defer s.ice.Close()
	pc := ipv4.NewPacketConn(s.UDPConn)
	ms := make([]ipv4.Message, 32)
	for i := range ms {
		ms[i].Buffers = [][]byte{make([]byte, 65536)}
		ms[i].OOB = make([]byte, 256)
	}
	for {
		count, err := pc.ReadBatch(ms, 0)
		s.recvCalls.Add(1)
		s.recvMessages.Add(uint64(count))
		if err != nil {
			return
		}
		for i := 0; i < count; i++ {
			m := &ms[i]
			s.deliverBatchMessage(m, udpSegmentSize(m.OOB[:m.NN], true))
		}
	}
}

func (s *iceSocket) deliverBatchMessage(m *ipv4.Message, size int) {
	if size > 0 && m.N > size {
		s.groMessages.Add(1)
		s.groSegments.Add(uint64((m.N + size - 1) / size))
		// Transfer one owned GRO buffer, not a channel operation per segment.
		// Inspect every segment so STUN / consent is never sent to QUIC.
		if s.owner.p.directSource(s, m.Addr) {
			allData := true
			for offset := 0; offset < m.N; offset += size {
				if stun.IsMessage(m.Buffers[0][offset:min(offset+size, m.N)]) {
					allData = false
					break
				}
			}
			if allData {
				s.enqueueDirect(m, size)
				return
			}
		}
	}
	if size <= 0 {
		size = m.N
	}
	if size <= 0 {
		return
	}
	for offset := 0; offset < m.N; offset += size {
		part := *m
		part.Buffers = [][]byte{m.Buffers[0][offset:min(offset+size, m.N)]}
		part.N = len(part.Buffers[0])
		s.deliver(&part)
	}
}

func (s *iceSocket) deliver(m *ipv4.Message) {
	data := m.Buffers[0][:m.N]
	if !stun.IsMessage(data) && s.owner.p.directSource(s, m.Addr) {
		s.enqueueDirect(m, 0)
		return
	}
	a, ok := m.Addr.(*net.UDPAddr)
	if !ok {
		return
	}
	ip := a.IP.To16()
	if ip == nil {
		return
	}
	frame := make([]byte, 18+len(data))
	copy(frame, ip)
	binary.BigEndian.PutUint16(frame[16:], uint16(a.Port))
	copy(frame[18:], data)
	_, _ = s.ice.Write(frame, nil)
}

// enqueueDirect transfers one pooled owner; full queues apply backpressure.
func (s *iceSocket) enqueueDirect(m *ipv4.Message, segmentSize int) {
	pkt := directPacket{flags: m.Flags, segmentSize: segmentSize}
	if m.N <= 65536 && m.NN <= 256 {
		pool, size := &s.buffers, 2048
		if m.N > size {
			pool, size = &s.largeBuffers, 65536
		}
		v := pool.Get()
		if v == nil {
			v = &packetStorage{data: make([]byte, size)}
		}
		storage := v.(*packetStorage)
		pkt.storage, pkt.recycle = storage, pool
		pkt.data = storage.data[:copy(storage.data[:], m.Buffers[0][:m.N])]
		pkt.oob = storage.oob[:copy(storage.oob[:], m.OOB[:m.NN])]
	} else {
		pkt.data = append([]byte(nil), m.Buffers[0][:m.N]...)
		pkt.oob = append([]byte(nil), m.OOB[:m.NN]...)
	}
	select {
	case s.owner.p.packets <- pkt:
	case <-s.owner.p.closed:
		pkt.release()
	case <-s.done:
		pkt.release()
	}
}

func (s *iceSocket) ReadFrom(b []byte) (int, net.Addr, error) {
	frame := make([]byte, 65554)
	n, _, err := s.ice.Read(frame, nil)
	if err != nil {
		return 0, nil, err
	}
	if n < 18 {
		return 0, nil, io.ErrUnexpectedEOF
	}
	a := &net.UDPAddr{IP: append(net.IP(nil), frame[:16]...), Port: int(binary.BigEndian.Uint16(frame[16:18]))}
	return copy(b, frame[18:n]), a, nil
}
func (s *iceSocket) Read(b []byte) (int, error) { n, _, e := s.ReadFrom(b); return n, e }
func (s *iceSocket) ReadFromUDP(b []byte) (int, *net.UDPAddr, error) {
	n, a, e := s.ReadFrom(b)
	if a == nil {
		return n, nil, e
	}
	return n, a.(*net.UDPAddr), e
}
func (s *iceSocket) ReadMsgUDP(b, oob []byte) (int, int, int, *net.UDPAddr, error) {
	n, a, e := s.ReadFromUDP(b)
	return n, 0, 0, a, e
}
func (s *iceSocket) SetReadDeadline(t time.Time) error { return s.ice.SetReadDeadline(t) }
func (s *iceSocket) SetDeadline(t time.Time) error {
	_ = s.UDPConn.SetWriteDeadline(t)
	return s.SetReadDeadline(t)
}
func (s *iceSocket) Close() error {
	s.closeOnce.Do(func() {
		if s.done != nil {
			close(s.done)
		}
	})
	s.owner.mu.Lock()
	delete(s.owner.sockets, s.UDPConn.LocalAddr().String())
	s.owner.mu.Unlock()
	_ = s.ice.Close()
	return s.UDPConn.Close()
}

type socketTarget struct {
	socket *iceSocket
	remote *net.UDPAddr
}

func (p *ICEPath) selectedSocket() (*iceSocket, *net.UDPAddr) {
	target := p.directTarget.Load()
	if target == nil {
		return nil, nil
	}
	return target.socket, target.remote
}

func (p *ICEPath) lookupSocket() (*iceSocket, *net.UDPAddr) {
	p.selMu.Lock()
	selected := p.selLocal
	p.selMu.Unlock()
	if selected == nil {
		return nil, nil
	}
	info := p.Path()
	if info.Kind != Direct {
		return nil, nil
	}
	p.sockets.mu.Lock()
	s := p.sockets.sockets[info.Local]
	// A server-reflexive candidate's advertised port may differ from its base.
	if s == nil {
		p.selMu.Lock()
		l := p.selLocal
		p.selMu.Unlock()
		if l != nil && l.RelatedAddress() != nil {
			a := l.RelatedAddress()
			s = p.sockets.sockets[net.JoinHostPort(a.Address, fmtPort(a.Port))]
		}
	}
	p.sockets.mu.Unlock()
	a, err := net.ResolveUDPAddr("udp", info.Remote)
	if err != nil {
		return nil, nil
	}
	return s, a
}
func fmtPort(port int) string { return strconv.Itoa(port) }
func (p *ICEPath) directSource(s *iceSocket, a net.Addr) bool {
	if !p.directActive.Load() {
		return false
	}
	selected, remote := p.selectedSocket()
	source, ok := a.(*net.UDPAddr)
	return ok && selected == s && remote != nil && remote.Port == source.Port && remote.IP.Equal(source.IP) && remote.Zone == source.Zone
}

type directConn struct {
	*MeterConn
	p                       *ICEPath
	anchor                  *iceSocket
	sendRates, receiveRates []*RateConn
	fallback                PathConn
	pending                 directPacket // owned by sole QUIC reader
}

func (p *ICEPath) directConn(m *MeterConn) *directConn {
	s, _ := p.selectedSocket()
	if s == nil {
		return nil
	}
	if !p.directActive.CompareAndSwap(false, true) {
		return nil
	}
	d := &directConn{MeterConn: m, p: p, anchor: s}
	// ICE can already have queued application data before the pair callback.
	// Relay and newly discovered pairs continue through pion's validation.
	go func() {
		b := make([]byte, 65536)
		for {
			n, _, err := p.ReadFrom(b)
			if err != nil {
				return
			}
			pkt := directPacket{data: append([]byte(nil), b[:n]...)}
			select {
			case p.packets <- pkt:
			case <-p.closed:
				return
			}
		}
	}()
	return d
}
func (d *directConn) Close() error {
	if d.fallback != nil {
		return d.fallback.Close()
	}
	return d.MeterConn.Close()
}

func (d *directConn) SyscallConn() (syscall.RawConn, error) { return d.anchor.UDPConn.SyscallConn() }
func (d *directConn) SetReadBuffer(n int) error             { return d.anchor.UDPConn.SetReadBuffer(n) }
func (d *directConn) SetWriteBuffer(n int) error            { return d.anchor.UDPConn.SetWriteBuffer(n) }

// nextSegment retains the pooled owner until the final segment is copied.
func (d *directConn) nextSegment(pkt directPacket) directPacket {
	if pkt.segmentSize > 0 && len(pkt.data) > pkt.segmentSize {
		d.pending = pkt
		d.pending.data = pkt.data[pkt.segmentSize:]
		pkt.data = pkt.data[:pkt.segmentSize]
		pkt.storage = nil
	} else {
		d.pending = directPacket{}
	}
	return pkt
}

func (d *directConn) ReadMsgUDP(b, oob []byte) (int, int, int, *net.UDPAddr, error) {
	for {
		d.p.mu.Lock()
		rd := d.p.rd
		changed := d.p.readChanged
		d.p.mu.Unlock()
		if !rd.IsZero() && !time.Now().Before(rd) {
			return 0, 0, 0, nil, os.ErrDeadlineExceeded
		}
		if d.pending.data != nil {
			select {
			case <-d.p.closed:
				d.pending.release()
				d.pending = directPacket{}
				return 0, 0, 0, nil, net.ErrClosed
			default:
			}
			pkt := d.nextSegment(d.pending)
			n := copy(b, pkt.data)
			if !d.admitReceive(n) {
				pkt.release()
				continue
			}
			nn := copy(oob, pkt.oob)
			pkt.release()
			d.p.lastRx.Store(d.p.now().UnixNano())
			d.n[d.p.Path().Kind][1].Add(uint64(n))
			return n, nn, pkt.flags, virtualRemote, nil
		}
		var timer *time.Timer
		var timeout <-chan time.Time
		if !rd.IsZero() {
			if !time.Now().Before(rd) {
				return 0, 0, 0, nil, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(time.Until(rd))
			timeout = timer.C
		}
		select {
		case pkt := <-d.p.packets:
			pkt = d.nextSegment(pkt)
			if timer != nil {
				timer.Stop()
			}
			n := copy(b, pkt.data)
			if !d.admitReceive(n) {
				pkt.release()
				continue
			}
			nn := copy(oob, pkt.oob)
			pkt.release()
			d.p.lastRx.Store(d.p.now().UnixNano())
			d.n[d.p.Path().Kind][1].Add(uint64(n))
			return n, nn, pkt.flags, virtualRemote, nil
		case <-d.p.closed:
			if timer != nil {
				timer.Stop()
			}
			return 0, 0, 0, nil, net.ErrClosed
		case <-changed:
			if timer != nil {
				timer.Stop()
			}
		case <-timeout:
			return 0, 0, 0, nil, os.ErrDeadlineExceeded
		}
	}
}
func (d *directConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, _, _, a, e := d.ReadMsgUDP(b, nil)
	return n, a, e
}
func (d *directConn) ReadBatch(ms []ipv4.Message, _ int) (int, error) {
	if len(ms) == 0 {
		return 0, nil
	}
	n, nn, flags, a, err := d.ReadMsgUDP(ms[0].Buffers[0], ms[0].OOB)
	if err != nil {
		return 0, err
	}
	ms[0].N = n
	ms[0].NN = nn
	ms[0].Flags = flags
	ms[0].Addr = a
	count := 1
	for count < len(ms) {
		var pkt directPacket
		if d.pending.data != nil {
			pkt = d.nextSegment(d.pending)
		} else {
			select {
			case pkt = <-d.p.packets:
				pkt = d.nextSegment(pkt)
			default:
				return count, nil
			}
		}
		{
			if !d.admitReceive(len(pkt.data)) {
				pkt.release()
				continue
			}
			m := &ms[count]
			m.N = copy(m.Buffers[0], pkt.data)
			m.NN = copy(m.OOB, pkt.oob)
			m.Flags, m.Addr = pkt.flags, virtualRemote
			pkt.release()
			d.n[d.p.Path().Kind][1].Add(uint64(m.N))
			count++
		}
	}
	return count, nil
}
func (d *directConn) admitReceive(n int) bool {
	for _, r := range d.receiveRates {
		if !r.admit(float64(n)) {
			r.dropped.Add(1)
			return false
		}
	}
	return true
}

func (d *directConn) WriteMsgUDP(b, oob []byte, _ *net.UDPAddr) (int, int, error) {
	s, a := d.p.selectedSocket()
	if s == nil {
		// GSO capability was negotiated on the initial socket, not a TURN
		// allocation. Never send the concatenated super-packet as one datagram.
		fallback := PathConn(d.MeterConn)
		if d.fallback != nil {
			fallback = d.fallback
		}
		n, err := writeSegments(b, udpSegmentSize(oob, false), fallback.WriteTo)
		return n, 0, err
	}
	for _, r := range d.sendRates {
		if err := r.wait(len(b)); err != nil {
			return 0, 0, err
		}
	}
	n, nn, err := s.UDPConn.WriteMsgUDP(b, oob, a)
	if size := udpSegmentSize(oob, false); err == nil && size > 0 && n > size {
		s.gsoWrites.Add(1)
		s.gsoSegments.Add(uint64((n + size - 1) / size))
	}
	if n > 0 {
		d.n[Direct][0].Add(uint64(n))
	}
	if droppedWhileRetiring(err) {
		select {
		case <-d.p.closed:
		default:
			// A restart closes the old candidate socket before replacing it.
			// Closing an agent from outside first sets an expired deadline on
			// the socket (pion candidate close), so a send in that window
			// fails with a timeout; QUIC treats any send error as fatal.
			return len(b), len(oob), nil
		}
	}
	return n, nn, err
}

// droppedWhileRetiring reports a send error that only means the underlying
// candidate socket is being retired (closed, or its deadline forced to expire
// by the ICE agent's teardown). While the path itself is still open the owner
// is about to swap or close it, so the datagram is dropped like on a lossy link.
//
// Routing errors belong here too: when the device's uplink address or default
// route changes, the kernel fails sends on the old selected socket with
// ENETUNREACH (or EHOSTUNREACH, ENETDOWN, EADDRNOTAVAIL, EPERM from a
// filter) until the ICE restart selects a pair on the new address. That is
// loss, not a dead session; QUIC's idle timeout and ICE liveness still end a
// genuinely dead path.
func droppedWhileRetiring(err error) bool {
	return errors.Is(err, net.ErrClosed) || errors.Is(err, os.ErrDeadlineExceeded) ||
		errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.ENETDOWN) || errors.Is(err, syscall.EADDRNOTAVAIL) ||
		errors.Is(err, syscall.EPERM)
}
func (d *directConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	n, _, err := d.WriteMsgUDP(b, nil, nil)
	return n, err
}
