package path

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/pion/ice/v4"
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
	// bases maps a server-reflexive or relayed address to the local address
	// of the socket it was learnt on; turnTCP holds the local addresses of
	// TURN/TCP and TURNS control connections. Pion signals neither in the
	// related address (RFC 8839 section 5.1) nor keeps a local copy.
	bases   map[netip.AddrPort]string
	turnTCP map[*turnTCPConn]string
}

type iceSocket struct {
	*net.UDPConn
	ice                                                                                   *packetio.Buffer
	owner                                                                                 *socketNet
	buffers                                                                               sync.Pool
	largeBuffers                                                                          sync.Pool
	done                                                                                  chan struct{}
	closeOnce                                                                             sync.Once
	asked                                                                                 serverRequests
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

// ListenPacket opens pion's TURN/UDP control sockets; the Allocate answer on
// each names the relayed address it serves.
func (n *socketNet) ListenPacket(network, address string) (net.PacketConn, error) {
	c, err := n.Net.ListenPacket(network, address)
	if err != nil {
		return nil, err
	}
	return &turnPacketConn{PacketConn: c, owner: n}, nil
}

type turnPacketConn struct {
	net.PacketConn
	owner *socketNet
	asked serverRequests
}

func (c *turnPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, a, err := c.PacketConn.ReadFrom(b)
	if c.asked.waiting.Load() {
		if advertised, ok := c.asked.answer(b[:n]); ok {
			c.owner.setBase(advertised, c.LocalAddr().String())
		}
	}
	return n, a, err
}

func (c *turnPacketConn) WriteTo(b []byte, a net.Addr) (int, error) {
	c.asked.sent(b)
	return c.PacketConn.WriteTo(b, a)
}

func (c *turnPacketConn) Close() error {
	c.owner.mu.Lock()
	c.owner.forgetLocked(c.LocalAddr().String())
	c.owner.mu.Unlock()
	return c.PacketConn.Close()
}

// DialTCP opens pion's TURN/TCP and TURNS control connections. Their answers
// are not readable here (TLS), but pion dials them all without a local
// address, so they share the routed source address.
func (n *socketNet) DialTCP(network string, laddr, raddr *net.TCPAddr) (transport.TCPConn, error) {
	c, err := n.Net.DialTCP(network, laddr, raddr)
	if err != nil {
		return nil, err
	}
	t := &turnTCPConn{TCPConn: c, owner: n}
	n.mu.Lock()
	if n.turnTCP == nil {
		n.turnTCP = map[*turnTCPConn]string{}
	}
	n.turnTCP[t] = c.LocalAddr().String()
	n.mu.Unlock()
	return t, nil
}

type turnTCPConn struct {
	transport.TCPConn
	owner *socketNet
}

func (c *turnTCPConn) Close() error {
	c.owner.mu.Lock()
	delete(c.owner.turnTCP, c)
	c.owner.mu.Unlock()
	return c.TCPConn.Close()
}

// learntAddr is the address a server's answer on a socket gives that socket:
// the XOR-MAPPED-ADDRESS of a plain Binding success (a server-reflexive
// mapping; ICE check answers carry MESSAGE-INTEGRITY) or the
// XOR-RELAYED-ADDRESS of an Allocate success (a relayed address).
func learntAddr(b []byte) (netip.AddrPort, bool) {
	if !stun.IsMessage(b) || b[0] != 0x01 || (b[1] != 0x01 && b[1] != 0x03) {
		return netip.AddrPort{}, false
	}
	m := &stun.Message{Raw: b}
	if m.Decode() != nil {
		return netip.AddrPort{}, false
	}
	var a stun.XORMappedAddress
	switch m.Type {
	case stun.BindingSuccess:
		if m.Contains(stun.AttrMessageIntegrity) || a.GetFrom(m) != nil {
			return netip.AddrPort{}, false
		}
	case stun.NewType(stun.MethodAllocate, stun.ClassSuccessResponse):
		if a.GetFromAs(m, stun.AttrXORRelayedAddress) != nil {
			return netip.AddrPort{}, false
		}
	default:
		return netip.AddrPort{}, false
	}
	ip, ok := netip.AddrFromSlice(a.IP)
	return netip.AddrPortFrom(ip.Unmap(), uint16(a.Port)), ok
}

// serverRequests holds the transaction ids of the requests a socket sent to
// a STUN or TURN server (a Binding that is not an ICE check, an Allocate), so
// that only their answers name the socket's base. Pion opens new sockets for
// every gather and closes them on restart (Agent.Restart closes all local
// candidates), so a socket normally gets one answer; a later answered
// request would still replace the earlier mapping (setBase).
type serverRequests struct {
	waiting atomic.Bool // a request is unanswered: the only check for other packets
	mu      sync.Mutex
	ids     [4][stun.TransactionIDSize]byte
	n       int
}

// sent notes b if it is such a request. QUIC packets never start with 0x00.
func (r *serverRequests) sent(b []byte) {
	if len(b) < 20 || b[0] != 0x00 || (b[1] != 0x01 && b[1] != 0x03) || !stun.IsMessage(b) {
		return
	}
	if b[1] == 0x01 {
		m := &stun.Message{Raw: b}
		if m.Decode() != nil || m.Contains(stun.AttrUsername) {
			return // an ICE connectivity check
		}
	}
	r.mu.Lock()
	copy(r.ids[r.n%len(r.ids)][:], b[8:20])
	r.n++
	r.mu.Unlock()
	r.waiting.Store(true)
}

// answer returns the address b gives the socket if b answers a noted request.
func (r *serverRequests) answer(b []byte) (netip.AddrPort, bool) {
	a, ok := learntAddr(b)
	if !ok {
		return netip.AddrPort{}, false
	}
	id := [stun.TransactionIDSize]byte(b[8:20])
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range min(r.n, len(r.ids)) {
		if r.ids[i] == id {
			r.n = 0
			r.waiting.Store(false)
			return a, true
		}
	}
	return netip.AddrPort{}, false
}

// setBase records that advertised belongs to the socket at local, replacing
// that socket's earlier mapping.
func (n *socketNet) setBase(advertised netip.AddrPort, local string) {
	n.mu.Lock()
	if n.bases == nil {
		n.bases = map[netip.AddrPort]string{}
	}
	n.forgetLocked(local)
	if old, ok := n.bases[advertised]; ok && old != local {
		local = "" // claimed by two sockets (a forged answer?): unknown
	}
	n.bases[advertised] = local
	n.mu.Unlock()
}

func (n *socketNet) forgetLocked(local string) {
	for k, v := range n.bases {
		if v == local {
			delete(n.bases, k)
		}
	}
}

// candidateAddr is c's own (advertised) transport address.
func candidateAddr(c ice.Candidate) (netip.AddrPort, bool) {
	ip, err := netip.ParseAddr(c.Address())
	if err != nil || c.Port() <= 0 || c.Port() > 65535 {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ip.Unmap(), uint16(c.Port())), true
}

// baseLocked returns the local socket address ("ip:port") behind a
// server-reflexive or relayed local candidate, or "" when unknown. n.mu held.
func (n *socketNet) baseLocked(c ice.Candidate) string {
	if a, ok := candidateAddr(c); ok {
		if b, ok := n.bases[a]; ok {
			return b
		}
	}
	if r, ok := c.(*ice.CandidateRelay); !ok || (r.RelayProtocol() != "tcp" && r.RelayProtocol() != "tls") {
		return ""
	}
	base, ip := "", netip.Addr{}
	for _, a := range n.turnTCP {
		ap, err := netip.ParseAddrPort(a)
		if err != nil || (base != "" && ap.Addr() != ip) {
			return "" // several source addresses: which one is unknown
		}
		base, ip = a, ap.Addr()
	}
	return base
}

func (n *socketNet) base(c ice.Candidate) string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.baseLocked(c)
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
	// One atomic load for every other packet; direct QUIC data returned above.
	if s.asked.waiting.Load() {
		if advertised, ok := s.asked.answer(data); ok {
			s.owner.setBase(advertised, s.UDPConn.LocalAddr().String())
		}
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

// WriteTo is pion's send path (STUN requests, checks, data before the direct
// path); a QUIC packet costs one byte compare in sent.
func (s *iceSocket) WriteTo(b []byte, a net.Addr) (int, error) {
	s.asked.sent(b)
	return s.UDPConn.WriteTo(b, a)
}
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
	s.owner.forgetLocked(s.UDPConn.LocalAddr().String())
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
	// A server-reflexive candidate is the NAT's mapping, not a socket address.
	if s == nil {
		s = p.sockets.sockets[p.sockets.baseLocked(selected)]
	}
	p.sockets.mu.Unlock()
	a, err := net.ResolveUDPAddr("udp", info.Remote)
	if err != nil {
		return nil, nil
	}
	return s, a
}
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
