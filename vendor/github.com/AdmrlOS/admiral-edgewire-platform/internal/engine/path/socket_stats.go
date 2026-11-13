package path

// SocketStats measures actual successful offload calls, not interface support.
// Counters cover the currently selected socket, including ICE on that socket.
func (p *ICEPath) SocketStats() map[string]uint64 {
	s, _ := p.selectedSocket()
	if s == nil {
		return nil
	}
	out := map[string]uint64{"recv_calls": s.recvCalls.Load(), "recv_messages": s.recvMessages.Load(), "gro_messages": s.groMessages.Load(), "gro_segments": s.groSegments.Load(), "gso_writes": s.gsoWrites.Load(), "gso_segments": s.gsoSegments.Load(), "queue_drops": s.queueDrops.Load()}
	socketBufferStats(s.UDPConn, out)
	return out
}
