package device

import (
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/customer/grant"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/path"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/session"
	"time"
)

// PathInfo contains peer addresses: restrict state visibility to authorized staff.
// Only Kind is suitable as a metric label (direct, relay_udp, relay_tls).
type PathInfo struct{ Kind, LocalType, RemoteType, Local, Remote string }

// Diagnostics is a point-in-time snapshot, never a billing interface.
type Diagnostics struct {
	Path                                                   PathInfo
	RTT                                                    time.Duration
	FirstValidPair                                         time.Time // first observed valid ICE pair in the current generation
	Started, LastPathChange                                time.Time
	PathChanges                                            uint64
	OpenStreams                                            int64
	TotalStreams                                           uint64
	Flows, FECFlows                                        int
	AppTx, AppRx                                           uint64
	WireTx, WireRx                                         map[string]uint64
	FECRecovered, FECLost, FECParitySent, DatagramsDropped uint64
	Liveness                                               grant.Liveness
	Generation, Restarts                                   uint32
	Recovering, AwaitingAnswer                             bool
	Keepalive, Disconnected, RestartGrace                  time.Duration
}

func diagnostics(e *entry) Diagnostics {
	st := e.conn.Stats()
	p := st.Path
	d := Diagnostics{Path: PathInfo{p.Kind.String(), p.LocalType, p.RemoteType, p.Local, p.Remote}, RTT: st.RTT, Started: e.started, LastPathChange: e.changed, PathChanges: e.changes, OpenStreams: st.OpenStreams, TotalStreams: st.TotalStreams, Flows: st.Flows, FECFlows: st.FECFlows, AppTx: st.AppTx, AppRx: st.AppRx, WireTx: map[string]uint64{}, WireRx: map[string]uint64{}, FECRecovered: st.FECRecovered, FECLost: st.FECLost, FECParitySent: st.FECParitySent, DatagramsDropped: st.DatagramsDropped}
	if sp, ok := e.conn.Authorization().(*grant.SessionPolicy); ok { // LAN sessions carry no grant
		d.Liveness = grant.CurrentGrant(sp).Liveness
	}
	for k, v := range st.WireTx {
		d.WireTx[k.String()] = v
	}
	for k, v := range st.WireRx {
		d.WireRx[k.String()] = v
	}
	if e.ice != nil {
		r := e.ice.Recovery()
		d.FirstValidPair = r.FirstValidPair
		d.Generation, d.Restarts = r.Generation, uint32(r.Restarts)
		d.Recovering, d.AwaitingAnswer = r.Recovering, r.AwaitingAnswer
		d.Keepalive, d.Disconnected, d.RestartGrace = r.Keepalive, r.Disconnected, r.Grace
	}
	return d
}
func (s *Server) events(c session.Session, e *entry) {
	for ev := range c.Events() {
		if ev.Type == session.EventPathChanged {
			s.mu.Lock()
			e.changed = time.Now()
			e.changes++
			s.mu.Unlock()
		}
	}
}

// Reconnected resends the current ICE generation after an agent-owned transport
// reconnects. NATS itself automatically restores all command/session subscriptions.
func (s *Server) Reconnected() {
	s.mu.Lock()
	var paths []*path.ICEPath
	for _, e := range s.sessions {
		if e.ice != nil {
			paths = append(paths, e.ice)
		}
	}
	s.mu.Unlock()
	for _, p := range paths {
		_ = p.Resend()
	}
}
func (s *Server) networkChanged() {
	if r, ok := s.c.Signal.(interface{ ForceReconnect() error }); ok {
		_ = r.ForceReconnect()
	}
	if s.c.OnNetChange != nil {
		s.c.OnNetChange()
	}
}
