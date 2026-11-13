package signal

import (
	"context"
	engine "github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/signal"
)

type ICE struct {
	Signaler
	Packet func(Frame)
}

func (s *ICE) Send(ctx context.Context, f engine.Frame) error {
	return s.Signaler.Send(ctx, Frame{T: f.T, G: f.G, Cand: f.Cand, Ufrag: f.Ufrag, Pwd: f.Pwd})
}
func (s *ICE) Recv(ctx context.Context) (engine.Frame, error) {
	for {
		f, e := s.Signaler.Recv(ctx)
		if e != nil {
			return engine.Frame{}, e
		}
		if f.T == TPkt {
			if s.Packet != nil {
				s.Packet(f)
			}
			continue
		}
		return engine.Frame{T: f.T, G: f.G, Cand: f.Cand, Ufrag: f.Ufrag, Pwd: f.Pwd}, nil
	}
}
func EngineInfo(f ICEInfo) engine.ICEInfo {
	return engine.ICEInfo{Ufrag: f.Ufrag, Pwd: f.Pwd, Candidates: f.Candidates}
}
func PrivateInfo(f engine.ICEInfo) ICEInfo {
	return ICEInfo{Ufrag: f.Ufrag, Pwd: f.Pwd, Candidates: f.Candidates}
}
