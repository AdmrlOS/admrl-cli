package natspath

import (
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/path"
	"time"
)

// WatchICE observes terminal closure independently of the lossy diagnostics
// channel. Never replace Pion's callback: the neutral engine owns it.
func (s *SwitchConn) WatchICE(p *path.ICEPath) {
	go func() {
		tick := time.NewTicker(50 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-s.done:
				return
			case <-tick.C:
				if s.current() != p {
					return
				}
				if _, _, err := p.Agent().GetLocalUserCredentials(); err != nil {
					if s.observe != nil {
						s.observe(path.Event{Type: path.EventDegraded, Reason: "ice agent closed"})
					}
					return
				}
			}
		}
	}()
}
