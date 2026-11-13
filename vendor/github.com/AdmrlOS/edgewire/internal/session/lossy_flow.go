package session

import "time"

func (f *flow) enableLossy(o FlowOpen) {
	coder := "cauchy"
	if o.FEC != nil && o.FEC.Coder != "" {
		coder = o.FEC.Coder
	}
	_ = f.enableFEC(FECSpec{K: 2, Coder: coder, Unordered: o.FEC != nil && o.FEC.Unordered}, time.Duration(o.LatMs)*time.Millisecond)
	f.tx.mu.Lock()
	f.latency = time.Duration(o.LatMs) * time.Millisecond
	f.tx.control = newLossyControl(o)
	f.tx.control.fixed = f.c.cfg.FixedFEC
	// The connection sender already paces source and repair bytes together.
	// An app-limited BBR delivery estimate is not a repair-capacity ceiling.
	f.tx.onNotice = func() { _ = f.c.writeCtrl(Msg{T: MsgNotice, Notice: &Notice{Kind: "budget_unmet", FlowID: f.id}}) }
	f.tx.mu.Unlock()
	go f.lossyReports()
}

func (f *flow) lossyReports() {
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-f.done:
			return
		case <-f.c.done:
			return
		case <-tick.C:
			f.rx.mu.Lock()
			s := f.rx.stats
			f.rx.stats = FlowStats{}
			f.rx.mu.Unlock()
			if s.Rx+s.LostRaw+s.LostFinal == 0 {
				continue
			}
			s.FlowID = f.id
			s.WindowMs = 250
			if f.c.writeCtrl(Msg{T: MsgFlowStats, FlowStats: &s}) != nil {
				return
			}
		}
	}
}
