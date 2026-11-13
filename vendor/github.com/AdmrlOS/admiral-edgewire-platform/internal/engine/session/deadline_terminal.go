package session

const (
	deadlineAcknowledged uint8 = 1
	deadlineExpired      uint8 = 2
	deadlineUnknown      uint8 = 3
)

type deadlineTerminal struct {
	state       uint8
	transmitted bool
}

// Datagram packetization is observable; streams conservatively mark handoff
// before Write because the stack has no per-message stream packetization hook.
func (d *deadlineFlow) markTransmitted(m *deadlineTerminal) {
	if m == nil {
		return
	}
	d.terminalMu.Lock()
	m.transmitted = true
	d.terminalMu.Unlock()
}

// terminalMu serializes submission, close, and all transport/timer outcomes.
// Completed identities are removed immediately; a stale callback retains only
// its own tiny record, never the payload or an unbounded history.
func (d *deadlineFlow) submitted() *deadlineTerminal {
	d.terminalMu.Lock()
	defer d.terminalMu.Unlock()
	m := &deadlineTerminal{}
	d.f.c.dlSubmitted.Add(1)
	if d.terminalClosed {
		m.state = deadlineUnknown
		d.f.c.dlUnknown.Add(1)
		return m
	}
	if d.terminals == nil {
		d.terminals = make(map[*deadlineTerminal]struct{})
	}
	d.terminals[m] = struct{}{}
	return m
}
func (d *deadlineFlow) terminal(m *deadlineTerminal, state uint8) {
	if m == nil {
		if state == deadlineExpired {
			d.f.c.dlExpired.Add(1)
			d.f.c.dlExpiredUnsent.Add(1)
		}
		return
	} // Legacy internal test messages.
	d.terminalMu.Lock()
	defer d.terminalMu.Unlock()
	if m.state != 0 {
		return
	}
	m.state = state
	delete(d.terminals, m)
	switch state {
	case deadlineAcknowledged:
		d.f.c.dlAcknowledged.Add(1)
	case deadlineExpired:
		d.f.c.dlExpired.Add(1)
		if m.transmitted {
			d.f.c.dlUnconfirmed.Add(1)
		} else {
			d.f.c.dlExpiredUnsent.Add(1)
		}
	case deadlineUnknown:
		d.f.c.dlUnknown.Add(1)
	}
}
func (d *deadlineFlow) closeTerminals() {
	d.terminalMu.Lock()
	defer d.terminalMu.Unlock()
	d.terminalClosed = true
	for m := range d.terminals {
		m.state = deadlineUnknown
		d.f.c.dlUnknown.Add(1)
	}
	clear(d.terminals)
}
