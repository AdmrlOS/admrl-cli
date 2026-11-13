package session

import (
	"fmt"
	"sync"
)

// State is a step of the session state machine (spec/wire.md section 4).
type State uint8

const (
	StateIdle State = iota
	StateOpening
	StateICE
	StateHandshake
	StateAuth
	StateEstablished
	StateRecovering
	StateClosing
	StateClosed
)

var stateNames = [...]string{"IDLE", "OPENING", "ICE", "HANDSHAKE", "AUTH", "ESTABLISHED", "RECOVERING", "CLOSING", "CLOSED"}

func (s State) String() string {
	if int(s) < len(stateNames) {
		return stateNames[s]
	}
	return fmt.Sprintf("STATE_%d", uint8(s))
}

// transitions lists the legal moves. Beyond the happy path of section 4, a
// failure before ESTABLISHED (no grant, ICE failed, handshake or Auth
// timeout) goes straight to CLOSED; CLOSING is only reached from a session
// that was established.
var transitions = map[State][]State{
	StateIdle:        {StateOpening, StateClosed},
	StateOpening:     {StateICE, StateClosed},
	StateICE:         {StateHandshake, StateClosed},
	StateHandshake:   {StateAuth, StateClosed},
	StateAuth:        {StateEstablished, StateClosed},
	StateEstablished: {StateRecovering, StateClosing},
	StateRecovering:  {StateEstablished, StateClosing},
	StateClosing:     {StateClosed},
}

// Machine is a session state machine. Move enforces transitions; observers
// get every accepted change.
type Machine struct {
	mu      sync.Mutex
	st      State
	observe func(from, to State)
}

// NewMachine returns a machine in IDLE. observe, if set, is called (under no
// lock ordering guarantees beyond being sequential) for each accepted change.
func NewMachine(observe func(from, to State)) *Machine { return &Machine{observe: observe} }

// State returns the current state.
func (m *Machine) State() State {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.st
}

// Move performs a legal transition and rejects any other. Moving to the
// current state is a no-op for CLOSING and CLOSED (closes race).
func (m *Machine) Move(to State) error {
	m.mu.Lock()
	from := m.st
	if from == to && (to == StateClosing || to == StateClosed) {
		m.mu.Unlock()
		return nil
	}
	for _, ok := range transitions[from] {
		if ok == to {
			m.st = to
			obs := m.observe
			if obs != nil {
				obs(from, to)
			}
			m.mu.Unlock()
			return nil
		}
	}
	m.mu.Unlock()
	return fmt.Errorf("session: illegal transition %v -> %v", from, to)
}

// Close moves to CLOSED through CLOSING when the session had been
// established, directly otherwise.
func (m *Machine) Close() {
	if m.State() == StateEstablished || m.State() == StateRecovering {
		_ = m.Move(StateClosing)
	}
	_ = m.Move(StateClosed)
}
