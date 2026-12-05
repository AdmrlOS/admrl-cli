// Package consolecontrol is remote control of the device's local console
// (admrl-console) from the dashboard: clicks and keys go into the console's own
// event loop, never into the OS.
//
// Subject: cmd.<deviceID>.console.control (request/reply, CBOR), backend -> device.
// Scope: the backend checks the OpenFGA "shell" relation and the fleet SSH
// switch before every request; the device re-checks its SSH switch, that the
// console is on screen, and that the session and user match the active lease.
package consolecontrol

import "fmt"

// Subject is the request subject for a device.
func Subject(deviceID string) string { return fmt.Sprintf("cmd.%s.console.control", deviceID) }

// Ops.
const (
	OpStart = "start" // take the lease (or renew it for the same session)
	OpInput = "input" // apply Events, reply with a fresh frame
	OpFrame = "frame" // reply with a fresh frame; renews the lease
	OpEnd   = "end"   // release the lease
)

// Event kinds.
const (
	KindKey  = "key"  // one key press (down then up) of Code with Mods
	KindText = "text" // literal text (printable characters), Text
	KindTap  = "tap"  // a click/tap at X,Y (fractions of the frame, 0..1)
)

// Modifier bits for Event.Mods.
const (
	ModShift uint8 = 1 << 0
	ModCtrl  uint8 = 1 << 1
	ModAlt   uint8 = 1 << 2
	ModMeta  uint8 = 1 << 3
)

// Limits.
const (
	MaxEvents     = 64
	MaxTextBytes  = 256
	DefaultWidth  = 1280
	MaxWidth      = 1920
	SessionPrefix = "cc_"
	// LeaseIdle: the device ends a session with no request for this long.
	LeaseIdleSeconds = 60
	// LeaseMax: the device ends any session this long after start.
	LeaseMaxSeconds = 3600
)

// Event is one remote input. Code uses W3C KeyboardEvent.code names
// ("KeyA", "Digit1", "Enter", "Escape", "Tab", "Backspace", "Delete",
// "ArrowUp", "ArrowDown", "ArrowLeft", "ArrowRight", "Home", "End",
// "PageUp", "PageDown", "Space", "F1".."F12", "Minus", "Equal",
// "BracketLeft", "BracketRight", "Backslash", "Semicolon", "Quote",
// "Comma", "Period", "Slash", "Backquote", "Insert"). Unknown codes are
// ignored by the device.
type Event struct {
	Kind string  `cbor:"1,keyasint" json:"kind"`
	Code string  `cbor:"2,keyasint,omitempty" json:"code,omitempty"`
	Mods uint8   `cbor:"3,keyasint,omitempty" json:"mods,omitempty"`
	Text string  `cbor:"4,keyasint,omitempty" json:"text,omitempty"`
	X    float64 `cbor:"5,keyasint,omitempty" json:"x,omitempty"`
	Y    float64 `cbor:"6,keyasint,omitempty" json:"y,omitempty"`
}

// Request is the backend's request.
type Request struct {
	Op        string  `cbor:"1,keyasint"`
	SessionID string  `cbor:"2,keyasint"`
	UserID    string  `cbor:"3,keyasint"`           // lease owner; must match on every op
	UserLabel string  `cbor:"4,keyasint,omitempty"` // shown on the device notice (start)
	Events    []Event `cbor:"5,keyasint,omitempty"`
	MaxWidth  uint32  `cbor:"6,keyasint,omitempty"` // 0 = DefaultWidth; clamp to MaxWidth
	NoFrame   bool    `cbor:"7,keyasint,omitempty"` // end, or input without a frame
}

// Reply statuses.
const (
	StatusOK      = "ok"
	StatusRefused = "refused"
	StatusError   = "error"
)

// Refusal reasons (Reply.Reason when Status == refused).
const (
	ReasonSSHDisabled = "ssh_disabled"          // device's SSH switch is off
	ReasonNotOnScreen = "console_not_on_screen" // a workload owns the display
	ReasonNoConsole   = "console_unavailable"   // no console UI attached / headless
	ReasonUnsupported = "console_unsupported"   // attached console lacks remote input
	ReasonBusy        = "console_busy"          // another user's session holds the lease
	ReasonExpired     = "session_expired"       // unknown/ended/expired session for input/frame
	ReasonBadRequest  = "bad_request"           // op/limits/session id invalid
)

// Reply is the device's answer.
type Reply struct {
	Status      string `cbor:"1,keyasint"`
	Reason      string `cbor:"2,keyasint,omitempty"`
	Message     string `cbor:"3,keyasint,omitempty"`
	Screen      string `cbor:"4,keyasint,omitempty"` // console screen name after the op
	Frame       []byte `cbor:"5,keyasint,omitempty"` // PNG
	Width       uint32 `cbor:"6,keyasint,omitempty"`
	Height      uint32 `cbor:"7,keyasint,omitempty"`
	HolderLabel string `cbor:"8,keyasint,omitempty"`  // with ReasonBusy
	Applied     uint32 `cbor:"9,keyasint,omitempty"`  // events applied (input)
	Dropped     uint32 `cbor:"10,keyasint,omitempty"` // events refused (shell screen, unknown code)
}
