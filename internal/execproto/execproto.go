// Package execproto is the frame codec of the workload exec stream
// (contract: workload-exec, "Stream framing"). Frames travel inside the
// EdgeWire stream in both directions:
//
//	type u8 | length u32 big-endian | payload[length]
package execproto

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
)

// Frame types.
const (
	TypeStart   byte = 0x01 // c->d JSON StartRequest, first frame, once
	TypeStarted byte = 0x02 // d->c JSON Started
	TypeStdin   byte = 0x03 // c->d raw; empty = stdin EOF
	TypeStdout  byte = 0x04 // d->c raw
	TypeStderr  byte = 0x05 // d->c raw (non-tty only)
	TypeResize  byte = 0x06 // c->d rows u16 BE, cols u16 BE
	TypeSignal  byte = 0x07 // c->d one signal number
	TypeExit    byte = 0x08 // d->c JSON Exit
	TypeError   byte = 0x09 // d->c JSON Error
)

// MaxPayload is the largest frame payload; more is a protocol error.
const MaxPayload = 65536

// Version is the protocol version carried in START and STARTED.
const Version = 1

// Signals the device accepts (others are ignored).
const (
	SigHUP  byte = 1
	SigINT  byte = 2
	SigQUIT byte = 3
	SigKILL byte = 9
	SigTERM byte = 15
)

// ERROR codes.
const (
	CodeNoWorkload         = "no_workload"
	CodeWorkloadTransition = "workload_transition"
	CodeNoShell            = "no_shell"
	CodeDisabled           = "disabled"
	CodeBusy               = "busy"
	CodeBadRequest         = "bad_request"
	CodeExecFailed         = "exec_failed"
	CodeTimeout            = "timeout"
	CodeServiceRequired    = "service_required" // the set has several services and START named none
	CodeUnknownService     = "unknown_service"  // START named a service the set does not have
)

// Limits on StartRequest.Env.
const (
	MaxEnv      = 32
	MaxEnvEntry = 4096
)

var (
	// ErrFrameTooLarge is returned for a payload over MaxPayload.
	ErrFrameTooLarge = errors.New("exec frame exceeds the maximum payload")
	// ErrUnknownType is returned for a frame type outside the table.
	ErrUnknownType = errors.New("unknown exec frame type")

	envKey       = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	workloadID   = regexp.MustCompile(`^wx_[0-9a-f]{20}$`)
	debugID      = regexp.MustCompile(`^wd_[0-9a-f]{20}$`)
	serviceName  = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
	validTypeSet = map[byte]bool{1: true, 2: true, 3: true, 4: true, 5: true, 6: true, 7: true, 8: true, 9: true}
)

// ValidSessionID reports whether id has the workload (wx_) or debug (wd_)
// form; the device rejects anything else.
func ValidSessionID(id string) bool { return workloadID.MatchString(id) || debugID.MatchString(id) }

// ValidServiceName reports whether name has the form of a service name in a
// multi-service set.
func ValidServiceName(name string) bool { return serviceName.MatchString(name) }

// IsDebugID reports whether id is a debug (wd_) session ID.
func IsDebugID(id string) bool { return debugID.MatchString(id) }

// Frame is one decoded frame.
type Frame struct {
	Type    byte
	Payload []byte
}

// Encode returns the wire form of a frame.
func Encode(typ byte, payload []byte) ([]byte, error) {
	if len(payload) > MaxPayload {
		return nil, ErrFrameTooLarge
	}
	if !validTypeSet[typ] {
		return nil, fmt.Errorf("%w: 0x%02x", ErrUnknownType, typ)
	}
	b := make([]byte, 5+len(payload))
	b[0] = typ
	binary.BigEndian.PutUint32(b[1:5], uint32(len(payload))) // #nosec G115 -- bounded by MaxPayload
	copy(b[5:], payload)
	return b, nil
}

// Write encodes and writes one frame with a single Write call, so
// concurrent writers serialised by the caller never interleave.
func Write(w io.Writer, typ byte, payload []byte) error {
	b, err := Encode(typ, payload)
	if err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

// Read reads one frame. A clean end of stream before a header is io.EOF;
// one inside a frame is io.ErrUnexpectedEOF.
func Read(r io.Reader) (Frame, error) {
	var h [5]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return Frame{}, err
	}
	if !validTypeSet[h[0]] {
		return Frame{}, fmt.Errorf("%w: 0x%02x", ErrUnknownType, h[0])
	}
	n := binary.BigEndian.Uint32(h[1:5])
	if n > MaxPayload {
		return Frame{}, fmt.Errorf("%w (%d bytes)", ErrFrameTooLarge, n)
	}
	p := make([]byte, n)
	if _, err := io.ReadFull(r, p); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return Frame{}, err
	}
	return Frame{Type: h[0], Payload: p}, nil
}

// StartRequest is the START payload.
type StartRequest struct {
	V    int      `json:"v"`
	Cmd  []string `json:"cmd"`
	TTY  bool     `json:"tty"`
	Rows int      `json:"rows,omitempty"`
	Cols int      `json:"cols,omitempty"`
	Term string   `json:"term,omitempty"`
	Env  []string `json:"env,omitempty"`
	// Service picks the service of a multi-service set; empty for a
	// single-service workload (the device answers service_required when the
	// set has several).
	Service string `json:"service,omitempty"`
}

// Validate checks the limits the device enforces.
func (s *StartRequest) Validate() error {
	if s.Service != "" && !serviceName.MatchString(s.Service) {
		return fmt.Errorf("invalid service name %.40q", s.Service)
	}
	if len(s.Env) > MaxEnv {
		return fmt.Errorf("at most %d environment entries are allowed", MaxEnv)
	}
	for _, kv := range s.Env {
		if len(kv) > MaxEnvEntry {
			return fmt.Errorf("environment entry is longer than %d bytes", MaxEnvEntry)
		}
		k, _, ok := cutEnv(kv)
		if !ok || !envKey.MatchString(k) {
			return fmt.Errorf("invalid environment entry (want KEY=VALUE): %.40q", kv)
		}
	}
	return nil
}

func cutEnv(kv string) (k, v string, ok bool) {
	for i := 0; i < len(kv); i++ {
		if kv[i] == '=' {
			return kv[:i], kv[i+1:], true
		}
	}
	return "", "", false
}

// Started is the STARTED payload.
type Started struct {
	V         int    `json:"v"`
	Container string `json:"container"`
	Shell     string `json:"shell"`
	TTY       bool   `json:"tty"`
	Debug     bool   `json:"debug"`
}

// Exit is the EXIT payload.
type Exit struct {
	Code   int `json:"code"`
	Signal int `json:"signal"`
}

// Error is the ERROR payload.
type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *Error) Error() string {
	if e.Message == "" {
		return e.Code
	}
	return e.Message
}

// WriteStart sends the START frame (Version is filled in).
func WriteStart(w io.Writer, s StartRequest) error {
	s.V = Version
	if s.Cmd == nil {
		s.Cmd = []string{}
	}
	if err := s.Validate(); err != nil {
		return err
	}
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return Write(w, TypeStart, b)
}

// ResizePayload encodes rows and cols (clamped to u16).
func ResizePayload(rows, cols int) []byte {
	clamp := func(v int) uint16 {
		if v < 0 {
			return 0
		}
		if v > 0xffff {
			return 0xffff
		}
		return uint16(v) // #nosec G115 -- clamped above
	}
	b := make([]byte, 4)
	binary.BigEndian.PutUint16(b[0:2], clamp(rows))
	binary.BigEndian.PutUint16(b[2:4], clamp(cols))
	return b
}

// ParseResize decodes a RESIZE payload.
func ParseResize(p []byte) (rows, cols int, err error) {
	if len(p) != 4 {
		return 0, 0, fmt.Errorf("resize payload is %d bytes, want 4", len(p))
	}
	return int(binary.BigEndian.Uint16(p[0:2])), int(binary.BigEndian.Uint16(p[2:4])), nil
}
