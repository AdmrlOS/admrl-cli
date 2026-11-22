package compose

import (
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"
)

// PortNumber is a TCP/UDP port number.
//
// Wire format is a JSON *number* (e.g. 1234). For backwards compatibility with
// the previous schema — which declared this field as a string — a numeric JSON
// string ("1234") is also accepted on input. Output is always a number.
//
// uint16 is deliberate: it makes an out-of-range port unrepresentable rather
// than something we have to remember to validate at every call site. (It was
// briefly int16, which silently wrapped every port above 32767; see WireInt16
// and PortFromStoredInt for the compatibility this still requires.)
//
// This module has no database dependency, so storage (BSON) is not handled
// here: the backend registers a codec that encodes the plain unsigned integer
// and decodes each stored BSON type through PortFromStoredInt,
// PortFromStoredDouble and PortFromStoredString.
type PortNumber uint16

func (p PortNumber) String() string { return strconv.FormatUint(uint64(p), 10) }

// WireInt16 is the port as carried in admrl-core container.Port, whose field
// is int16 and is deployed on devices. The conversion keeps the bit pattern:
// 50051 travels as -15485 exactly as it always has, and devices recover the
// port by reading the field back as uint16. Do not "fix" this into a range
// check; that would change what devices receive.
func (p PortNumber) WireInt16() int16 {
	return int16(p) // #nosec G115 -- bit-preserving reinterpretation for the int16 wire field; see doc comment
}

func (p *PortNumber) set(field string, n int64) error {
	if n < 1 || n > 65535 {
		return fieldErrorf(field, "must be an integer between 1 and 65535, got %d", n)
	}
	*p = PortNumber(n) // #nosec G115 -- n is range-checked to 1..65535 above
	return nil
}

// fromStorage accepts a stored value, including the negative numbers written
// while PortNumber was int16 (port 50051 was persisted as -15485). Those are
// mapped back to the real port instead of failing the whole document decode.
func (p *PortNumber) fromStorage(field string, n int64) error {
	if n >= -32768 && n <= -1 {
		n += 65536
	}
	return p.set(field, n)
}

// storedPortField is the FieldError field name of a stored port.
const storedPortField = "port"

// PortFromStoredInt decodes a stored integer port (BSON int32 or int64),
// including the negative values written while PortNumber was int16.
func PortFromStoredInt(n int64) (PortNumber, error) {
	var p PortNumber
	if err := p.fromStorage(storedPortField, n); err != nil {
		return 0, err
	}
	return p, nil
}

// PortFromStoredDouble decodes a stored floating-point port: whole numbers
// only, negative int16-era values mapped as PortFromStoredInt.
func PortFromStoredDouble(v float64) (PortNumber, error) {
	if v != math.Trunc(v) || v < -32768 || v > 65535 {
		return 0, fieldErrorf(storedPortField, "must be an integer between 1 and 65535, got %v", v)
	}
	return PortFromStoredInt(int64(v))
}

// PortFromStoredString decodes the legacy string form of a stored port
// ("443"). Negative strings are not mapped: they never existed on disk.
func PortFromStoredString(s string) (PortNumber, error) {
	n, err := strconv.ParseUint(strings.TrimSpace(s), 10, 16)
	if err != nil {
		return 0, fmt.Errorf("port: legacy value %q is not numeric", s)
	}
	var p PortNumber
	if err := p.set(storedPortField, int64(n)); err != nil {
		return 0, err
	}
	return p, nil
}

func (p *PortNumber) UnmarshalJSON(b []byte) error {
	const field = "port"
	s := strings.TrimSpace(string(b))
	if s == "" || s == "null" {
		return fieldErrorf(field, "is required")
	}
	if s[0] == '"' { // legacy string form
		var str string
		if err := json.Unmarshal(b, &str); err != nil {
			return fieldErrorf(field, "is not a valid JSON string or number")
		}
		s = strings.TrimSpace(str)
	}
	n, err := strconv.ParseUint(s, 10, 16)
	if err != nil {
		return fieldErrorf(field, "must be an integer between 1 and 65535, got %q", s)
	}
	return p.set(field, int64(n))
}

// MarshalJSON is intentionally omitted: uint16 already marshals as a number.
