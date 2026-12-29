package desired

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Header pin functions (SystemSpec.Header). The operating system image names
// the functions a board offers and the pins each uses (state.System
// HeaderFunctions); this file holds the grammar and the one conflict rule.
const (
	// HeaderDefault asks for what the board does without a setting.
	HeaderDefault = "default"
	// HeaderNone turns every function off, so all pins are plain GPIO.
	HeaderNone = "none"
	// MaxHeaderFunctions bounds the names in one setting.
	MaxHeaderFunctions = 16
)

// HeaderFunction is one function a board can turn on, and the GPIO numbers it
// takes. Two functions that share a pin cannot be on together.
type HeaderFunction struct {
	Name string `json:"name" cbor:"1,keyasint,omitempty"`
	Pins []int  `json:"pins" cbor:"2,keyasint,omitempty"`
}

var headerNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// ValidHeaderName reports whether s can name a function.
func ValidHeaderName(s string) bool {
	return headerNameRe.MatchString(s) && s != HeaderDefault && s != HeaderNone
}

// ParseHeader splits a setting into its function names, sorted. "", "default"
// and "none" have none. Whether the board offers them is CheckHeader's part.
func ParseHeader(s string) ([]string, error) {
	switch s {
	case "", HeaderDefault, HeaderNone:
		return nil, nil
	}
	names := strings.Split(s, ",")
	if len(names) > MaxHeaderFunctions {
		return nil, fmt.Errorf("at most %d header functions", MaxHeaderFunctions)
	}
	for _, n := range names {
		if !ValidHeaderName(n) {
			return nil, errors.New(`header must be "default", "none" or function names joined by commas, such as "spi0,pwm0"`)
		}
	}
	slices.Sort(names)
	if len(slices.Compact(slices.Clone(names))) != len(names) {
		return nil, errors.New("header names a function twice")
	}
	return names, nil
}

// FormatHeader is the canonical setting for names: sorted, "none" for no names.
func FormatHeader(names []string) string {
	if len(names) == 0 {
		return HeaderNone
	}
	return strings.Join(slices.Sorted(slices.Values(names)), ",")
}

// CheckHeader reports a name that is not in offered, or two that share a pin.
func CheckHeader(names []string, offered []HeaderFunction) error {
	usedBy := map[int]string{}
	for _, n := range names {
		i := slices.IndexFunc(offered, func(f HeaderFunction) bool { return f.Name == n })
		if i < 0 {
			return fmt.Errorf("this board has no header function %q", n)
		}
		for _, p := range offered[i].Pins {
			if other, taken := usedBy[p]; taken && other != n {
				return fmt.Errorf("header functions %q and %q both use GPIO%d", other, n, p)
			}
			usedBy[p] = n
		}
	}
	return nil
}
