package compose

import (
	"fmt"
	"math"
	"strconv"
	"strings"
)

// Per-service memory limit bounds. The upper bound is a sanity cap only; the
// real ceiling is the device's host-sized set limit (ValidateMemoryCeiling).
const (
	MinServiceMemoryBytes int64 = 4 << 20
	MaxServiceMemoryBytes int64 = 1 << 40
)

var memorySuffixes = []struct {
	suffix string
	mult   int64
}{
	{"Ki", 1 << 10}, {"Mi", 1 << 20}, {"Gi", 1 << 30}, {"Ti", 1 << 40},
	{"K", 1000}, {"M", 1000 * 1000}, {"G", 1000 * 1000 * 1000}, {"T", 1000 * 1000 * 1000 * 1000},
}

// ParseMemory parses a memory quantity: plain bytes ("536870912"), a decimal
// suffix (K, M, G, T) or a binary one (Ki, Mi, Gi, Ti). Compose-style
// lower-case byte units (512m, 1g, 512mb) are accepted too.
func ParseMemory(s string) (int64, error) {
	v := strings.TrimSpace(s)
	if v == "" {
		return 0, fmt.Errorf("is empty")
	}
	mult := int64(1)
	lower := strings.ToLower(v)
	switch {
	case strings.HasSuffix(lower, "b") && len(lower) > 1 && strings.ContainsAny(lower[len(lower)-2:len(lower)-1], "kmgt"):
		// 512mb, 1gb (compose)
		mult = composeUnit(lower[len(lower)-2])
		v = v[:len(v)-2]
	default:
		matched := false
		for _, m := range memorySuffixes {
			if strings.HasSuffix(v, m.suffix) {
				mult, v, matched = m.mult, strings.TrimSuffix(v, m.suffix), true
				break
			}
		}
		if !matched && len(lower) > 1 && strings.ContainsAny(lower[len(lower)-1:], "kmgt") {
			mult = composeUnit(lower[len(lower)-1])
			v = v[:len(v)-1]
		}
	}
	n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("%q is not a memory quantity such as 512Mi or 1G", s)
	}
	if n > math.MaxInt64/mult {
		return 0, fmt.Errorf("%q overflows", s)
	}
	return n * mult, nil
}

// composeUnit maps compose's binary single-letter units (b, k, m, g, t).
func composeUnit(c byte) int64 {
	switch c {
	case 'k':
		return 1 << 10
	case 'm':
		return 1 << 20
	case 'g':
		return 1 << 30
	case 't':
		return 1 << 40
	}
	return 1
}
