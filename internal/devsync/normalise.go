package devsync

import (
	"fmt"
	"path"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Hangul composition constants (Unicode 3.12).
const (
	hangulSBase  = 0xAC00
	hangulLBase  = 0x1100
	hangulVBase  = 0x1161
	hangulTBase  = 0x11A7
	hangulLCount = 19
	hangulVCount = 21
	hangulTCount = 28
	hangulNCount = hangulVCount * hangulTCount
	hangulSCount = hangulLCount * hangulNCount
)

// NFC composes s into Unicode normalisation form C for the scripts that
// matter on a developer laptop: Latin, Greek, Cyrillic, kana (including the
// voiced marks) and Hangul. The composition table is generated from
// golang.org/x/text; other scripts pass through unchanged, so a name in an
// exotic script that arrives decomposed is sent as it is. Input is expected
// in canonical order, which is what macOS produces.
func NFC(s string) string {
	if isASCII(s) {
		return s
	}
	rs := []rune(s)
	out := make([]rune, 0, len(rs))
	for _, r := range rs {
		if n := len(out); n > 0 {
			if c, ok := compose(out[n-1], r); ok {
				out[n-1] = c
				continue
			}
		}
		out = append(out, r)
	}
	return string(out)
}

// SupportedNames is the user-facing statement of what NFC covers.
const SupportedNames = "names are normalised to Unicode NFC for Latin, Greek, Cyrillic, kana and Hangul; " +
	"a name that still holds a combining mark or conjoining jamo after composition, or a character with a " +
	"canonical singleton decomposition (Angstrom and Ohm signs, CJK compatibility ideographs), is refused"

// nfcProblem reports why an element, after NFC, cannot be sent without
// guessing at a normalisation this client does not implement. "" means fine.
func nfcProblem(elem string) string {
	if isASCII(elem) {
		return ""
	}
	for _, r := range elem {
		switch {
		case unicode.Is(unicode.M, r):
			return fmt.Sprintf("combining mark U+%04X is not part of a supported composition (%s)", r, SupportedNames)
		case r >= 0x1100 && r <= 0x11FF, r >= 0xA960 && r <= 0xA97F, r >= 0xD7B0 && r <= 0xD7FF:
			return fmt.Sprintf("Hangul jamo U+%04X does not compose into a syllable (%s)", r, SupportedNames)
		case nfcSingleton(r):
			return fmt.Sprintf("U+%04X has a canonical decomposition this client does not apply (%s)", r, SupportedNames)
		}
	}
	return ""
}

// nfcSingleton reports runes whose NFC form is a different single rune.
func nfcSingleton(r rune) bool {
	switch {
	case r == 0x2126, r == 0x212A, r == 0x212B, r == 0x2329, r == 0x232A, r == 0x037E, r == 0x0387, r == 0x1FEF, r == 0x1FFD, r == 0x2000, r == 0x2001, r == 0x0374:
		return true
	case r >= 0xF900 && r <= 0xFAFF, r >= 0x2F800 && r <= 0x2FA1F:
		return true
	case r >= 0x1F71 && r <= 0x1F7D && r%2 == 1, r == 0x1FBB, r == 0x1FC9, r == 0x1FCB, r == 0x1FD3, r == 0x1FDB, r == 0x1FE3, r == 0x1FEB, r == 0x1FEE, r == 0x1FEF, r == 0x1FF9, r == 0x1FFB:
		return true
	}
	return false
}

func compose(a, b rune) (rune, bool) {
	if a >= hangulLBase && a < hangulLBase+hangulLCount && b >= hangulVBase && b < hangulVBase+hangulVCount {
		return hangulSBase + ((a-hangulLBase)*hangulVCount+(b-hangulVBase))*hangulTCount, true
	}
	if a >= hangulSBase && a < hangulSBase+hangulSCount && (a-hangulSBase)%hangulTCount == 0 && b > hangulTBase && b < hangulTBase+hangulTCount {
		return a + (b - hangulTBase), true
	}
	c, ok := composePairs[[2]rune{a, b}]
	return c, ok
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// foldKey maps a path to a key equal for paths that are equal under Unicode
// simple case folding.
func foldKey(s string) string {
	return strings.Map(func(r rune) rune {
		m := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if f < m {
				m = f
			}
		}
		return m
	}, s)
}

var reservedNames = map[string]bool{"CON": true, "PRN": true, "AUX": true, "NUL": true, "CONIN$": true, "CONOUT$": true}

// IsReservedName reports whether a path element is a Windows reserved device
// name (CON, NUL, COM1..COM9, LPT1..LPT9, ...), with or without an
// extension. They are refused on every OS so a tree always round-trips to a
// Windows checkout.
func IsReservedName(elem string) bool {
	stem := elem
	if i := strings.IndexByte(stem, '.'); i >= 0 {
		stem = stem[:i]
	}
	stem = strings.ToUpper(strings.TrimRight(stem, " "))
	if reservedNames[stem] {
		return true
	}
	if len(stem) == 4 && (strings.HasPrefix(stem, "COM") || strings.HasPrefix(stem, "LPT")) && stem[3] >= '1' && stem[3] <= '9' {
		return true
	}
	// COM and LPT with superscript digits 1-3.
	if r := []rune(stem); len(r) == 4 && (string(r[:3]) == "COM" || string(r[:3]) == "LPT") && (r[3] == '¹' || r[3] == '²' || r[3] == '³') {
		return true
	}
	return false
}

// MaxElementBytes is the longest path element accepted.
const MaxElementBytes = 255

// CheckElement returns the reason a path element cannot be synced, or "".
func CheckElement(elem string) string {
	switch {
	case len(elem) > MaxElementBytes:
		return fmt.Sprintf("name longer than %d bytes", MaxElementBytes)
	case IsReservedName(elem):
		return "Windows reserved device name"
	case !utf8.ValidString(elem):
		return "name is not valid UTF-8"
	case strings.ContainsRune(elem, 0):
		return "name contains NUL"
	}
	return ""
}

// symlinkTarget validates a link found at dir (slash separated, root
// relative). Only relative targets that stay inside the root are carried.
func symlinkTarget(dir, target string) (string, bool) {
	t := strings.ReplaceAll(target, `\`, "/")
	if t == "" || strings.HasPrefix(t, "/") || (len(t) >= 2 && t[1] == ':') {
		return "", false
	}
	joined := path.Join(dir, t)
	if joined == ".." || strings.HasPrefix(joined, "../") {
		return "", false
	}
	return NFC(t), true
}
