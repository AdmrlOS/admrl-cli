// Package ui decides whether output gets colour and renders the few styles
// and the table layout the CLI uses. Colour is decided per stream.
package ui

import (
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	"golang.org/x/term"
)

// Mode is the value of --color.
type Mode string

const (
	Auto   Mode = "auto"
	Always Mode = "always"
	Never  Mode = "never"
)

// ParseMode accepts auto, always and never.
func ParseMode(s string) (Mode, error) {
	switch m := Mode(strings.ToLower(s)); m {
	case "", Auto:
		return Auto, nil
	case Always, Never:
		return m, nil
	}
	return Auto, fmt.Errorf("invalid --color %q (want auto, always or never)", s)
}

// isTerminal and enableVT are replaced by tests; enableVT is a no-op
// except on Windows.
var (
	isTerminal = func(w io.Writer) bool {
		f, ok := w.(interface{ Fd() uintptr })
		return ok && term.IsTerminal(int(f.Fd())) // #nosec G115 -- file descriptors fit in int
	}
	enableVT = enableVirtualTerminal
)

// Enabled reports whether w should receive colour. --color never and
// --color always win over the environment; otherwise NO_COLOR turns it off,
// CLICOLOR_FORCE turns it on, and a terminal that is not TERM=dumb gets it.
func Enabled(w io.Writer, mode Mode) bool {
	switch mode {
	case Never:
		return false
	case Always:
		return true
	}
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	if f := os.Getenv("CLICOLOR_FORCE"); f != "" && f != "0" {
		return true
	}
	if os.Getenv("TERM") == "dumb" || !isTerminal(w) {
		return false
	}
	return enableVT(w)
}

// Style paints text when On.
type Style struct{ On bool }

// For returns the style for w.
func For(w io.Writer, mode Mode) Style { return Style{On: Enabled(w, mode)} }

const reset = "\x1b[0m"

func (s Style) wrap(code, t string) string {
	if !s.On || t == "" {
		return t
	}
	return code + t + reset
}

func (s Style) Bold(t string) string   { return s.wrap("\x1b[1m", t) }
func (s Style) Dim(t string) string    { return s.wrap("\x1b[2m", t) }
func (s Style) Red(t string) string    { return s.wrap("\x1b[31m", t) }
func (s Style) Green(t string) string  { return s.wrap("\x1b[32m", t) }
func (s Style) Yellow(t string) string { return s.wrap("\x1b[33m", t) }

// Status colours a status word: healthy words green, in-flight or
// attention words yellow, failures red. Unknown words stay plain.
func (s Style) Status(word string) string {
	switch strings.ToLower(strings.TrimSpace(word)) {
	case "healthy", "ready", "online", "succeeded", "success", "completed", "converged", "done", "running", "active", "true", "ok", "compliant":
		return s.Green(word)
	case "pending", "progressing", "degraded", "paused", "updating", "in_progress", "rolling_back", "draining", "warning", "stuck", "drifted":
		return s.Yellow(word)
	case "failed", "offline", "error", "unhealthy", "unreachable", "cancelled", "canceled", "rolled_back", "false", "critical":
		return s.Red(word)
	}
	return word
}

// Table writes rows as left-aligned columns separated by gap spaces. Widths
// come from the plain cell text, so a style func (called for rows after the
// header, with the row and column index) never disturbs the alignment. The
// last column is not padded.
func Table(w io.Writer, gap int, rows [][]string, style func(row, col int, cell string) string) error {
	var width []int
	for _, r := range rows {
		for i, c := range r {
			if i == len(width) {
				width = append(width, 0)
			}
			width[i] = max(width[i], utf8.RuneCountInString(c))
		}
	}
	for ri, r := range rows {
		var b strings.Builder
		for i, c := range r {
			out := c
			if style != nil && ri > 0 {
				out = style(ri, i, c)
			}
			b.WriteString(out)
			if i < len(r)-1 {
				b.WriteString(strings.Repeat(" ", width[i]-utf8.RuneCountInString(c)+gap))
			}
		}
		b.WriteByte('\n')
		if _, err := io.WriteString(w, b.String()); err != nil {
			return err
		}
	}
	return nil
}
