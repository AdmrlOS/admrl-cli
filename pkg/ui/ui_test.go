package ui

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

type fakeFile struct{ bytes.Buffer }

func (*fakeFile) Fd() uintptr { return 1 }

func withTTY(t *testing.T, tty bool) {
	t.Helper()
	oldTTY, oldVT := isTerminal, enableVT
	isTerminal = func(io.Writer) bool { return tty }
	enableVT = func(io.Writer) bool { return true }
	t.Cleanup(func() { isTerminal, enableVT = oldTTY, oldVT })
}

func TestEnabledMatrix(t *testing.T) {
	cases := []struct {
		name  string
		tty   bool
		mode  Mode
		env   map[string]string
		model bool
	}{
		{"tty, nothing set", true, Auto, nil, true},
		{"pipe, nothing set", false, Auto, nil, false},
		{"tty, NO_COLOR", true, Auto, map[string]string{"NO_COLOR": "1"}, false},
		{"tty, NO_COLOR empty is unset", true, Auto, map[string]string{"NO_COLOR": ""}, true},
		{"tty, TERM=dumb", true, Auto, map[string]string{"TERM": "dumb"}, false},
		{"pipe, CLICOLOR_FORCE=1", false, Auto, map[string]string{"CLICOLOR_FORCE": "1"}, true},
		{"pipe, CLICOLOR_FORCE=0", false, Auto, map[string]string{"CLICOLOR_FORCE": "0"}, false},
		{"tty, NO_COLOR beats CLICOLOR_FORCE", true, Auto, map[string]string{"NO_COLOR": "1", "CLICOLOR_FORCE": "1"}, false},
		{"pipe, --color always", false, Always, nil, true},
		{"pipe, --color always beats NO_COLOR", false, Always, map[string]string{"NO_COLOR": "1"}, true},
		{"tty, --color always on dumb", true, Always, map[string]string{"TERM": "dumb"}, true},
		{"tty, --color never", true, Never, nil, false},
		{"pipe, --color never beats CLICOLOR_FORCE", false, Never, map[string]string{"CLICOLOR_FORCE": "1"}, false},
		{"tty, explicit auto", true, "", nil, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			withTTY(t, c.tty)
			t.Setenv("NO_COLOR", "")
			t.Setenv("CLICOLOR_FORCE", "")
			t.Setenv("TERM", "xterm-256color")
			for k, v := range c.env {
				t.Setenv(k, v)
			}
			if got := Enabled(&fakeFile{}, c.mode); got != c.model {
				t.Errorf("Enabled = %v, want %v", got, c.model)
			}
		})
	}
}

func TestEnabledIsPerStream(t *testing.T) {
	oldTTY, oldVT := isTerminal, enableVT
	t.Cleanup(func() { isTerminal, enableVT = oldTTY, oldVT })
	stdout, stderr := &fakeFile{}, &bytes.Buffer{}
	isTerminal = func(w io.Writer) bool { return w == io.Writer(stdout) }
	enableVT = func(io.Writer) bool { return true }
	t.Setenv("NO_COLOR", "")
	t.Setenv("CLICOLOR_FORCE", "")
	t.Setenv("TERM", "xterm")
	if !Enabled(stdout, Auto) || Enabled(stderr, Auto) {
		t.Error("colour must follow each stream: stdout is a terminal, stderr is a pipe")
	}
}

func TestWindowsFallback(t *testing.T) {
	oldTTY, oldVT := isTerminal, enableVT
	t.Cleanup(func() { isTerminal, enableVT = oldTTY, oldVT })
	isTerminal = func(io.Writer) bool { return true }
	enableVT = func(io.Writer) bool { return false } // virtual terminal processing refused
	t.Setenv("NO_COLOR", "")
	t.Setenv("CLICOLOR_FORCE", "")
	t.Setenv("TERM", "xterm")
	if Enabled(&fakeFile{}, Auto) {
		t.Error("colour stayed on although virtual terminal processing failed")
	}
}

func TestParseMode(t *testing.T) {
	for in, want := range map[string]Mode{"": Auto, "auto": Auto, "ALWAYS": Always, "never": Never} {
		if got, err := ParseMode(in); err != nil || got != want {
			t.Errorf("ParseMode(%q) = %q, %v", in, got, err)
		}
	}
	if _, err := ParseMode("rainbow"); err == nil || !strings.Contains(err.Error(), "rainbow") {
		t.Errorf("bad mode accepted: %v", err)
	}
}

func TestStyle(t *testing.T) {
	off, on := Style{}, Style{On: true}
	if off.Red("x") != "x" || off.Bold("x") != "x" || off.Status("failed") != "failed" {
		t.Error("off style must not touch the text")
	}
	if on.Red("") != "" {
		t.Error("empty text must stay empty")
	}
	if on.Bold("a") != "\x1b[1ma\x1b[0m" || on.Dim("a") != "\x1b[2ma\x1b[0m" || on.Green("a") != "\x1b[32ma\x1b[0m" || on.Yellow("a") != "\x1b[33ma\x1b[0m" {
		t.Error("escape sequences changed")
	}
	for word, want := range map[string]string{
		"online": "\x1b[32m", "Healthy": "\x1b[32m", "succeeded": "\x1b[32m",
		"pending": "\x1b[33m", "degraded": "\x1b[33m", "paused": "\x1b[33m", "progressing": "\x1b[33m",
		"failed": "\x1b[31m", "offline": "\x1b[31m", "error": "\x1b[31m",
	} {
		if got := on.Status(word); !strings.HasPrefix(got, want) || !strings.HasSuffix(got, reset) {
			t.Errorf("Status(%q) = %q", word, got)
		}
	}
	if on.Status("whatever") != "whatever" {
		t.Error("unknown words stay plain")
	}
}

func TestTableAlignsOnPlainText(t *testing.T) {
	rows := [][]string{{"NAME", "STATUS", "FLEET"}, {"a", "online", "x"}, {"longer-name", "failed", "-"}}
	var plain, coloured bytes.Buffer
	if err := Table(&plain, 3, rows, nil); err != nil {
		t.Fatal(err)
	}
	st := Style{On: true}
	if err := Table(&coloured, 3, rows, func(_, col int, cell string) string {
		if col == 1 {
			return st.Status(cell)
		}
		return cell
	}); err != nil {
		t.Fatal(err)
	}
	want := "NAME          STATUS   FLEET\na             online   x\nlonger-name   failed   -\n"
	if plain.String() != want {
		t.Errorf("plain table:\n%q\nwant\n%q", plain.String(), want)
	}
	strip := strings.NewReplacer("\x1b[32m", "", "\x1b[31m", "", reset, "")
	if strip.Replace(coloured.String()) != want || !strings.Contains(coloured.String(), "\x1b[32monline") {
		t.Errorf("coloured table loses alignment or colour: %q", coloured.String())
	}
}
