//go:build windows

package ui

import (
	"io"

	"golang.org/x/sys/windows"
)

// enableVirtualTerminal turns on ANSI processing for the console behind w;
// without it the escape codes print literally, so a failure means no colour.
func enableVirtualTerminal(w io.Writer) bool {
	f, ok := w.(interface{ Fd() uintptr })
	if !ok {
		return false
	}
	h := windows.Handle(f.Fd())
	var mode uint32
	if windows.GetConsoleMode(h, &mode) != nil {
		return false
	}
	if mode&windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING != 0 {
		return true
	}
	return windows.SetConsoleMode(h, mode|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING) == nil
}
