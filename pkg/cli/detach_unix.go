//go:build unix

package cli

import (
	"os/exec"
	"syscall"
)

// detach puts the daemon in its own session so closing the terminal does not
// signal it.
func detach(c *exec.Cmd) { c.SysProcAttr = &syscall.SysProcAttr{Setsid: true} }
