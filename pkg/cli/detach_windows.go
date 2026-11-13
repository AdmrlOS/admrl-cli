//go:build windows

package cli

import (
	"os/exec"
	"syscall"
)

// detach runs the daemon without a console, in its own process group.
func detach(c *exec.Cmd) {
	const detachedProcess, newProcessGroup = 0x00000008, 0x00000200
	c.SysProcAttr = &syscall.SysProcAttr{CreationFlags: detachedProcess | newProcessGroup, HideWindow: true}
}
