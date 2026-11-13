//go:build unix

package stdio

import (
	"os/exec"
	"syscall"
)

// ownGroup puts the child in its own process group so a kill reaches the
// grandchildren it spawned. Without it a shell target that forks keeps the
// stdout pipe open after the shell dies and the stream never ends.
func ownGroup(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
}

// killGroup kills the child's whole process group; no-op once it is gone.
func killGroup(cmd *exec.Cmd) {
	if cmd.Process == nil {
		return
	}
	if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != nil {
		_ = cmd.Process.Kill()
	}
}
