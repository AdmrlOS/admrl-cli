//go:build unix && !linux

package boardsdk

import "syscall"

// applyRlimits on non-Linux development hosts sets only the CPU and file size
// limits (macOS refuses RLIMIT_AS); the tools run on Linux only.
func applyRlimits(cpu, _, fsize, _ uint64) error {
	if err := setRlimit(syscall.RLIMIT_CPU, cpu); err != nil {
		return err
	}
	return setRlimit(syscall.RLIMIT_FSIZE, fsize)
}
