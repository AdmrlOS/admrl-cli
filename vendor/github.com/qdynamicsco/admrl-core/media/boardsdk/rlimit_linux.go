//go:build linux

package boardsdk

import "syscall"

// RLIMIT_NPROC is 6 on every Linux architecture; package syscall does not name it.
const rlimitNproc = 6

// applyRlimits limits the calling process before it execs the tool. The
// callers run as a non-root uid (RequireNonRoot), where the kernel enforces
// RLIMIT_NPROC.
func applyRlimits(cpu, as, fsize, nproc uint64) error {
	for _, l := range []struct {
		r int
		n uint64
	}{{syscall.RLIMIT_CPU, cpu}, {syscall.RLIMIT_AS, as}, {syscall.RLIMIT_FSIZE, fsize}, {rlimitNproc, nproc}, {syscall.RLIMIT_CORE, 0}} {
		if err := setRlimit(l.r, l.n); err != nil {
			return err
		}
	}
	return nil
}
