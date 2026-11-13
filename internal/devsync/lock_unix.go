//go:build !windows

package devsync

import (
	"errors"
	"os"
	"syscall"
)

// Lock is the single-instance lock of a device's daemon.
type Lock struct{ f *os.File }

// AcquireLock takes the exclusive lock next to the daemon socket, held until
// Release (or the process exits). It must be taken before the transport
// opens, so two racing `dev start` do not both create a session.
func AcquireLock(sock string) (*Lock, error) {
	if err := ensureSocketDir(dirOf(sock)); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(sock+".lock", os.O_CREATE|os.O_RDWR, 0o600) // #nosec G304 -- socket directory verified above
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil { // #nosec G115 -- fd fits int
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrDaemonRunning
		}
		return nil, err
	}
	return &Lock{f: f}, nil
}

// Release drops the lock. The lock file stays: unlinking it would let a
// third process lock a new file while a second still holds the old one.
func (l *Lock) Release() {
	if l != nil && l.f != nil {
		_ = l.f.Close()
		l.f = nil
	}
}
