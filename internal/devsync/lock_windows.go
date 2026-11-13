//go:build windows

package devsync

import (
	"errors"
	"os"
	"syscall"
)

// Lock is the single-instance lock of a device's daemon.
type Lock struct{ f *os.File }

const (
	accessDelete       = 0x00010000
	flagDeleteOnClose  = 0x04000000
	errSharingViolated = syscall.Errno(32)
)

// AcquireLock opens the lock file with no sharing, so a second open fails
// while the first is held; delete-on-close removes it when the holder exits
// or dies, so no stale lock remains.
func AcquireLock(sock string) (*Lock, error) {
	if err := ensureSocketDir(dirOf(sock)); err != nil {
		return nil, err
	}
	name, err := syscall.UTF16PtrFromString(sock + ".lock")
	if err != nil {
		return nil, err
	}
	h, err := syscall.CreateFile(name, syscall.GENERIC_READ|syscall.GENERIC_WRITE|accessDelete, 0, nil,
		syscall.OPEN_ALWAYS, syscall.FILE_ATTRIBUTE_NORMAL|flagDeleteOnClose, 0)
	if err != nil {
		if errors.Is(err, errSharingViolated) {
			return nil, ErrDaemonRunning
		}
		return nil, err
	}
	return &Lock{f: os.NewFile(uintptr(h), sock+".lock")}, nil
}

// Release drops the lock (and removes the file).
func (l *Lock) Release() {
	if l != nil && l.f != nil {
		_ = l.f.Close()
		l.f = nil
	}
}
