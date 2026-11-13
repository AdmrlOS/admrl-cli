//go:build !windows

package devsync

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"syscall"
)

// ensureSocketDir creates dir if needed and requires it to be a real
// directory (not a symlink) owned by the current user; its mode is forced
// to 0700 when we own it.
func ensureSocketDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory (is it a symlink?); refusing to put the daemon socket there", dir)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Getuid() {
		return fmt.Errorf("%s is not owned by the current user; refusing to put the daemon socket there", dir)
	}
	if fi.Mode().Perm() != 0o700 {
		if err := os.Chmod(dir, 0o700); err != nil {
			return fmt.Errorf("%s: %w", dir, err)
		}
	}
	return nil
}

func isSocketFile(fi fs.FileInfo) bool { return fi.Mode()&fs.ModeSocket != 0 }

// staleDialError reports a dial failure that proves no daemon listens.
func staleDialError(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ENOENT)
}

// listenUnix listens with umask 0177 so the socket is never visible with
// wider permissions.
func listenUnix(sock string) (net.Listener, error) {
	old := syscall.Umask(0o177)
	defer syscall.Umask(old)
	return net.Listen("unix", sock)
}
