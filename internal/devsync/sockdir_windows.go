//go:build windows

package devsync

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"syscall"
)

// wsaeconnrefused is WSAECONNREFUSED, which a dial of a dead AF_UNIX socket
// reports.
const wsaeconnrefused = syscall.Errno(10061)

// ensureSocketDir creates dir, which must be a real directory. Windows
// access control comes from the per-user profile location.
func ensureSocketDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory; refusing to put the daemon socket there", dir)
	}
	return nil
}

func isSocketFile(fi fs.FileInfo) bool { return !fi.IsDir() }

func staleDialError(err error) bool {
	return errors.Is(err, wsaeconnrefused) || errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, fs.ErrNotExist)
}

func listenUnix(sock string) (net.Listener, error) { return net.Listen("unix", sock) }
