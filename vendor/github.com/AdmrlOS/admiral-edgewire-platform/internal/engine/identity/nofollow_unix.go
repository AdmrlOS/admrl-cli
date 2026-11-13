//go:build linux || darwin || freebsd || netbsd || openbsd

package identity

import (
	"os"
	"syscall"
)

// openNoFollow opens a file for reading, refusing a symlink at the final
// path element (ELOOP). A key path that has been swapped for a link to some
// other file must not be read as a key.
func openNoFollow(p string) (*os.File, error) {
	return os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
}

// syncDir flushes a directory so a rename into it survives a crash.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
