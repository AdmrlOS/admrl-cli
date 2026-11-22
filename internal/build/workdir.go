package build

import (
	"os"
	"path/filepath"
)

// WorkDir is a private (0700) directory holding one mount point for the
// tools container. The container runs as uid 0 with every capability
// dropped, so on a rootful Linux engine it has no DAC override and sees a
// user-owned directory as "other": the mounted leaf must be readable (IN,
// 0755) or writable (OUT, 0777) by others. The 0700 parent keeps other
// local users out; a bind mount does not traverse it.
type WorkDir struct {
	Root  string // 0700, removed by Close
	Mount string // Root/<leaf>
}

// NewWorkDir creates parent/<pattern>/<leaf> with the leaf at mode.
func NewWorkDir(parent, pattern, leaf string, mode os.FileMode) (*WorkDir, error) {
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return nil, err
	}
	root, err := os.MkdirTemp(parent, pattern)
	if err != nil {
		return nil, err
	}
	// MkdirTemp creates root 0700.
	w := &WorkDir{Root: root, Mount: filepath.Join(root, leaf)}
	if err := os.Mkdir(w.Mount, 0o700); err != nil {
		w.Close()
		return nil, err
	}
	// Chmod after Mkdir: the umask must not narrow the mode.
	if err := os.Chmod(w.Mount, mode); err != nil { // #nosec G302 -- see WorkDir: the parent is 0700
		w.Close()
		return nil, err
	}
	return w, nil
}

// Close removes the work directory.
func (w *WorkDir) Close() {
	if w != nil && w.Root != "" {
		_ = os.RemoveAll(w.Root)
	}
}
