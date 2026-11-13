package devsync

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/qdynamicsco/admrl-cli/internal/devsync/wire"
	"github.com/qdynamicsco/admrl-cli/internal/gitignore"
)

// DefaultMaxFileSize is the largest file synced (--max-file-size).
const DefaultMaxFileSize int64 = 256 << 20

// DefaultIgnoreFile is read at the root of every mount after the .gitignore
// files, so it has the highest priority.
const DefaultIgnoreFile = ".admrlignore"

// WalkOptions controls BuildTree.
type WalkOptions struct {
	IgnoreFile  string // "" means DefaultIgnoreFile
	NoIgnore    bool   // explicit uploads (admrl cp): no .gitignore/.admrlignore
	MaxFileSize int64  // 0 means DefaultMaxFileSize
	Cache       *Cache // nil: always hash
	Warn        func(string)
	// GOOS selects the executable-bit rule; "" means runtime.GOOS.
	GOOS string
}

// Tree is the result of walking a mount: its manifest entries (sorted by
// path) and where each file lives locally.
type Tree struct {
	Entries []wire.Entry
	Local   map[string]string // wire path -> absolute local path (files)
	Src     map[string]Source // wire path -> where and as what a file was indexed
	Hash    string            // wire.ManifestHash(Entries)
}

// Source locates an indexed file below its mount root and records the size
// and mtime (ns) it was indexed with; the sender re-checks both on the open
// handle before streaming.
type Source struct {
	Root, Rel   string
	Size, Mtime int64
}

// source returns the Source of a wire path, falling back to Local for trees
// assembled by hand (no size or mtime check is possible then: -1).
func (t *Tree) source(p string) Source {
	if s, ok := t.Src[p]; ok {
		return s
	}
	abs := t.Local[p]
	return Source{Root: filepath.Dir(abs), Rel: filepath.Base(abs), Size: -1, Mtime: -1}
}

// RefusedError lists everything that stops a tree from being sent. Nothing is
// transmitted until the user fixes or ignores these paths.
type RefusedError struct{ Problems []string }

func (e *RefusedError) Error() string {
	return fmt.Sprintf("refusing to sync (%d problem(s)):\n  %s", len(e.Problems), strings.Join(e.Problems, "\n  "))
}

type walker struct {
	root   string
	rootH  *os.Root
	prefix string // wire path prefix of the root (cp into a subdirectory)
	opts   WalkOptions
	ign    string
	ignore *ignoreStore
	tree   *Tree
	probs  []string
	folded map[string]string
	warned map[string]bool
}

// BuildTree walks root and returns its manifest. prefix, when set, is
// prepended to every wire path.
func BuildTree(root, prefix string, opts WalkOptions) (*Tree, error) {
	return buildTrees([]rootSpec{{root: root, prefix: prefix}}, opts)
}

// BuildUploadTree indexes explicit local paths for `admrl cp`: a file
// becomes prefix/<base>, a directory is copied recursively as
// prefix/<base>/....
func BuildUploadTree(paths []string, prefix string, opts WalkOptions) (*Tree, error) {
	opts.NoIgnore = true
	specs := make([]rootSpec, 0, len(paths))
	for _, p := range paths {
		abs, err := filepath.Abs(p)
		if err != nil {
			return nil, err
		}
		st, err := os.Stat(abs)
		if err != nil {
			return nil, err
		}
		specs = append(specs, rootSpec{root: abs, prefix: path.Join(prefix, NFC(filepath.Base(abs))), file: !st.IsDir()})
	}
	return buildTrees(specs, opts)
}

type rootSpec struct {
	root, prefix string
	file         bool
}

func buildTrees(specs []rootSpec, opts WalkOptions) (*Tree, error) {
	if opts.MaxFileSize == 0 {
		opts.MaxFileSize = DefaultMaxFileSize
	}
	if opts.IgnoreFile == "" {
		opts.IgnoreFile = DefaultIgnoreFile
	}
	if opts.GOOS == "" {
		opts.GOOS = runtime.GOOS
	}
	if opts.Warn == nil {
		opts.Warn = func(string) {}
	}
	w := &walker{opts: opts, ign: opts.IgnoreFile, tree: &Tree{Local: map[string]string{}, Src: map[string]Source{}},
		folded: map[string]string{}, warned: map[string]bool{}, ignore: &ignoreStore{}}
	if opts.Cache != nil {
		w.ignore = &opts.Cache.ignore // parsed .gitignore files live as long as the mount's cache
	}
	for _, s := range specs {
		if err := w.spec(s); err != nil {
			return nil, err
		}
	}
	if len(w.probs) > 0 {
		sort.Strings(w.probs)
		return nil, &RefusedError{Problems: w.probs}
	}
	sort.Slice(w.tree.Entries, func(i, j int) bool { return w.tree.Entries[i].Path < w.tree.Entries[j].Path })
	w.tree.Hash = wire.ManifestHash(w.tree.Entries)
	return w.tree, nil
}

// spec walks one root (or adds one explicitly named file).
func (w *walker) spec(s rootSpec) error {
	w.root, w.prefix = s.root, s.prefix
	base := s.root
	if s.file {
		base = filepath.Dir(s.root)
	}
	h, err := os.OpenRoot(base)
	if err != nil {
		return err
	}
	defer h.Close()
	w.rootH = h
	if s.file {
		st, err := os.Lstat(s.root)
		if err != nil {
			return err
		}
		w.addFile(s.root, filepath.Base(s.root), s.prefix, st)
		return nil
	}
	if s.prefix != "" && w.claim(s.prefix) {
		return nil
	}
	var pats []gitignore.Pattern
	if !w.opts.NoIgnore {
		// The root's .gitignore and .admrlignore (higher priority) apply to
		// the whole tree; nested .gitignore files are added as the walk
		// descends.
		if pats, err = w.ignore.read(filepath.Join(s.root, ".gitignore"), nil); err != nil {
			return err
		}
		extra, err := w.ignore.read(filepath.Join(s.root, w.ign), nil)
		if err != nil {
			return err
		}
		pats = append(append([]gitignore.Pattern(nil), pats...), extra...)
	}
	return w.dir(s.root, nil, pats)
}

// claim records a path (file or directory) in the case-folded set. It
// reports, and records a problem, when it collides with an earlier path.
func (w *walker) claim(p string) bool {
	key := foldKey(p)
	if prev, dup := w.folded[key]; dup {
		w.probs = append(w.probs, fmt.Sprintf("case or Unicode collision: %q and %q", prev, p))
		return true
	}
	w.folded[key] = p
	return false
}

func (w *walker) warnOnce(key, msg string) {
	if !w.warned[key] {
		w.warned[key] = true
		w.opts.Warn(msg)
	}
}

func (w *walker) dir(abs string, rel []string, pats []gitignore.Pattern) error {
	ents, err := os.ReadDir(abs)
	if err != nil {
		return err
	}
	if len(ents) == 0 && len(rel) > 0 {
		w.tree.Entries = append(w.tree.Entries, wire.Entry{Path: w.wirePath(rel), Kind: wire.KindDir})
		return nil
	}
	var m gitignore.Matcher
	if !w.opts.NoIgnore && len(pats) > 0 {
		m = gitignore.NewMatcher(pats)
	}
	for _, de := range ents {
		name := de.Name()
		if name == ".git" || name == ".admrl" {
			continue
		}
		erel := append(append([]string(nil), rel...), name)
		isDir := de.IsDir()
		if m != nil && m.Match(erel, isDir) {
			continue
		}
		wirePath := w.wirePath(erel)
		if bad := w.checkPath(wirePath); bad != "" {
			w.probs = append(w.probs, bad)
			continue
		}
		child := filepath.Join(abs, name)
		switch {
		case isDir:
			if w.claim(wirePath) {
				continue
			}
			sub := pats
			if !w.opts.NoIgnore {
				own, err := w.ignore.read(filepath.Join(child, ".gitignore"), erel)
				if err != nil {
					return err
				}
				if len(own) > 0 {
					sub = append(append([]gitignore.Pattern(nil), pats...), own...)
				}
			}
			if err := w.dir(child, erel, sub); err != nil {
				return err
			}
		default:
			st, err := de.Info()
			if err != nil {
				if errors.Is(err, fs.ErrNotExist) {
					continue // vanished during the walk
				}
				return err
			}
			w.add(child, filepath.Join(erel...), wirePath, st)
		}
	}
	return nil
}

// wirePath joins prefix and the NFC-normalised elements.
func (w *walker) wirePath(rel []string) string {
	parts := make([]string, 0, len(rel)+1)
	if w.prefix != "" {
		parts = append(parts, w.prefix)
	}
	for _, e := range rel {
		parts = append(parts, NFC(e))
	}
	return path.Join(parts...)
}

// checkPath validates every element of a path. It returns a problem
// description or "".
func (w *walker) checkPath(p string) string {
	for _, el := range strings.Split(p, "/") {
		if why := CheckElement(el); why != "" {
			return fmt.Sprintf("%s: %s", p, why)
		}
		if why := nfcProblem(el); why != "" {
			return fmt.Sprintf("%s: %s", p, why)
		}
	}
	return ""
}

func (w *walker) addFile(abs, rel, wirePath string, st fs.FileInfo) {
	if bad := w.checkPath(wirePath); bad != "" {
		w.probs = append(w.probs, bad)
		return
	}
	w.add(abs, rel, wirePath, st)
}

func (w *walker) add(abs, rel, wirePath string, st fs.FileInfo) {
	if w.claim(wirePath) {
		return
	}
	mode := st.Mode()
	switch {
	case mode&fs.ModeSymlink != 0:
		tgt, err := os.Readlink(abs)
		if err != nil {
			w.warnOnce(wirePath, fmt.Sprintf("skipping %s: %v", wirePath, err))
			return
		}
		t, ok := symlinkTarget(path.Dir(wirePath), tgt)
		if !ok {
			w.warnOnce(wirePath, fmt.Sprintf("skipping symlink %s -> %s: absolute or leaves the root", wirePath, tgt))
			return
		}
		for _, el := range strings.Split(t, "/") {
			if why := nfcProblem(el); why != "" {
				w.probs = append(w.probs, fmt.Sprintf("%s: symlink target %s: %s", wirePath, t, why))
				return
			}
		}
		w.tree.Entries = append(w.tree.Entries, wire.Entry{Path: wirePath, Kind: wire.KindSymlink, Target: t})
	case mode.IsRegular():
		if st.Size() > w.opts.MaxFileSize {
			w.probs = append(w.probs, fmt.Sprintf("%s: %d bytes exceeds the %d byte limit (add it to .admrlignore)", wirePath, st.Size(), w.opts.MaxFileSize))
			return
		}
		sum, size, mtime, exec, err := w.hash(rel, wirePath, st)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return
			}
			w.probs = append(w.probs, fmt.Sprintf("%s: %v", wirePath, err))
			return
		}
		w.tree.Entries = append(w.tree.Entries, wire.Entry{Path: wirePath, Kind: wire.KindFile, Size: size, SHA256: sum, Exec: exec})
		w.tree.Local[wirePath] = abs
		w.tree.Src[wirePath] = Source{Root: w.rootH.Name(), Rel: rel, Size: size, Mtime: mtime}
	default:
		w.warnOnce(wirePath, fmt.Sprintf("skipping %s: not a regular file", wirePath))
	}
}

// hash returns the content hash, size, mtime (ns) and executable bit of a
// file, from the persisted cache when (size, mtime) match, else by reading
// it through the mount root. On Windows the executable decision (extension
// or "#!" head) is cached with the hash.
func (w *walker) hash(rel, wirePath string, st fs.FileInfo) (sum string, size, mtime int64, exec bool, err error) {
	win := w.opts.GOOS == "windows"
	modeExec := st.Mode()&0o111 != 0
	c := w.opts.Cache
	if c != nil {
		if rec, ok := c.lookup(wirePath, st.Size(), st.ModTime().UnixNano()); ok && (!win || rec.Exec != nil) {
			if win {
				modeExec = *rec.Exec
			}
			return rec.SHA, st.Size(), st.ModTime().UnixNano(), modeExec, nil
		}
	}
	f, err := w.rootH.Open(rel)
	if err != nil {
		return "", 0, 0, false, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return "", 0, 0, false, err
	}
	sum, size, head, err := hashReader(f)
	if err != nil {
		return "", 0, 0, false, err
	}
	mtime = fi.ModTime().UnixNano()
	exec = isExecHead(w.opts.GOOS, wirePath, st.Mode(), head)
	if c != nil {
		var x *bool
		if win {
			x = &exec
		}
		c.store(wirePath, size, mtime, sum, x)
	}
	return sum, size, mtime, exec, nil
}

// hashReader returns the hex SHA-256 and length of r and its first two
// bytes.
func hashReader(r io.Reader) (string, int64, []byte, error) {
	h := sha256.New()
	var head [2]byte
	nh, err := io.ReadFull(r, head[:])
	if err != nil && err != io.ErrUnexpectedEOF && err != io.EOF {
		return "", 0, nil, err
	}
	h.Write(head[:nh])
	n, err := io.Copy(h, r)
	if err != nil {
		return "", 0, nil, err
	}
	return hex.EncodeToString(h.Sum(nil)), n + int64(nh), head[:nh], nil
}

// HashFile returns the hex SHA-256 and length of a file.
func HashFile(p string) (string, int64, error) {
	f, err := os.Open(p) // #nosec G304 -- walking the user's own tree
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	sum, n, _, err := hashReader(f)
	return sum, n, err
}

// isExecHead decides the executable bit. Elsewhere it is the mode bit; on
// Windows, which has none, *.exe, *.sh and files starting with "#!".
func isExecHead(goos, name string, mode fs.FileMode, head []byte) bool {
	if goos != "windows" {
		return mode&0o111 != 0
	}
	switch strings.ToLower(path.Ext(name)) {
	case ".exe", ".sh":
		return true
	}
	return bytes.Equal(head, []byte("#!"))
}

// isExec is isExecHead reading the head from abs.
func isExec(goos, name string, mode fs.FileMode, abs string) bool {
	if goos != "windows" {
		return mode&0o111 != 0
	}
	var head []byte
	if f, err := os.Open(abs); err == nil { // #nosec G304 -- walking the user's own tree
		var b [2]byte
		n, _ := io.ReadFull(f, b[:])
		head = b[:n]
		f.Close()
	}
	return isExecHead(goos, name, mode, head)
}
