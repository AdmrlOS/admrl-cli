//go:build linux

package onboard

import (
	"archive/tar"
	"context"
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
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// The capture layer writer (design spec 2, contract 1.5 and 6.1): a walk of
// the running root and every local filesystem mounted under it, with the
// spec 2 adjustments, as one PAX tar layer inside the docker-save archive
// of layer_archive.go.

func init() {
	NewLayerWriter = func() LayerWriter { return captureWriter{} }
}

// captureProcRead reads a /proc file of the running system (a seam: the
// mount table and the swap list).
var captureProcRead = func(name string) ([]byte, error) {
	return os.ReadFile("/proc/" + name) // #nosec G304 -- fixed procfs names
}

// maxKitOriginal is the largest adjusted file whose original goes into
// the kit; a larger one is kept only under /.pre-admiral in the image.
const maxKitOriginal = 1 * MiB

type captureWriter struct{}

// capturePlan is everything the walk decides before it starts.
type capturePlan struct {
	root    string
	rules   *captureRules
	mounts  map[string]mountPlan
	swaps   map[string]bool
	masks   map[string]bool
	virtual map[string][]string // directory -> names the capture adds when absent
	at      time.Time
	// includeSparse stores large sparse files in full (--include-sparse).
	includeSparse bool
	// tegraLibs is CaptureOptions.TegraLibs as a set (nil off a Jetson).
	tegraLibs map[string]bool
}

func (captureWriter) Write(ctx context.Context, w io.Writer, kit *KitBuilder, opts CaptureOptions) (CaptureResult, error) {
	root := opts.Root
	if root == "" {
		root = "/"
	}
	root, err := filepath.Abs(root)
	if err != nil {
		return CaptureResult{}, err
	}
	if fi, err := os.Lstat(root); err != nil || !fi.IsDir() {
		return CaptureResult{}, fmt.Errorf("capture root %s is not a directory", root)
	}
	var k Kit
	if kit != nil {
		k = kit.Kit()
	}
	at := k.CapturedAt
	if at.IsZero() {
		at = time.Now()
	}
	at = at.UTC()
	host := opts.Hostname
	if host == "" {
		host = k.Hostname
	}
	ref := k.ImageRef
	if ref == "" {
		ref = ImageRef(host, at)
	}
	if !IsLocalImage(ref) {
		return CaptureResult{}, fmt.Errorf("capture: image reference %q is not under %s", ref, LocalImageHost)
	}
	arch := k.Arch
	if arch == "" {
		arch = runtime.GOARCH
	}
	osRelease := k.OSRelease
	if b, err := readInRoot(root, "/etc/os-release", 64<<10); err == nil {
		if p := parsePrettyName(b); p != "" {
			osRelease = p
		}
	}
	envFile, _ := readInRoot(root, "/etc/environment", 1<<20)
	meta := captureMeta{Arch: arch, Created: at, Systemd: DetectSystemd(root), Env: parseEnvironment(envFile),
		Hostname: host, OSRelease: osRelease, Kernel: k.Kernel, CaptureID: k.CaptureID, HistoryMsg: "admrl onboard capture"}

	plan, err := newCapturePlan(root, opts, at)
	if err != nil {
		return CaptureResult{}, err
	}
	layer := func(ctx context.Context, lw io.Writer, final bool) error {
		cw := &captureWalk{plan: plan, tw: tar.NewWriter(lw), links: map[devIno]string{}, emitted: map[string]bool{}}
		if final {
			cw.kit = kit
		}
		return cw.run(ctx)
	}
	ar, err := writeImageArchive(ctx, w, layer, meta.imageConfig, ref, at)
	res := CaptureResult{ImageRef: ref, Systemd: meta.Systemd, DiffID: ar.DiffID, Digest: ar.ConfigDigest, Bytes: ar.Bytes, UnpackedBytes: ar.UnpackedBytes}
	if err != nil {
		return res, err
	}
	return res, nil
}

func newCapturePlan(root string, opts CaptureOptions, at time.Time) (*capturePlan, error) {
	p := &capturePlan{root: root, rules: newCaptureRules(opts), swaps: map[string]bool{}, masks: map[string]bool{}, at: at,
		virtual: map[string][]string{}, includeSparse: opts.IncludeSparse, tegraLibs: TegraCaptureLibs(opts.TegraLibs)}
	mi, err := captureProcRead("self/mountinfo")
	if err != nil {
		return nil, fmt.Errorf("read the mount table: %w", err)
	}
	p.mounts = planMounts(parseMountinfo(mi), root, p.rules)
	points := make([]string, 0, len(p.mounts))
	for point := range p.mounts {
		points = append(points, point)
	}
	sort.Strings(points)
	for _, point := range points {
		mp := p.mounts[point]
		if !mp.Walk && p.rules.decide(point) != selExclude {
			return nil, fmt.Errorf("capture cannot preserve mount %s (%s, unsupported or duplicate bind mount); quiesce and unmount it, or explicitly leave it out with --exclude %s", point, mp.FSType, point)
		}
	}
	if sw, err := captureProcRead("swaps"); err == nil {
		p.swaps = parseSwapFiles(sw, root)
	}
	if fi, err := os.Lstat(filepath.Join(root, maskDir)); err == nil && fi.IsDir() {
		for _, u := range unitsToMask(root, opts.TTY) {
			p.masks[u] = true
			p.virtual[maskDir] = append(p.virtual[maskDir], u)
		}
	}
	p.virtual[path.Dir(captureResolvConf)] = append(p.virtual[path.Dir(captureResolvConf)], path.Base(captureResolvConf))
	return p, nil
}

// ScanSparse lists the files the capture would store whose apparent size
// is far above their allocated size (IsSparse, addendum E10), walking the
// same tree as the capture without reading any file. Nil with
// IncludeSparse.
func ScanSparse(ctx context.Context, opts CaptureOptions) ([]SparseFile, error) {
	if opts.IncludeSparse {
		return nil, nil
	}
	root := opts.Root
	if root == "" {
		root = "/"
	}
	root, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	plan, err := newCapturePlan(root, opts, time.Time{})
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if err := unix.Lstat(root, &st); err != nil {
		return nil, err
	}
	s := &sparseScan{plan: plan}
	if err := s.walk(ctx, "/", st.Dev); err != nil {
		return nil, err
	}
	return s.found, nil
}

type sparseScan struct {
	plan  *capturePlan
	found []SparseFile
}

// walk mirrors captureWalk.walkDir/entry for what is stored with data.
func (s *sparseScan) walk(ctx context.Context, dir string, dev uint64) error {
	names, err := readNames(filepath.Join(s.plan.root, dir))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read %s: %w", dir, err)
	}
	sort.Strings(names)
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		p := path.Join(dir, name)
		if p == PreAdmiralDir || s.plan.swaps[p] || s.plan.rules.decide(p) == selExclude {
			continue
		}
		var st unix.Stat_t
		if err := unix.Lstat(filepath.Join(s.plan.root, p), &st); err != nil {
			if errors.Is(err, unix.ENOENT) {
				continue
			}
			return fmt.Errorf("stat %s: %w", p, err)
		}
		switch st.Mode & unix.S_IFMT {
		case unix.S_IFDIR:
			mp, isMount := s.plan.mounts[p]
			if (isMount && !mp.Walk) || (!isMount && st.Dev != dev) {
				return fmt.Errorf("capture cannot preserve mount %s; unmount it or explicitly leave it out with --exclude %s", p, p)
			}
			if err := s.walk(ctx, p, st.Dev); err != nil {
				return err
			}
		case unix.S_IFREG:
			data, sparse, err := sparseCheck(ctx, filepath.Join(s.plan.root, p), &st)
			if err != nil {
				return fmt.Errorf("measure %s: %w", p, err)
			}
			if sparse {
				s.found = append(s.found, SparseFile{Path: p, Size: st.Size, Data: data})
			}
		}
	}
	return nil
}

// sparseCheck reports whether the regular file at abs is refused by E10
// and how many bytes of it are data. The holes are what SEEK_HOLE reports
// (addendum F3), not the allocated blocks: a compressed file allocates less
// than it holds. A file whose allocation is already at least half its size
// is never sparse (this also leaves preallocated, unwritten extents alone),
// so only candidates are measured. A file that cannot be opened (it
// vanished) is not refused.
func sparseCheck(ctx context.Context, abs string, st *unix.Stat_t) (data int64, sparse bool, err error) {
	if st.Size <= SparseMinBytes || st.Blocks*512 >= st.Size/2 {
		return 0, false, nil
	}
	f, err := openNoFollow(abs)
	if err != nil {
		return 0, false, nil
	}
	defer f.Close()
	data, err = fileData(ctx, f, st.Size, st.Size/2)
	if err != nil {
		return 0, false, err
	}
	return data, IsSparse(st.Size, data), nil
}

// fileData counts the bytes of f (apparent size bytes) outside its holes
// with SEEK_DATA and SEEK_HOLE, and stops once it has counted limit. A file
// system that cannot report holes counts as all data.
func fileData(ctx context.Context, f *os.File, size, limit int64) (int64, error) {
	var data, off int64
	for off < size && data < limit {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		start, err := f.Seek(off, unix.SEEK_DATA)
		if err != nil {
			if errors.Is(err, unix.ENXIO) { // no data after off: the rest is a hole
				break
			}
			return size, nil
		}
		if start >= size {
			break
		}
		end, err := f.Seek(start, unix.SEEK_HOLE)
		if err != nil || end <= start {
			return size, nil
		}
		end = min(end, size)
		data += end - start
		off = end
	}
	return data, nil
}

type devIno struct{ dev, ino uint64 }

// captureWalk is one pass over the tree.
type captureWalk struct {
	plan    *capturePlan
	tw      *tar.Writer
	kit     *KitBuilder // nil in the sizing pass
	links   map[devIno]string
	emitted map[string]bool // /.pre-admiral directories written
	changes []string
	buf     []byte
}

func (c *captureWalk) run(ctx context.Context) error {
	var st unix.Stat_t
	if err := unix.Lstat(c.plan.root, &st); err != nil {
		return err
	}
	c.buf = make([]byte, 1<<20)
	if err := c.walkDir(ctx, "/", st.Dev); err != nil {
		return err
	}
	if len(c.changes) > 0 {
		body := "# Changes admrl onboard made to this captured system; originals are kept under " + PreAdmiralDir + ".\n" + strings.Join(c.changes, "\n") + "\n"
		if err := c.preDirs(preAdmiralChanges); err != nil {
			return err
		}
		if err := tarFile(c.tw, strings.TrimPrefix(preAdmiralChanges, "/"), 0o644, c.plan.at, []byte(body)); err != nil {
			return err
		}
	}
	return c.tw.Close()
}

func (c *captureWalk) abs(p string) string { return filepath.Join(c.plan.root, p) }

func (c *captureWalk) excluded(p string) {
	if c.kit != nil {
		c.kit.AddExcluded(p)
	}
}

// readNames lists a directory without following a symlink swapped in.
func readNames(abs string) ([]string, error) {
	fd, err := unix.Open(abs, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), abs) // #nosec G115 -- a file descriptor is non-negative
	defer f.Close()
	return f.Readdirnames(-1)
}

func (c *captureWalk) walkDir(ctx context.Context, dir string, dev uint64) error {
	names, err := readNames(c.abs(dir))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil // removed while the walk ran
		}
		return fmt.Errorf("read %s: %w", dir, err)
	}
	virtual := map[string]bool{}
	for _, v := range c.plan.virtual[dir] {
		virtual[v] = true
	}
	seen := map[string]bool{}
	for _, n := range names {
		seen[n] = true
	}
	for v := range virtual {
		if !seen[v] {
			names = append(names, v)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		p := path.Join(dir, name)
		var st unix.Stat_t
		if err := unix.Lstat(c.abs(p), &st); err != nil {
			if !errors.Is(err, unix.ENOENT) {
				return fmt.Errorf("stat %s: %w", p, err)
			}
			if virtual[name] && c.plan.rules.decide(p) != selExclude {
				if err := c.addVirtual(p); err != nil {
					return err
				}
			}
			continue
		}
		if err := c.entry(ctx, p, &st, dev); err != nil {
			return err
		}
	}
	return nil
}

func (c *captureWalk) entry(ctx context.Context, p string, st *unix.Stat_t, dev uint64) error {
	typ := st.Mode & unix.S_IFMT
	isDir := typ == unix.S_IFDIR
	if p == PreAdmiralDir {
		c.excluded(p) // an earlier capture's originals; this one writes its own
		return nil
	}
	if c.plan.rules.decide(p) == selExclude || c.plan.swaps[p] {
		c.excluded(p)
		if isDir {
			return c.emit(ctx, p, st, tarName(p))
		}
		return nil
	}
	if isDir {
		mp, isMount := c.plan.mounts[p]
		if (isMount && !mp.Walk) || (!isMount && st.Dev != dev) {
			return fmt.Errorf("capture cannot preserve mount %s; unmount it or explicitly leave it out with --exclude %s", p, p)
		}
		if err := c.emit(ctx, p, st, tarName(p)); err != nil {
			return err
		}
		return c.walkDir(ctx, p, st.Dev)
	}
	fileOrLink := typ == unix.S_IFREG || typ == unix.S_IFLNK
	switch {
	case fileOrLink && contains(captureMovedFiles, p):
		return c.relocate(ctx, p, st, AdjustMoved, true)
	case fileOrLink && p == captureResolvConf:
		if err := c.relocate(ctx, p, st, AdjustReplaced, true); err != nil {
			return err
		}
		return c.writeFile(p, 0o644, []byte(resolvPlaceholder))
	case fileOrLink && path.Dir(p) == maskDir && c.plan.masks[path.Base(p)]:
		if typ == unix.S_IFLNK {
			if t, err := os.Readlink(c.abs(p)); err == nil && t == "/dev/null" {
				return c.emit(ctx, p, st, tarName(p)) // already masked
			}
		}
		if err := c.relocate(ctx, p, st, AdjustMasked, true); err != nil {
			return err
		}
		return c.writeMask(p)
	case fileOrLink && c.plan.tegraLibs != nil && IsTegraDriverLib(p, c.plan.tegraLibs):
		// Jetson (design 3.6): the driver library speaks the kernel driver's
		// ABI, so it links to the one Admiral injects; the original stays
		// under /.pre-admiral for the restore.
		if err := c.relocate(ctx, p, st, AdjustReplaced, false); err != nil {
			return err
		}
		return c.writeLink(p, TegraLinkTarget(path.Base(p)))
	case fileOrLink && c.plan.tegraLibs == nil && isNvidiaUserspace(p):
		return c.relocate(ctx, p, st, AdjustRemoved, false)
	}
	return c.emit(ctx, p, st, tarName(p))
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func tarName(p string) string { return strings.TrimPrefix(p, "/") }

// addVirtual adds a file the capture creates where the system has none.
func (c *captureWalk) addVirtual(p string) error {
	switch {
	case p == captureResolvConf:
		c.record(p, AdjustReplaced, nil, false)
		return c.writeFile(p, 0o644, []byte(resolvPlaceholder))
	case path.Dir(p) == maskDir && c.plan.masks[path.Base(p)]:
		c.record(p, AdjustMasked, nil, false)
		return c.writeMask(p)
	}
	return nil
}

func (c *captureWalk) writeFile(p string, mode int64, data []byte) error {
	return tarFile(c.tw, tarName(p), mode, c.plan.at, data)
}

func (c *captureWalk) writeMask(p string) error {
	return c.writeLink(p, "/dev/null")
}

func (c *captureWalk) writeLink(p, target string) error {
	return c.tw.WriteHeader(&tar.Header{Typeflag: tar.TypeSymlink, Name: tarName(p), Linkname: target, Mode: 0o777, ModTime: c.plan.at, Format: tar.FormatPAX})
}

// record notes one adjustment in CHANGES and, in the final pass, the kit.
func (c *captureWalk) record(p, kind string, o *Original, kept bool) {
	line := kind + " " + p
	if kept {
		line += " (original: " + PreAdmiralDir + p + ")"
	}
	c.changes = append(c.changes, line)
	if c.kit != nil {
		c.kit.AddOriginal(p, kind, o)
	}
}

// relocate writes the original of p under /.pre-admiral and records the
// adjustment; with toKit a small original also goes into the kit.
func (c *captureWalk) relocate(ctx context.Context, p string, st *unix.Stat_t, kind string, toKit bool) error {
	var o *Original
	if toKit && c.kit != nil {
		o = c.original(p, st)
	}
	c.record(p, kind, o, true)
	if err := c.preDirs(PreAdmiralDir + p); err != nil {
		return err
	}
	return c.emit(ctx, p, st, tarName(PreAdmiralDir+p))
}

// original reads p for the kit (nil when it is too large or unreadable).
func (c *captureWalk) original(p string, st *unix.Stat_t) *Original {
	o := &Original{Mode: fs.FileMode(st.Mode & 0o777), UID: int(st.Uid), GID: int(st.Gid), ModTime: time.Unix(st.Mtim.Sec, st.Mtim.Nsec)} // #nosec G115 -- uid/gid fit int on Linux
	if st.Mode&unix.S_IFMT == unix.S_IFLNK {
		t, err := os.Readlink(c.abs(p))
		if err != nil {
			return nil
		}
		o.Link = t
		return o
	}
	if st.Size > maxKitOriginal {
		return nil
	}
	b, err := readNoFollow(c.abs(p), maxKitOriginal)
	if err != nil {
		return nil
	}
	o.Data = b
	return o
}

func readNoFollow(abs string, limit int64) ([]byte, error) {
	f, err := openNoFollow(abs)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, limit))
}

func openNoFollow(abs string) (*os.File, error) {
	fd, err := unix.Open(abs, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), abs), nil // #nosec G115 -- a file descriptor is non-negative
}

// preDirs writes the /.pre-admiral directories above p once.
func (c *captureWalk) preDirs(p string) error {
	parts := strings.Split(strings.Trim(path.Dir(p), "/"), "/")
	for i := range parts {
		d := strings.Join(parts[:i+1], "/")
		if c.emitted[d] {
			continue
		}
		c.emitted[d] = true
		mode := int64(0o755)
		if i == 0 {
			mode = 0o700
		}
		if err := c.tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: d + "/", Mode: mode, ModTime: c.plan.at, Format: tar.FormatPAX}); err != nil {
			return err
		}
	}
	return nil
}

// emit writes one tree entry as name. Sockets, and device nodes outside
// /dev, are skipped.
func (c *captureWalk) emit(ctx context.Context, p string, st *unix.Stat_t, name string) error {
	h := &tar.Header{Name: name, Mode: int64(st.Mode & 0o7777), Uid: int(st.Uid), Gid: int(st.Gid), // #nosec G115 -- uid/gid fit int on Linux
		ModTime: time.Unix(st.Mtim.Sec, st.Mtim.Nsec), Format: tar.FormatPAX}
	abs := c.abs(p)
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFDIR:
		h.Typeflag, h.Name = tar.TypeDir, name+"/"
	case unix.S_IFREG:
		if st.Nlink > 1 {
			k := devIno{st.Dev, st.Ino}
			if first, ok := c.links[k]; ok {
				h.Typeflag, h.Linkname = tar.TypeLink, first
				c.xattrs(abs, h)
				return c.tw.WriteHeader(h)
			}
			c.links[k] = name
		}
		if !c.plan.includeSparse {
			data, sparse, err := sparseCheck(ctx, abs, st)
			if err != nil {
				return fmt.Errorf("measure %s: %w", p, err)
			}
			if sparse {
				// Appeared after the preflight scan (ScanSparse).
				return &SparseError{Files: []SparseFile{{Path: p, Size: st.Size, Data: data}}}
			}
		}
		h.Typeflag, h.Size = tar.TypeReg, st.Size
	case unix.S_IFLNK:
		t, err := os.Readlink(abs)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return fmt.Errorf("readlink %s: %w", p, err)
		}
		h.Typeflag, h.Linkname = tar.TypeSymlink, t
	case unix.S_IFIFO:
		h.Typeflag = tar.TypeFifo
	case unix.S_IFCHR, unix.S_IFBLK:
		if !pathUnder(p, "/dev") {
			return nil
		}
		h.Typeflag = tar.TypeChar
		if st.Mode&unix.S_IFMT == unix.S_IFBLK {
			h.Typeflag = tar.TypeBlock
		}
		h.Devmajor, h.Devminor = int64(unix.Major(st.Rdev)), int64(unix.Minor(st.Rdev))
	default:
		return nil // sockets
	}
	c.xattrs(abs, h)
	if err := c.tw.WriteHeader(h); err != nil {
		return fmt.Errorf("%s: %w", p, err)
	}
	if h.Typeflag == tar.TypeReg && h.Size > 0 {
		return c.copyFile(ctx, abs, st, h.Size)
	}
	return nil
}

// xattrs adds every extended attribute of abs (security.capability, POSIX
// ACLs as system.posix_acl_*) as SCHILY.xattr records.
func (c *captureWalk) xattrs(abs string, h *tar.Header) {
	names := listXattrs(abs)
	for _, n := range names {
		v, err := getXattr(abs, n)
		if err != nil {
			continue
		}
		if h.PAXRecords == nil {
			h.PAXRecords = map[string]string{}
		}
		h.PAXRecords["SCHILY.xattr."+n] = string(v)
	}
}

func listXattrs(abs string) []string {
	sz, err := unix.Llistxattr(abs, nil)
	if err != nil || sz <= 0 {
		return nil
	}
	buf := make([]byte, sz)
	sz, err = unix.Llistxattr(abs, buf)
	if err != nil {
		return nil
	}
	var out []string
	for _, n := range strings.Split(string(buf[:sz]), "\x00") {
		if n != "" {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

func getXattr(abs, name string) ([]byte, error) {
	sz, err := unix.Lgetxattr(abs, name, nil)
	if err != nil {
		return nil, err
	}
	buf := make([]byte, sz)
	sz, err = unix.Lgetxattr(abs, name, buf)
	if err != nil {
		return nil, err
	}
	return buf[:sz], nil
}

// copyFile writes exactly size bytes of abs: a file that shrank since its
// stat is padded with zeros, one that grew is cut, one that vanished is
// all zeros (the tar stays consistent on a running system). Holes of a
// sparse file are written as zeros without reading them.
func (c *captureWalk) copyFile(ctx context.Context, abs string, st *unix.Stat_t, size int64) error {
	f, err := openNoFollow(abs)
	if err != nil {
		return c.zeros(ctx, size)
	}
	defer f.Close()
	var done int64
	sparse := st.Blocks*512 < st.Size
	for done < size {
		if err := ctx.Err(); err != nil {
			return err
		}
		if sparse {
			data, err := f.Seek(done, unix.SEEK_DATA)
			if err != nil && !errors.Is(err, unix.ENXIO) {
				sparse = false // the file system cannot map holes: read it all
				continue
			}
			if err != nil || data >= size {
				// ENXIO: no data after done; the rest is a hole.
				return c.zeros(ctx, size-done)
			}
			if data > done {
				if err := c.zeros(ctx, data-done); err != nil {
					return err
				}
				done = data
			}
			hole, err := f.Seek(done, unix.SEEK_HOLE)
			if err != nil || hole > size {
				hole = size
			}
			if _, err := f.Seek(done, io.SeekStart); err != nil {
				return c.zeros(ctx, size-done)
			}
			want := hole - done
			if want <= 0 {
				return c.zeros(ctx, size-done)
			}
			n, err := c.copyN(ctx, f, want)
			done += n
			if err != nil {
				return err
			}
			if n < want { // short read: the file shrank
				return c.zeros(ctx, size-done)
			}
			continue
		}
		n, err := c.copyN(ctx, f, size-done)
		done += n
		if err != nil {
			return err
		}
		return c.zeros(ctx, size-done)
	}
	return nil
}

// copyN copies up to n bytes of f into the tar; a read error or EOF ends
// it early without an error (the caller pads). Write errors are returned.
func (c *captureWalk) copyN(ctx context.Context, f *os.File, n int64) (int64, error) {
	var done int64
	for done < n {
		if err := ctx.Err(); err != nil {
			return done, err
		}
		want := int64(len(c.buf))
		if n-done < want {
			want = n - done
		}
		k, rerr := f.Read(c.buf[:want])
		if k > 0 {
			if _, err := c.tw.Write(c.buf[:k]); err != nil {
				return done, err
			}
			done += int64(k)
		}
		if rerr != nil {
			if errors.Is(rerr, syscall.EINTR) {
				continue
			}
			return done, nil
		}
	}
	return done, nil
}

var zeroBlock = make([]byte, 1<<20)

func (c *captureWalk) zeros(ctx context.Context, n int64) error {
	for n > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		k := min(n, int64(len(zeroBlock)))
		if _, err := c.tw.Write(zeroBlock[:k]); err != nil {
			return err
		}
		n -= k
	}
	return nil
}
