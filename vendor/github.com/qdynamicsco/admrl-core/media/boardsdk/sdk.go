package boardsdk

// The per-release DT SDK (CONTRACT-PHASE1.md, SDK): a tar.gz identified by its
// sha256, unpacked once into a cache directory named by that sha. The
// board-compiler gets it pushed (PUT /v1/sdk/{sha}), the board-signer fetches
// it by URL and `admrl board check` downloads it from the media index. All
// check the sha before unpacking and unpack with the same rules.

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// MaxBytes bounds the SDK tarball (BSP build-board-sdk.py MAX_SDK).
const MaxBytes = 128 << 20

const (
	maxSDKUnpacked = 512 << 20
	maxSDKEntries  = 50000
	sdkCacheKeep   = 2
)

const sdkTopDir = "board-sdk" // every tarball entry is under board-sdk/

// sdkRequired is the BSP SDK layout the services run (build-board-sdk.py).
var sdkRequired = []string{"bin/cpp", "bin/dtc", "bin/fdtput", "bin/fdtget", "dtc-flags", "board_validate.py", "board_finalize.py"}

// ErrHash: the tarball is not the sha256 it was installed as.
var ErrHash = errors.New("sdk sha256 mismatch")

// Hex64 is a lower-case sha256.
var Hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Cache is a directory of unpacked SDKs, one per sha256.
type Cache struct {
	root string
	mu   sync.Mutex
}

// NewCache opens (creating) the cache at root and drops what a crash left.
func NewCache(root string) (*Cache, error) {
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, err
	}
	// Drop half-written entries a crash left.
	entries, _ := os.ReadDir(root)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".") {
			_ = os.RemoveAll(filepath.Join(root, e.Name()))
		}
	}
	return &Cache{root: root}, nil
}

// Dir returns the unpacked SDK for sha, or "" when it is not cached.
func (c *Cache) Dir(sha string) string {
	if !Hex64.MatchString(sha) {
		return ""
	}
	d := filepath.Join(c.root, sha)
	if fi, err := os.Lstat(d); err != nil || !fi.IsDir() {
		return ""
	}
	return d
}

// Install reads a tar.gz from r (at most limit bytes), checks its sha256 and size, and unpacks it.
// created is false when the SDK was already cached (nothing read).
func (c *Cache) Install(sha string, r io.Reader, limit int64) (created bool, err error) {
	if !Hex64.MatchString(sha) {
		return false, errors.New("invalid sdk sha256")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.Dir(sha) != "" {
		return false, nil
	}
	tmp, err := os.CreateTemp(c.root, ".incoming-")
	if err != nil {
		return false, err
	}
	defer func() { _ = tmp.Close(); _ = os.Remove(tmp.Name()) }()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(r, limit+1))
	if err != nil {
		return false, err
	}
	if n > limit {
		return false, fmt.Errorf("sdk exceeds %d bytes", limit)
	}
	if hex.EncodeToString(h.Sum(nil)) != sha {
		return false, ErrHash
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return false, err
	}
	stage := filepath.Join(c.root, "."+randomName())
	defer os.RemoveAll(stage)
	if err := unpackSDK(bufio.NewReader(tmp), stage); err != nil {
		return false, err
	}
	for _, f := range sdkRequired {
		if fi, err := os.Lstat(filepath.Join(stage, f)); err != nil || !fi.Mode().IsRegular() {
			return false, fmt.Errorf("sdk lacks %s", f)
		}
	}
	if err := os.Rename(stage, filepath.Join(c.root, sha)); err != nil {
		return false, err
	}
	c.evict(sha)
	return true, nil
}

// evict keeps the newest sdkCacheKeep SDKs (emptyDir space is bounded).
func (c *Cache) evict(keep string) {
	entries, _ := os.ReadDir(c.root)
	type aged struct {
		name string
		mod  int64
	}
	var all []aged
	for _, e := range entries {
		if e.Name() == keep || !Hex64.MatchString(e.Name()) {
			continue
		}
		if fi, err := e.Info(); err == nil {
			all = append(all, aged{e.Name(), fi.ModTime().UnixNano()})
		}
	}
	sort.Slice(all, func(i, j int) bool { return all[i].mod > all[j].mod })
	for i := sdkCacheKeep - 1; i < len(all); i++ {
		_ = os.RemoveAll(filepath.Join(c.root, all[i].name))
	}
}

func randomName() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// CleanArchivePath accepts a relative tar path without "..", "." or empty
// segments and returns it slash-separated without a trailing slash.
func CleanArchivePath(name string) (string, bool) {
	name = strings.TrimSuffix(strings.TrimPrefix(name, "./"), "/")
	if name == "" || strings.HasPrefix(name, "/") || strings.ContainsAny(name, "\\\x00") || len(name) > 1024 {
		return "", false
	}
	for _, seg := range strings.Split(name, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", false
		}
	}
	return name, true
}

// RealParent refuses a path whose parent components are not real directories
// inside root, so no entry is ever written through a symlink.
func RealParent(root, rel string) error {
	dir := root
	parts := strings.Split(rel, "/")
	for _, p := range parts[:len(parts)-1] {
		dir = filepath.Join(dir, p)
		fi, err := os.Lstat(dir)
		if err != nil || !fi.IsDir() {
			return fmt.Errorf("%s: parent is not a directory", rel)
		}
	}
	return nil
}

// unpackSDK extracts a trusted-by-hash SDK from its board-sdk/ top directory
// into dest. Allowed: directories, regular files and hard links to earlier
// regular files. Never symlinks, setuid bits or devices.
func unpackSDK(r io.Reader, dest string) error {
	zr, err := gzip.NewReader(r)
	if err != nil {
		return fmt.Errorf("sdk is not gzip: %w", err)
	}
	if err := os.Mkdir(dest, 0o700); err != nil {
		return err
	}
	tr := tar.NewReader(zr)
	var total int64
	for n := 0; ; n++ {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("sdk tar: %w", err)
		}
		if n >= maxSDKEntries {
			return errors.New("sdk has too many entries")
		}
		if h.Typeflag == tar.TypeXGlobalHeader {
			continue
		}
		rel, ok := CleanArchivePath(h.Name)
		if !ok {
			if strings.TrimSuffix(strings.TrimPrefix(h.Name, "./"), "/") == "" && h.Typeflag == tar.TypeDir {
				continue // the archive's own "./"
			}
			return fmt.Errorf("sdk entry %q: invalid path", h.Name)
		}
		if rel == sdkTopDir && h.Typeflag == tar.TypeDir {
			continue
		}
		if rel, ok = strings.CutPrefix(rel, sdkTopDir+"/"); !ok {
			return fmt.Errorf("sdk entry %q is not under %s/", h.Name, sdkTopDir)
		}
		if err := RealParent(dest, rel); err != nil {
			return err
		}
		target := filepath.Join(dest, filepath.FromSlash(rel))
		switch h.Typeflag {
		case tar.TypeDir:
			if fi, err := os.Lstat(target); err == nil && fi.IsDir() {
				continue
			}
			if err := os.Mkdir(target, 0o755); err != nil {
				return err
			}
		case tar.TypeReg:
			total += h.Size
			if h.Size < 0 || total > maxSDKUnpacked {
				return errors.New("sdk unpacks too large")
			}
			mode := os.FileMode(0o644)
			if h.Mode&0o111 != 0 {
				mode = 0o755
			}
			f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
			if err != nil {
				return err
			}
			_, err = io.Copy(f, io.LimitReader(tr, h.Size))
			if cerr := f.Close(); err == nil {
				err = cerr
			}
			if err != nil {
				return err
			}
		case tar.TypeLink:
			src, ok := CleanArchivePath(h.Linkname)
			if ok {
				src, ok = strings.CutPrefix(src, sdkTopDir+"/")
			}
			if !ok {
				return fmt.Errorf("sdk entry %q: invalid hard link", h.Name)
			}
			if err := RealParent(dest, src); err != nil {
				return err
			}
			from := filepath.Join(dest, filepath.FromSlash(src))
			if fi, err := os.Lstat(from); err != nil || !fi.Mode().IsRegular() {
				return fmt.Errorf("sdk entry %q: hard link to a non-file", h.Name)
			}
			if err := os.Link(from, target); err != nil {
				return err
			}
		default:
			return fmt.Errorf("sdk entry %q: type %q is not allowed", h.Name, h.Typeflag)
		}
	}
	return nil
}
