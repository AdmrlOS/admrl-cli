package devsync

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/qdynamicsco/admrl-cli/internal/devsync/wire"
	"github.com/qdynamicsco/admrl-cli/internal/gitignore"
)

// racyWindow: a file modified this close to the time the index was written
// may have changed again without its mtime moving, so it is rehashed.
const racyWindow = 2 * time.Second

type cacheRec struct {
	Size  int64  `json:"s"`
	Mtime int64  `json:"m"`
	SHA   string `json:"h"`
	Exec  *bool  `json:"x,omitempty"` // Windows executable decision, content dependent
}

// Cache is the persisted index of one mount: a content hash per
// (path, size, mtime_ns), plus the last manifest the device acknowledged so a
// restarted daemon can compute a delta instead of resending everything.
type Cache struct {
	mu   sync.Mutex
	path string
	data cacheFile
	seen map[string]cacheRec // entries touched in this scan, rewritten on Save

	ignore ignoreStore // parsed .gitignore files (memory only)
}

type ignoreRec struct {
	mtime, size int64
	pats        []gitignore.Pattern
}

// ignoreStore caches parsed ignore files keyed by (path, domain) and
// validated by (mtime, size), so a rescan stats each directory's
// .gitignore instead of parsing it again.
type ignoreStore struct {
	mu sync.Mutex
	m  map[string]ignoreRec
}

func (s *ignoreStore) read(file string, domain []string) ([]gitignore.Pattern, error) {
	st, err := os.Stat(file)
	if err != nil {
		return nil, nil // absent (or unreadable: ReadFile would say the same)
	}
	key := file + "\x00" + strings.Join(domain, "/")
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := s.m[key]; ok && r.mtime == st.ModTime().UnixNano() && r.size == st.Size() {
		return r.pats, nil
	}
	pats, err := gitignore.ReadFile(file, domain)
	if err != nil {
		return nil, err
	}
	if s.m == nil {
		s.m = map[string]ignoreRec{}
	}
	s.m[key] = ignoreRec{mtime: st.ModTime().UnixNano(), size: st.Size(), pats: pats}
	return pats, nil
}

// Believes reports whether a manifest was ever acknowledged for this mount.
func (c *Cache) Believes() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.data.AppliedHash != ""
}

type cacheFile struct {
	Version     int                 `json:"version"`
	WrittenNs   int64               `json:"written_ns"`
	Files       map[string]cacheRec `json:"files"`
	AppliedHash string              `json:"applied_hash,omitempty"`
	Applied     []wire.Entry        `json:"applied,omitempty"`
}

// OpenCache loads the index file at path; a missing or unreadable file gives
// an empty cache.
func OpenCache(p string) *Cache {
	c := &Cache{path: p, seen: map[string]cacheRec{}}
	if b, err := os.ReadFile(p); err == nil { // #nosec G304 -- our own cache dir
		_ = json.Unmarshal(b, &c.data)
	}
	if c.data.Version != 1 {
		c.data = cacheFile{Version: 1}
	}
	return c
}

func (c *Cache) lookup(p string, size, mtime int64) (cacheRec, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	r, ok := c.data.Files[p]
	if !ok || r.Size != size || r.Mtime != mtime || r.SHA == "" {
		return cacheRec{}, false
	}
	if c.data.WrittenNs-mtime < int64(racyWindow) {
		return cacheRec{}, false
	}
	c.seen[p] = r
	return r, true
}

func (c *Cache) store(p string, size, mtime int64, sum string, exec *bool) {
	c.mu.Lock()
	c.seen[p] = cacheRec{Size: size, Mtime: mtime, SHA: sum, Exec: exec}
	c.mu.Unlock()
}

// Baseline returns the last acknowledged manifest if its hash is want.
func (c *Cache) Baseline(want string) ([]wire.Entry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.data.AppliedHash == want && want != "" {
		return append([]wire.Entry(nil), c.data.Applied...), true
	}
	return nil, false
}

// SetApplied records the manifest the device holds.
func (c *Cache) SetApplied(hash string, entries []wire.Entry) {
	c.mu.Lock()
	c.data.AppliedHash, c.data.Applied = hash, append([]wire.Entry(nil), entries...)
	c.mu.Unlock()
}

// Save writes the index (entries not seen in the latest scan are dropped).
func (c *Cache) Save() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.path == "" {
		return nil
	}
	if len(c.seen) > 0 || len(c.data.Files) > 0 {
		c.data.Files = c.seen
		c.seen = map[string]cacheRec{}
	}
	c.data.WrittenNs = time.Now().UnixNano()
	b, err := json.Marshal(&c.data)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(c.path), 0o700); err != nil {
		return err
	}
	tmp := c.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, c.path)
}

// CachePath is the index file of a mount under a device's state directory.
func CachePath(deviceDir, dest string) string {
	return filepath.Join(deviceDir, MountFileName(dest)+".idx")
}

// MountFileName turns a mount destination into a file name.
func MountFileName(dest string) string {
	s := strings.Trim(dest, "/")
	s = strings.NewReplacer("/", "_", ":", "_", "\\", "_").Replace(s)
	if s == "" {
		s = "root"
	}
	return s
}
