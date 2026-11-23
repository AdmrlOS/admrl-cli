package build

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/qdynamicsco/admrl-core/api/localmode"
)

// Limits of a board source upload (the board compiler's: 64 files, 256 KiB
// each, 1 MiB in all).
const (
	maxDTSFiles = 64
	maxDTSFile  = 256 << 10
	maxDTSTotal = 1 << 20
)

var (
	dtsPathRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]*$`)
	dtsIncludeRe = regexp.MustCompile(`(?m)^\s*(?:#include|/include/)\s*"([^"]+)"`)
)

// DTSSource is the device tree source of a build board: the top-level file
// and every file it includes from inside the folder.
type DTSSource struct {
	Top   string
	Files []localmode.SourceFile // sorted by path
}

// SHA256 identifies the source (paths and contents).
func (s *DTSSource) SHA256() string {
	h := sha256.New()
	for _, f := range s.Files {
		fmt.Fprintf(h, "%s\x00%d\x00%s\x00", f.Path, len(f.Content), f.Content)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// CollectDTS reads board.dts of c: a file of the folder (or the inline text,
// stored as board.dts) and, recursively, the files it includes with a quoted
// path from inside the folder. An include that is not in the folder is left
// to the validator: the SDK's own include tree provides it.
func CollectDTS(c *Config) (*DTSSource, error) {
	if c == nil || c.DTS == "" {
		return nil, fmt.Errorf("admiral.yaml has no board.dts")
	}
	dir := c.Dir
	if dir == "" {
		dir = "."
	}
	dir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	src := &DTSSource{}
	seen := map[string]bool{}
	total := 0
	var add func(rel string, text *string) error
	add = func(rel string, text *string) error {
		if seen[rel] {
			return nil
		}
		if !dtsPathRe.MatchString(rel) || len(rel) > 255 {
			return fmt.Errorf("%s: file names in a board source use letters, digits and . _ / - only", rel)
		}
		var content string
		if text != nil {
			content = *text
		} else {
			b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(rel))) // #nosec G304 -- inside the build folder (checked by the caller)
			if err != nil {
				return err
			}
			content = string(b)
		}
		if len(content) > maxDTSFile {
			return fmt.Errorf("%s is larger than %d KiB", rel, maxDTSFile>>10)
		}
		if total += len(content); total > maxDTSTotal || len(src.Files) >= maxDTSFiles {
			return fmt.Errorf("the board source is larger than the limits (%d files, %d KiB in all)", maxDTSFiles, maxDTSTotal>>10)
		}
		seen[rel] = true
		src.Files = append(src.Files, localmode.SourceFile{Path: rel, Content: content})
		for _, m := range dtsIncludeRe.FindAllStringSubmatch(content, -1) {
			inc := path.Join(path.Dir(rel), m[1])
			if inc == ".." || strings.HasPrefix(inc, "../") || path.IsAbs(inc) {
				continue // outside the folder: the SDK's
			}
			if fi, err := os.Stat(filepath.Join(dir, filepath.FromSlash(inc))); err != nil || !fi.Mode().IsRegular() {
				continue
			}
			if err := add(inc, nil); err != nil {
				return err
			}
		}
		return nil
	}
	if c.DTSInline {
		src.Top = "board.dts"
		if err := add(src.Top, &c.DTS); err != nil {
			return nil, err
		}
	} else {
		p := c.DTS
		if filepath.IsAbs(p) {
			r, err := filepath.Rel(dir, p)
			if err != nil {
				return nil, err
			}
			p = r
		}
		rel := path.Clean(filepath.ToSlash(p))
		if rel == ".." || strings.HasPrefix(rel, "../") || !strings.HasSuffix(rel, ".dts") {
			return nil, fmt.Errorf("board.dts %q must be a .dts file inside the folder of admiral.yaml", c.DTS)
		}
		src.Top = rel
		if err := add(rel, nil); err != nil {
			if os.IsNotExist(err) {
				return nil, fmt.Errorf("board.dts: %s does not exist", rel)
			}
			return nil, err
		}
	}
	sort.Slice(src.Files, func(i, j int) bool { return src.Files[i].Path < src.Files[j].Path })
	return src, nil
}
