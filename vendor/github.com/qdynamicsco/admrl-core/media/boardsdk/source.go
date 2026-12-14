package boardsdk

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Upload limits of a board's DTS sources (CONTRACT-PHASE1.md).
const (
	MaxSourceFiles = 64
	MaxSourceFile  = 256 << 10
	MaxSourceTotal = 1 << 20
	MaxSourceTar   = 2 << 20 // tar framing (512-byte headers and padding) around MaxSourceTotal
)

var sourcePathRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]*$`)

// ExtraModule is one name of board.modules.
var ExtraModule = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)

// ValidSourcePath is a relative upload path of [A-Za-z0-9._/-] without
// empty, "." or ".." segments, at most 255 bytes.
func ValidSourcePath(p string) bool {
	if len(p) > 255 || !sourcePathRE.MatchString(p) {
		return false
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

// cppDirectives are the preprocessor directives a board source may start a
// line with (measured against the BSP, kernel-style and test board sources).
var cppDirectives = map[string]bool{"define": true, "undef": true, "include": true, "if": true, "ifdef": true, "ifndef": true,
	"elif": true, "else": true, "endif": true, "error": true, "warning": true}

// StrayHashLine returns the 1-based line of the first line that starts with
// '#' and is not one of cppDirectives (or a bare '#'), else 0. GNU cpp in
// assembler-with-cpp mode copies such a line to its output at column 0,
// macro-expanded; released SDK validators skip every '#' line of that output,
// and dtc reads it as a property, so `#y = /incbin/("/proc/...")` put any
// file the compiler can open into the DTB. An indented '#address-cells' stays
// indented in cpp's output, where the SDK does check it. Lines end where cpp
// ends them (LF, lone CR) and where the validator's str.splitlines does.
func StrayHashLine(body []byte) int {
	s := strings.TrimPrefix(string(body), "\ufeff") // cpp skips a BOM
	line, start := 1, true
	for i, r := range s {
		if start && r == '#' {
			rest := strings.TrimLeft(s[i+1:], " \t")
			n := strings.IndexFunc(rest, func(c rune) bool {
				return c != '_' && (c < '0' || c > '9') && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z')
			})
			if n < 0 {
				n = len(rest)
			}
			bare := n == 0 && (rest == "" || rest[0] == '\n' || rest[0] == '\r')
			if !bare && !cppDirectives[rest[:n]] {
				return line
			}
		}
		switch r {
		case '\n':
			line++
			start = true
		case '\r', '\v', '\f', 0x1c, 0x1d, 0x1e, 0x85, 0x2028, 0x2029:
			start = true
		default:
			start = false
		}
	}
	return 0
}

// ExtractSource unpacks the customer tar: regular files and directories only,
// relative paths by the upload grammar, bounded counts and sizes, UTF-8 text,
// no stray '#' line. It returns the set of files written under dest.
func ExtractSource(data []byte, dest string) (map[string]bool, error) {
	if len(data) > MaxSourceTar {
		return nil, fmt.Errorf("source archive is %d bytes, the limit is %d", len(data), MaxSourceTar)
	}
	tr := tar.NewReader(bytes.NewReader(data))
	files := map[string]bool{}
	var total int64
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, errors.New("source is not a valid tar archive")
		}
		name := strings.TrimPrefix(h.Name, "./")
		if h.Typeflag == tar.TypeDir {
			name = strings.TrimSuffix(name, "/")
			if name == "" {
				continue
			}
		}
		if !ValidSourcePath(name) {
			return nil, fmt.Errorf("source path %q is not allowed (relative paths of [A-Za-z0-9._/-], no ..)", h.Name)
		}
		if err := RealParent(dest, name); err != nil {
			return nil, fmt.Errorf("source path %q: parent is not a directory", h.Name)
		}
		target := filepath.Join(dest, filepath.FromSlash(name))
		switch h.Typeflag {
		case tar.TypeDir:
			if fi, err := os.Lstat(target); err == nil && fi.IsDir() {
				continue
			}
			if err := os.Mkdir(target, 0o700); err != nil {
				return nil, fmt.Errorf("source path %q: %v", h.Name, err)
			}
		case tar.TypeReg:
			if len(files) >= MaxSourceFiles {
				return nil, fmt.Errorf("more than %d source files", MaxSourceFiles)
			}
			if h.Size > MaxSourceFile {
				return nil, fmt.Errorf("%s is larger than %d bytes", name, MaxSourceFile)
			}
			if total += h.Size; total > MaxSourceTotal {
				return nil, fmt.Errorf("sources are larger than %d bytes", MaxSourceTotal)
			}
			body, err := io.ReadAll(io.LimitReader(tr, MaxSourceFile+1))
			if err != nil || int64(len(body)) != h.Size {
				return nil, errors.New("source archive is truncated")
			}
			if !utf8.Valid(body) || bytes.IndexByte(body, 0) >= 0 {
				return nil, fmt.Errorf("%s is not UTF-8 text", name)
			}
			if n := StrayHashLine(body); n > 0 {
				return nil, fmt.Errorf("%s line %d starts with '#' and is not a preprocessor directive (indent device tree properties such as #address-cells)", name, n)
			}
			if err := os.WriteFile(target, body, 0o600); err != nil {
				return nil, fmt.Errorf("source path %q: %v", h.Name, err)
			}
			files[name] = true
		default:
			return nil, fmt.Errorf("source entry %q is not a regular file or directory (links and devices are refused)", h.Name)
		}
	}
	return files, nil
}

// TarSourceDir packs a source directory as the custom board upload tar
// (regular files and directories only; links, devices and oversize trees are
// refused by the same limits ExtractSource enforces). Dot entries are skipped.
func TarSourceDir(root string) ([]byte, error) {
	info, err := os.Stat(root)
	if err != nil || !info.IsDir() {
		return nil, fmt.Errorf("--src %s is not a directory", root)
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	var total int64
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil || rel == "." {
			return err
		}
		rel = filepath.ToSlash(rel)
		if strings.HasPrefix(d.Name(), ".") {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		switch {
		case fi.IsDir():
			return tw.WriteHeader(&tar.Header{Name: rel + "/", Typeflag: tar.TypeDir, Mode: 0o700})
		case !fi.Mode().IsRegular():
			return fmt.Errorf("source entry %s is not a regular file or directory (links and devices are refused)", rel)
		}
		if total += fi.Size(); fi.Size() > MaxSourceFile || total > MaxSourceTotal {
			return fmt.Errorf("sources are larger than the upload limits (%d bytes per file, %d in total)", MaxSourceFile, MaxSourceTotal)
		}
		body, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if err := tw.WriteHeader(&tar.Header{Name: rel, Typeflag: tar.TypeReg, Mode: 0o600, Size: int64(len(body))}); err != nil {
			return err
		}
		_, err = tw.Write(body)
		return err
	})
	if err != nil {
		return nil, err
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
