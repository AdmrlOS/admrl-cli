//go:build linux

// Package sqfstest builds small squashfs images for tests of the onboard
// installer read (the installer's root filesystem is read in Go). Test-only:
// nothing in the CLI imports it.
package sqfstest

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/diskfs/go-diskfs/backend"
	"github.com/diskfs/go-diskfs/filesystem/squashfs"
)

// Compressors the tests build images with (zstd is what Admiral's
// installer uses; zlib and xz are what stock JetPack's kernel can mount).
func Zstd() squashfs.Compressor { return &squashfs.CompressorZstd{} }
func Gzip() squashfs.Compressor { return &squashfs.CompressorGzip{CompressionLevel: 6} }
func Xz() squashfs.Compressor   { return &squashfs.CompressorXz{DictionarySize: 1 << 20} }

// Image returns a squashfs image holding files (relative path -> content)
// and symlinks (relative path -> target), compressed with c. Symlinks
// change the working directory for a moment: not for parallel tests.
func Image(t testing.TB, c squashfs.Compressor, files, symlinks map[string]string) []byte {
	t.Helper()
	p := filepath.Join(t.TempDir(), "rootfs.squashfs")
	f, err := os.OpenFile(p, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o600) // #nosec G304 -- test temp dir
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	fsys, err := squashfs.Create(fileStorage{f}, 0, 0, 4096)
	if err != nil {
		t.Fatal(err)
	}
	defer fsys.Close()
	ws := fsys.Workspace()
	for n, v := range files {
		dst := filepath.Join(ws, filepath.FromSlash(n))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, []byte(v), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for n, target := range symlinks {
		dst := filepath.Join(ws, filepath.FromSlash(n))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, dst); err != nil {
			t.Fatal(err)
		}
	}
	if len(symlinks) > 0 {
		// go-diskfs v1.9.4 reads a symlink's target with its path relative
		// to the workspace: finalize from inside it.
		wd, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chdir(ws); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = os.Chdir(wd) }()
	}
	if err := fsys.Finalize(squashfs.FinalizeOptions{Compression: c}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(p) // #nosec G304 -- test temp dir
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// fileStorage is a backend.Storage over an *os.File.
type fileStorage struct{ *os.File }

func (s fileStorage) Sys() (*os.File, error)                  { return s.File, nil }
func (s fileStorage) Writable() (backend.WritableFile, error) { return s.File, nil }
func (s fileStorage) Path() string                            { return s.Name() }
