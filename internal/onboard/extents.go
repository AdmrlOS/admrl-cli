package onboard

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
)

// HashExtents reads a file back through the whole disk using its extents
// (concatenated, truncated to size) and returns the sha256 hex.
func HashExtents(disk io.ReaderAt, exts []Extent, size int64) (string, error) {
	h := sha256.New()
	left := size
	for _, e := range exts {
		if left <= 0 {
			break
		}
		n := min(e.Length, left)
		if _, err := io.Copy(h, io.NewSectionReader(disk, e.Offset, n)); err != nil {
			return "", fmt.Errorf("read extent %d+%d: %w", e.Offset, e.Length, err)
		}
		left -= n
	}
	if left > 0 {
		return "", fmt.Errorf("extents end %d bytes before the file does", left)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// VerifyFile checks that f's extents on disk hash to f.SHA256.
func VerifyFile(disk io.ReaderAt, f File) error {
	got, err := HashExtents(disk, f.Extents, f.Size)
	if err != nil {
		return fmt.Errorf("%s: %w", f.Name, err)
	}
	if got != f.SHA256 {
		return fmt.Errorf("%s: reading its extents from the disk gives sha256 %s, the file has %s", f.Name, got, f.SHA256)
	}
	return nil
}

// HashFile returns the sha256 hex and size of everything r yields.
func HashFile(r io.Reader) (string, int64, error) {
	h := sha256.New()
	n, err := io.Copy(h, r)
	if err != nil {
		return "", n, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}
