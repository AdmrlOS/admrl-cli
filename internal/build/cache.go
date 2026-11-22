package build

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/qdynamicsco/admrl-cli/internal/onboard"
)

var sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)

// sharedMode is the mode of cached media and of their links in IN: the
// tools container (uid 0 without capabilities) reads them as "other" on a
// rootful Linux engine. The cache directory itself is 0700, and a bind
// mount does not traverse it.
const sharedMode = 0o644

// Cache holds downloaded media and agents by sha256 (<Dir>/<sha256>).
type Cache struct {
	Dir  string
	HTTP *http.Client
}

// DefaultCacheDir is <user cache dir>/admrl/media.
func DefaultCacheDir() (string, error) {
	d, err := os.UserCacheDir()
	if err != nil {
		return "", fmt.Errorf("no cache directory: %w", err)
	}
	return filepath.Join(d, "admrl", "media"), nil
}

// Path is where a file with sha256 sha lives in the cache.
func (c *Cache) Path(sha string) string { return filepath.Join(c.Dir, sha) }

// Get returns the cached file for url (sha256 sha, size bytes), downloading
// it with the resumable verified fetch when it is missing or does not hash
// to sha. An interrupted download resumes on the next run.
func (c *Cache) Get(ctx context.Context, url, sha string, size int64, progress func(done, total int64)) (string, error) {
	if !sha256Hex.MatchString(sha) {
		return "", fmt.Errorf("bad sha256 %q", sha)
	}
	if err := os.MkdirAll(c.Dir, 0o700); err != nil {
		return "", err
	}
	final := c.Path(sha)
	if ok, err := fileHas(final, sha, size); err != nil {
		return "", err
	} else if ok {
		if progress != nil {
			progress(size, size)
		}
		return final, nil
	}
	_ = os.Remove(final)
	part := final + ".part"
	f, err := os.OpenFile(part, os.O_RDWR|os.O_CREATE, 0o600) // #nosec G304 -- our cache directory, name is a sha256
	if err != nil {
		return "", err
	}
	have := int64(0)
	if fi, err := f.Stat(); err == nil && fi.Size() <= size {
		have = fi.Size()
	} else if err := f.Truncate(0); err != nil {
		f.Close()
		return "", err
	}
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{}
	}
	err = onboard.Fetch(ctx, hc, url, size, sha, f, have, progress)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		if errors.Is(err, onboard.ErrChecksum) {
			_ = os.Remove(part)
		}
		return "", err
	}
	if err := os.Chmod(part, sharedMode); err != nil { // #nosec G302 -- see sharedMode
		return "", err
	}
	if err := os.Rename(part, final); err != nil {
		return "", err
	}
	return final, nil
}

// ReleaseRef names the release a download belongs to, for error messages.
type ReleaseRef struct {
	Board, Format, What, Version string // What: "base media" | "agent"
	Expires                      time.Time
}

// ClassifyDownload rewrites a refused download (onboard.StatusError) using
// the signed index's link expiry: past it, the links expired (run again);
// before it, a 404, or a 403 whose S3/R2 XML code is NoSuchKey/AccessDenied,
// means the store does not have the release media. Everything else is
// returned unchanged.
func ClassifyDownload(err error, ref ReleaseRef, now time.Time) error {
	var se *onboard.StatusError
	if err == nil || !errors.As(err, &se) || !se.Refused {
		return err
	}
	if !ref.Expires.IsZero() && now.After(ref.Expires) {
		return fmt.Errorf("the download links expired at %s; run the command again", ref.Expires.Format(time.RFC3339))
	}
	missing := se.Status == http.StatusNotFound ||
		(se.Status == http.StatusForbidden && (se.StoreCode == "NoSuchKey" || se.StoreCode == "AccessDenied"))
	if !missing {
		return err
	}
	return fmt.Errorf("the release %s for board %s (%s, version %s) is unavailable on the server (HTTP %d). Run 'admrl build boards' to see what is released, or try again later",
		ref.What, ref.Board, ref.Format, ref.Version, se.Status)
}

// fileHas reports whether path exists with size bytes hashing to sha.
func fileHas(path, sha string, size int64) (bool, error) {
	f, err := os.Open(path) // #nosec G304 -- our cache directory
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() != size {
		return false, nil
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return false, nil
	}
	return hex.EncodeToString(h.Sum(nil)) == sha, nil
}

// LinkOrCopy puts src at dst: a hard link when the file system allows it,
// else a copy, readable by the tools container (sharedMode).
func LinkOrCopy(src, dst string) error {
	if err := os.Link(src, dst); err == nil {
		return os.Chmod(dst, sharedMode) // #nosec G302 -- see sharedMode
	}
	in, err := os.Open(src) // #nosec G304 -- a cache file
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- our work directory
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(dst)
		return err
	}
	return os.Chmod(dst, sharedMode) // #nosec G302 -- see sharedMode
}
