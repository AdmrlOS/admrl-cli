package board

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const (
	downloadTimeout = 2 * time.Minute // applied when the client has none; every board blob is at most 4 MiB
	maxRedirects    = 10
)

// HTTPClient returns a copy of client (the caller's is never mutated; nil
// is http.DefaultClient) for board downloads: downloadTimeout when it sets
// none, and a redirect policy that enforces the hop limit first, then HTTPS
// only and no userinfo, then any CheckRedirect the caller already had.
func HTTPClient(client *http.Client) *http.Client {
	if client == nil {
		client = http.DefaultClient
	}
	c := *client
	if c.Timeout == 0 {
		c.Timeout = downloadTimeout
	}
	oldCheck := client.CheckRedirect
	c.CheckRedirect = func(r *http.Request, via []*http.Request) error {
		if len(via) >= maxRedirects {
			return errors.New("too many board redirects")
		}
		if r.URL.Scheme != "https" || r.URL.Hostname() == "" || r.URL.User != nil || r.URL.Fragment != "" {
			return errors.New("insecure board redirect")
		}
		if oldCheck != nil {
			return oldCheck(r, via)
		}
		return nil
	}
	return &c
}

// Download fetches one board blob into a new file in dir and returns its
// path: HTTPS without credentials or fragment, raw HTTP 200 bytes (no
// content encoding), exactly size bytes (at most max) with sha256 hash. A
// failure leaves no file.
func Download(ctx context.Context, client *http.Client, dir, raw, hash string, size, max int64) (path string, err error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || strings.Contains(raw, "#") {
		return "", errors.New("board URL must use HTTPS without credentials or fragment")
	}
	if size <= 0 || size > max || !validDigest(hash) {
		return "", errors.New("invalid board blob bound")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := HTTPClient(client).Do(req)
	if err != nil {
		return "", errors.New("board download failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Uncompressed || resp.Header.Get("Content-Encoding") != "" && resp.Header.Get("Content-Encoding") != "identity" {
		return "", errors.New("board download requires raw HTTP 200 bytes")
	}
	if resp.ContentLength >= 0 && resp.ContentLength != size {
		return "", errors.New("board content length mismatch")
	}
	f, err := os.CreateTemp(dir, "board-blob-")
	if err != nil {
		return "", err
	}
	defer func() {
		if err != nil {
			os.Remove(f.Name())
		}
	}()
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, size+1))
	if err = errors.Join(copyErr, f.Close()); err != nil {
		return "", err
	}
	if n != size || hex.EncodeToString(h.Sum(nil)) != hash {
		return "", errors.New("board size or checksum mismatch")
	}
	return f.Name(), nil
}

func validDigest(value string) bool {
	b, err := hex.DecodeString(value)
	return err == nil && len(b) == sha256.Size && hex.EncodeToString(b) == value
}

// BoundedRegular reads path, which must be a regular file (no symlink) of
// 1..limit bytes that does not change while it is read.
func BoundedRegular(path string, limit int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > limit {
		return nil, errors.New("input must be a bounded regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(info, actual) {
		return nil, errors.New("input changed while opening")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) != info.Size() || int64(len(data)) > limit {
		return nil, errors.New("input changed or exceeded bound")
	}
	return data, nil
}

// exactBlob refuses data that is not exactly size bytes with sha256 hash.
func exactBlob(data []byte, hash string, size int64) error {
	digest := sha256.Sum256(data)
	if int64(len(data)) != size || hex.EncodeToString(digest[:]) != hash {
		return errors.New("verified board file changed")
	}
	return nil
}
