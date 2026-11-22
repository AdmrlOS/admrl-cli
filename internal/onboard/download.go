package onboard

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	neturl "net/url"
	"strconv"
	"strings"
	"time"
)

// Download tunables, replaced by tests.
var (
	DownloadAttempts = 8
	DownloadBackoff  = 2 * time.Second
	// DownloadStall ends an attempt that received nothing for this long; the
	// next attempt resumes.
	DownloadStall = 60 * time.Second
)

// ErrChecksum means the downloaded bytes do not hash to the expected sha256.
var ErrChecksum = errors.New("checksum mismatch")

// Sink is where a download lands: a file or a raw device region.
type Sink interface {
	io.WriterAt
	io.ReaderAt
}

// Fetch downloads url into dst[0:size) and checks the sha256. have bytes
// already in dst (an earlier, interrupted run) are re-hashed and the rest
// is fetched with a Range request; a server that ignores the range restarts
// the download from zero. Transient failures resume where they stopped.
// The URL is presigned: no credentials are sent and it is never printed.
// Every error Fetch returns has the URL reduced to scheme://host/path, so
// callers can print or report it (the session's failed event) safely.
func Fetch(ctx context.Context, hc *http.Client, url string, size int64, sha string, dst Sink, have int64, progress func(done, total int64)) error {
	return redactURLError(fetch(ctx, hc, url, size, sha, dst, have, progress), url)
}

// redactedError carries a message with the presigned URL removed; Unwrap
// keeps errors.Is/As working (ErrChecksum, context errors).
type redactedError struct {
	msg string
	err error
}

func (e *redactedError) Error() string { return e.msg }
func (e *redactedError) Unwrap() error { return e.err }

// redactURLError replaces every occurrence of raw (and its query string)
// in err's message with RedactURL(raw).
func redactURLError(err error, raw string) error {
	if err == nil || raw == "" {
		return err
	}
	msg := err.Error()
	safe := RedactURL(raw)
	out := strings.ReplaceAll(msg, raw, safe)
	if i := strings.IndexByte(raw, '?'); i >= 0 && i+1 < len(raw) {
		out = strings.ReplaceAll(out, raw[i+1:], "[redacted]")
	}
	if out == msg {
		return err
	}
	return &redactedError{msg: out, err: err}
}

// RedactURL returns scheme://host/path: no userinfo, query or fragment.
func RedactURL(raw string) string {
	u, err := neturl.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "[redacted url]"
	}
	return u.Scheme + "://" + u.Host + u.EscapedPath()
}

func fetch(ctx context.Context, hc *http.Client, url string, size int64, sha string, dst Sink, have int64, progress func(done, total int64)) error {
	if size <= 0 {
		return errors.New("download size unknown")
	}
	sha = strings.ToLower(sha)
	if have < 0 || have > size {
		have = 0
	}
	h := sha256.New()
	if have > 0 {
		if _, err := io.Copy(h, io.NewSectionReader(dst, 0, have)); err != nil {
			have = 0
			h.Reset()
		}
	}
	var lastErr error
	for attempt := 0; attempt < DownloadAttempts; attempt++ {
		if have == size {
			break
		}
		if attempt > 0 {
			t := time.NewTimer(DownloadBackoff)
			select {
			case <-ctx.Done():
				t.Stop()
				return ctx.Err()
			case <-t.C:
			}
		}
		n, restart, err := fetchOnce(ctx, hc, url, size, have, h, dst, progress)
		if restart { // fetchOnce already reset the hash
			have = 0
		}
		have += n
		if err == nil && have == size {
			break
		}
		if err == nil {
			err = io.ErrUnexpectedEOF // the body ended early
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var pe permanentError
		if errors.As(err, &pe) {
			return pe.err
		}
		if err != nil {
			lastErr = err
			attempt = attemptAfterProgress(attempt, n)
		}
	}
	if have != size {
		if lastErr == nil {
			lastErr = errors.New("incomplete")
		}
		return fmt.Errorf("download stopped at %d of %d bytes: %w", have, size, lastErr)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != sha {
		return fmt.Errorf("%w: got %s, want %s", ErrChecksum, got, sha)
	}
	return nil
}

// attemptAfterProgress gives a retry back when the failed attempt still
// moved the download forward, so a slow link with many resets finishes.
func attemptAfterProgress(attempt int, n int64) int {
	if n > 0 {
		return attempt - 1
	}
	return attempt
}

// StatusError is a download answered with an unusable HTTP status. Its
// message is the historical one; callers that know more (the link's expiry,
// the release it belongs to) classify it with errors.As.
type StatusError struct {
	Status  int
	Refused bool // 403, 404 or 410: expired link, or the object is gone
	// StoreCode is the <Code> of an S3/R2 XML error body (NoSuchKey,
	// AccessDenied, ...); empty when the body was not one.
	StoreCode string
}

func (e *StatusError) Error() string {
	if e.Refused {
		return fmt.Sprintf("download refused (HTTP %d): the download link may have expired; run the command again", e.Status)
	}
	return fmt.Sprintf("download: HTTP %d", e.Status)
}

// storeErrorCode reads the <Code> of an S3-style XML error body.
func storeErrorCode(r io.Reader) string {
	b, _ := io.ReadAll(io.LimitReader(r, 4096))
	var x struct {
		XMLName xml.Name `xml:"Error"`
		Code    string   `xml:"Code"`
	}
	if xml.Unmarshal(b, &x) != nil {
		return ""
	}
	return strings.TrimSpace(x.Code)
}

type permanentError struct{ err error }

func (p permanentError) Error() string { return p.err.Error() }

func fetchOnce(ctx context.Context, hc *http.Client, url string, size, have int64, h hash.Hash, dst Sink, progress func(int64, int64)) (n int64, restart bool, err error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stall := time.AfterFunc(DownloadStall, cancel)
	defer stall.Stop()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, false, permanentError{fmt.Errorf("download: %w", err)}
	}
	if have > 0 {
		req.Header.Set("Range", "bytes="+strconv.FormatInt(have, 10)+"-")
	}
	resp, err := hc.Do(req)
	if err != nil {
		return 0, false, err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusPartialContent && have > 0:
		if !strings.HasPrefix(resp.Header.Get("Content-Range"), "bytes "+strconv.FormatInt(have, 10)+"-") {
			return 0, false, fmt.Errorf("download: unexpected Content-Range %q", resp.Header.Get("Content-Range"))
		}
	case resp.StatusCode == http.StatusOK:
		if have > 0 {
			restart, have = true, 0
			h.Reset()
		}
	case resp.StatusCode == http.StatusRequestedRangeNotSatisfiable:
		h.Reset()
		return 0, true, errors.New("download: the server refused the resume range")
	case resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone:
		return 0, false, permanentError{&StatusError{Status: resp.StatusCode, Refused: true, StoreCode: storeErrorCode(resp.Body)}}
	default:
		return 0, false, &StatusError{Status: resp.StatusCode}
	}
	buf := make([]byte, 1<<20)
	off := have
	for {
		k, rerr := resp.Body.Read(buf)
		stall.Reset(DownloadStall)
		if k > 0 {
			if off+int64(k) > size {
				return n, restart, permanentError{fmt.Errorf("download is larger than the expected %d bytes", size)}
			}
			if _, werr := dst.WriteAt(buf[:k], off); werr != nil {
				return n, restart, permanentError{fmt.Errorf("write staged file: %w", werr)}
			}
			h.Write(buf[:k])
			off += int64(k)
			n += int64(k)
			if progress != nil {
				progress(off, size)
			}
		}
		if rerr == io.EOF {
			return n, restart, nil
		}
		if rerr != nil {
			return n, restart, rerr
		}
	}
}
