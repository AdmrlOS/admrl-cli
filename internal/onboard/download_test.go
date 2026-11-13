package onboard

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type isoServer struct {
	data      []byte
	ranges    bool  // honour Range
	cutAfter  int64 // close the first response after this many bytes (0: never)
	status    int   // fixed error status
	requests  atomic.Int32
	mu        sync.Mutex
	gotRanges []string
}

func (s *isoServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	n := s.requests.Add(1)
	if r.Header.Get("Authorization") != "" {
		http.Error(w, "credentials sent to the presigned URL", 400)
		return
	}
	if s.status != 0 {
		w.WriteHeader(s.status)
		return
	}
	s.mu.Lock()
	s.gotRanges = append(s.gotRanges, r.Header.Get("Range"))
	s.mu.Unlock()
	start := int64(0)
	if rg := r.Header.Get("Range"); rg != "" && s.ranges {
		v, err := strconv.ParseInt(strings.TrimSuffix(strings.TrimPrefix(rg, "bytes="), "-"), 10, 64)
		if err != nil || v >= int64(len(s.data)) {
			w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
			return
		}
		start = v
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", v, len(s.data)-1, len(s.data)))
		w.Header().Set("Content-Length", strconv.Itoa(len(s.data)-int(v)))
		w.WriteHeader(http.StatusPartialContent)
	} else {
		w.Header().Set("Content-Length", strconv.Itoa(len(s.data)))
		w.WriteHeader(http.StatusOK)
	}
	body := s.data[start:]
	if n == 1 && s.cutAfter > 0 && int64(len(body)) > s.cutAfter {
		_, _ = w.Write(body[:s.cutAfter])
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		if hj, ok := w.(http.Hijacker); ok {
			if c, _, err := hj.Hijack(); err == nil {
				_ = c.Close()
			}
		}
		return
	}
	_, _ = w.Write(body)
}

func payload(n int) ([]byte, string) {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7 + i/251)
	}
	s := sha256.Sum256(b)
	return b, hex.EncodeToString(s[:])
}

type memSink struct{ b []byte }

func (m *memSink) WriteAt(p []byte, off int64) (int, error) {
	if need := int(off) + len(p); need > len(m.b) {
		m.b = append(m.b, make([]byte, need-len(m.b))...)
	}
	return copy(m.b[off:], p), nil
}

func (m *memSink) ReadAt(p []byte, off int64) (int, error) {
	if int(off)+len(p) > len(m.b) {
		return 0, errors.New("short")
	}
	return copy(p, m.b[off:]), nil
}

func fastDownload(t *testing.T) {
	old := DownloadBackoff
	DownloadBackoff = time.Millisecond
	t.Cleanup(func() { DownloadBackoff = old })
}

func TestFetchResumesAfterCut(t *testing.T) {
	fastDownload(t)
	data, sum := payload(3<<20 + 17)
	s := &isoServer{data: data, ranges: true, cutAfter: 1 << 20}
	srv := httptest.NewServer(s)
	defer srv.Close()
	dst := &memSink{}
	var last int64
	err := Fetch(context.Background(), srv.Client(), srv.URL+"/iso?X-Sig=abc", int64(len(data)), strings.ToUpper(sum), dst, 0,
		func(done, total int64) { last = done })
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(dst.b, data) || last != int64(len(data)) {
		t.Fatal("content or progress differs")
	}
	if s.requests.Load() < 2 || !strings.HasPrefix(s.gotRanges[len(s.gotRanges)-1], "bytes=") {
		t.Fatalf("no resume: %v", s.gotRanges)
	}
}

func TestFetchResumesEarlierRun(t *testing.T) {
	data, sum := payload(1 << 20)
	s := &isoServer{data: data, ranges: true}
	srv := httptest.NewServer(s)
	defer srv.Close()
	dst := &memSink{b: append([]byte(nil), data[:300000]...)}
	if err := Fetch(context.Background(), srv.Client(), srv.URL, int64(len(data)), sum, dst, 300000, nil); err != nil {
		t.Fatal(err)
	}
	if s.gotRanges[0] != "bytes=300000-" || !bytes.Equal(dst.b, data) {
		t.Fatalf("ranges %v", s.gotRanges)
	}
	// Already complete: no request at all.
	n := s.requests.Load()
	if err := Fetch(context.Background(), srv.Client(), srv.URL, int64(len(data)), sum, dst, int64(len(data)), nil); err != nil || s.requests.Load() != n {
		t.Fatalf("complete file re-fetched: %v", err)
	}
}

func TestFetchServerIgnoresRange(t *testing.T) {
	data, sum := payload(500000)
	s := &isoServer{data: data, ranges: false}
	srv := httptest.NewServer(s)
	defer srv.Close()
	dst := &memSink{b: bytes.Repeat([]byte{0xff}, 1000)} // stale prefix from an older build
	if err := Fetch(context.Background(), srv.Client(), srv.URL, int64(len(data)), sum, dst, 1000, nil); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(dst.b[:len(data)], data) {
		t.Fatal("restart did not overwrite the prefix")
	}
}

func TestFetchStalePrefixFailsChecksum(t *testing.T) {
	data, sum := payload(500000)
	srv := httptest.NewServer(&isoServer{data: data, ranges: true})
	defer srv.Close()
	dst := &memSink{b: bytes.Repeat([]byte{0xff}, 1000)}
	err := Fetch(context.Background(), srv.Client(), srv.URL, int64(len(data)), sum, dst, 1000, nil)
	if !errors.Is(err, ErrChecksum) {
		t.Fatalf("err=%v", err)
	}
}

func TestFetchPermanentAndLimits(t *testing.T) {
	fastDownload(t)
	data, sum := payload(10000)
	s := &isoServer{status: http.StatusForbidden}
	srv := httptest.NewServer(s)
	defer srv.Close()
	err := Fetch(context.Background(), srv.Client(), srv.URL, 10000, sum, &memSink{}, 0, nil)
	if err == nil || !strings.Contains(err.Error(), "expired") || s.requests.Load() != 1 {
		t.Fatalf("403: %v after %d requests", err, s.requests.Load())
	}
	s.status = http.StatusBadGateway
	s.requests.Store(0)
	if err := Fetch(context.Background(), srv.Client(), srv.URL, 10000, sum, &memSink{}, 0, nil); err == nil || int(s.requests.Load()) != DownloadAttempts {
		t.Fatalf("502: %v after %d", err, s.requests.Load())
	}
	big := httptest.NewServer(&isoServer{data: data, ranges: true})
	defer big.Close()
	if err := Fetch(context.Background(), big.Client(), big.URL, 5000, sum, &memSink{}, 0, nil); err == nil || !strings.Contains(err.Error(), "larger") {
		t.Fatalf("oversize: %v", err)
	}
	if err := Fetch(context.Background(), big.Client(), big.URL, 0, sum, &memSink{}, 0, nil); err == nil {
		t.Fatal("unknown size accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := Fetch(ctx, big.Client(), big.URL, 10000, sum, &memSink{}, 0, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled: %v", err)
	}
}

// A request that stops sending is given up after DownloadStall and the
// next one resumes with a Range. The server stalls every request without a
// Range, so the download can only finish by resuming: the test does not
// depend on how many attempts a loaded machine needs (a short stall timer
// can also cut a slow healthy attempt, which the next one resumes).
func TestFetchStallResumes(t *testing.T) {
	fastDownload(t)
	oldStall := DownloadStall
	DownloadStall = 100 * time.Millisecond
	t.Cleanup(func() { DownloadStall = oldStall })
	data, sum := payload(1 << 20)
	var n atomic.Int32
	var mu sync.Mutex
	var ranges []string
	release := make(chan struct{})
	defer close(release)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		mu.Lock()
		ranges = append(ranges, r.Header.Get("Range"))
		mu.Unlock()
		if r.Header.Get("Range") == "" {
			w.Header().Set("Content-Length", strconv.Itoa(len(data)))
			_, _ = w.Write(data[:1000])
			w.(http.Flusher).Flush()
			select { // stall until the client gives up (or the test ends)
			case <-r.Context().Done():
			case <-release:
			}
			return
		}
		http.ServeContent(w, r, "iso", time.Time{}, bytes.NewReader(data))
	}))
	defer srv.Close()
	dst := &memSink{}
	if err := Fetch(context.Background(), srv.Client(), srv.URL, int64(len(data)), sum, dst, 0, nil); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	resumed := false
	for _, r := range ranges {
		resumed = resumed || r == "bytes=1000-"
	}
	if n.Load() < 2 || !resumed || !bytes.Equal(dst.b, data) {
		t.Fatalf("requests %d, ranges %q", n.Load(), ranges)
	}
}
