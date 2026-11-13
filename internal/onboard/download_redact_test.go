package onboard

// A download failure must never carry the presigned URL (signature,
// credential) in its message: the CLI prints it and posts it as the
// session's failed event.

import (
	"context"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestFetchErrorDoesNotLeakPresignedURL(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close() // nothing listens: connection refused
	oldA, oldB := DownloadAttempts, DownloadBackoff
	DownloadAttempts, DownloadBackoff = 2, time.Millisecond
	t.Cleanup(func() { DownloadAttempts, DownloadBackoff = oldA, oldB })

	url := "http://" + addr + "/builds/b1/installer.iso?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIDEXAMPLE%2F20261105%2Fauto%2Fs3%2Faws4_request&X-Amz-Signature=5ec7e75ec7e75ec7e75ec7e7"
	err = Fetch(context.Background(), &http.Client{}, url, 4096, strings.Repeat("0", 64), reviewSink{}, 0, nil)
	if err == nil {
		t.Fatal("expected a failure")
	}
	if strings.Contains(err.Error(), "X-Amz-Signature") || strings.Contains(err.Error(), "5ec7e75e") {
		t.Fatalf("download error carries the presigned URL:\n%s", err)
	}
}

type reviewSink struct{}

func (reviewSink) WriteAt(p []byte, _ int64) (int, error) { return len(p), nil }
func (reviewSink) ReadAt(p []byte, _ int64) (int, error)  { return len(p), nil }
