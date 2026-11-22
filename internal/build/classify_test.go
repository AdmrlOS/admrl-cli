package build

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/qdynamicsco/admrl-cli/internal/onboard"
)

func xmlError(code string) string {
	return `<?xml version="1.0" encoding="UTF-8"?><Error><Code>` + code + `</Code><Message>x</Message></Error>`
}

// TestClassifyDownload drives the real cache download against a store that
// answers with a fixed status and body, and checks what the user is told.
func TestClassifyDownload(t *testing.T) {
	oldAttempts, oldBackoff := onboard.DownloadAttempts, onboard.DownloadBackoff
	onboard.DownloadAttempts, onboard.DownloadBackoff = 2, time.Millisecond
	t.Cleanup(func() { onboard.DownloadAttempts, onboard.DownloadBackoff = oldAttempts, oldBackoff })

	now := time.Date(2026, 11, 23, 10, 0, 0, 0, time.UTC)
	future, past := now.Add(time.Hour), now.Add(-time.Minute)
	sha := strings.Repeat("a", 64)
	unavailable := "the release media for board x86 (iso, version 1.2.3) is unavailable on the server"

	cases := []struct {
		name    string
		status  int
		body    string
		expires time.Time
		want    []string // all must appear
		not     []string // none may appear
	}{
		{"404 before expiry", 404, "", future, []string{unavailable, "admrl build boards", "try again later"}, []string{"expired"}},
		{"404 NoSuchKey before expiry", 404, xmlError("NoSuchKey"), future, []string{unavailable}, []string{"expired"}},
		{"403 NoSuchKey before expiry", 403, xmlError("NoSuchKey"), future, []string{unavailable, "admrl build boards"}, []string{"expired"}},
		{"403 AccessDenied before expiry", 403, xmlError("AccessDenied"), future, []string{unavailable, "try again later"}, []string{"expired"}},
		{"404 no expiry in index", 404, "", time.Time{}, []string{unavailable}, []string{"expired"}},
		{"403 other code before expiry keeps wording", 403, xmlError("SignatureDoesNotMatch"), future, []string{"download refused (HTTP 403)", "may have expired"}, []string{"unavailable"}},
		{"403 no body before expiry keeps wording", 403, "", future, []string{"download refused (HTTP 403)"}, []string{"unavailable"}},
		{"410 before expiry keeps wording", 410, "", future, []string{"download refused (HTTP 410)"}, []string{"unavailable"}},
		{"404 after expiry", 404, "", past, []string{"the download links expired at " + past.Format(time.RFC3339), "run the command again"}, []string{"unavailable"}},
		{"403 after expiry", 403, xmlError("AccessDenied"), past, []string{"the download links expired at", "run the command again"}, []string{"unavailable"}},
		{"410 after expiry", 410, "", past, []string{"the download links expired at"}, []string{"unavailable"}},
		{"500 before expiry keeps wording", 500, "", future, []string{"download: HTTP 500"}, []string{"unavailable", "expired"}},
		{"500 after expiry keeps wording", 500, "", past, []string{"download: HTTP 500"}, []string{"unavailable", "expired"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(c.status)
				fmt.Fprint(w, c.body)
			}))
			defer srv.Close()
			cache := &Cache{Dir: t.TempDir(), HTTP: srv.Client()}
			_, err := cache.Get(context.Background(), srv.URL+"/m.iso?sig=secret", sha, 100, nil)
			if err == nil {
				t.Fatal("download succeeded")
			}
			ref := ReleaseRef{Board: "x86", Format: "iso", What: "media", Version: "1.2.3", Expires: c.expires}
			got := ClassifyDownload(err, ref, now).Error()
			for _, w := range c.want {
				if !strings.Contains(got, w) {
					t.Errorf("%q does not contain %q", got, w)
				}
			}
			for _, n := range c.not {
				if strings.Contains(got, n) {
					t.Errorf("%q must not contain %q", got, n)
				}
			}
			if strings.Contains(got, "secret") {
				t.Errorf("message leaks the signed URL: %q", got)
			}
		})
	}
}

func TestClassifyDownloadPassThrough(t *testing.T) {
	if ClassifyDownload(nil, ReleaseRef{}, time.Now()) != nil {
		t.Error("nil")
	}
	e := fmt.Errorf("disk full")
	if ClassifyDownload(e, ReleaseRef{Expires: time.Now().Add(-time.Hour)}, time.Now()) != e {
		t.Error("non-HTTP errors must pass through unchanged")
	}
}
