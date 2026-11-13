//go:build linux

package cli

// Regression (host review M2), through the real command: the installer
// download fails (nothing listens), and the presigned URL with its
// signature must not land on stderr or in the failed event posted to the
// backend (stored in the session and shown in the dashboard).

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/qdynamicsco/admrl-cli/internal/onboard"
)

func TestOnboardDownloadFailureDoesNotLeakURL(t *testing.T) {
	f := newOnboardFixture(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := l.Addr().String()
	_ = l.Close()
	const sig = "X-Amz-Signature=5ec7e75ec7e75ec7e75ec7e7"
	presigned := "http://" + dead + "/builds/b1/installer.iso?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Expires=900&" + sig
	// The real fake API, but the ready build points at the dead URL.
	inner := f.api
	f.api.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" && strings.HasSuffix(r.URL.Path, "/build") {
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "msg": "ok", "code": 200, "data": map[string]any{
				"build_id": "b1", "status": "ready", "download": map[string]any{"url": presigned, "sha256": obSHA, "size": 4096}}})
			return
		}
		inner.ServeHTTP(w, r)
	})
	_ = httptest.NewRecorder
	oldA, oldB := onboard.DownloadAttempts, onboard.DownloadBackoff
	onboard.DownloadAttempts, onboard.DownloadBackoff = 2, time.Millisecond
	t.Cleanup(func() { onboard.DownloadAttempts, onboard.DownloadBackoff = oldA, oldB })

	code, out, errs := f.run(t, "", "--token", obToken, "--api", f.api.srv.URL, "--yes")
	t.Logf("exit %d\nstdout:\n%s\nstderr:\n%s", code, out, errs)
	leaked := []string{}
	if strings.Contains(errs+out, sig) {
		leaked = append(leaked, "terminal output")
	}
	f.api.mu.Lock()
	for _, e := range f.api.events {
		if m, _ := e["message"].(string); strings.Contains(m, "X-Amz-") {
			leaked = append(leaked, "event "+e["status"].(string)+": "+m)
		}
	}
	f.api.mu.Unlock()
	if len(leaked) > 0 {
		t.Fatalf("presigned installer URL leaked to: %s", strings.Join(leaked, " | "))
	}
}
