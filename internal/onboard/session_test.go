package onboard

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/qdynamicsco/admrl-cli/pkg/api"
)

const (
	testToken  = "aot_abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqr"
	testSecret = "aos_zyxwvutsrqponmlkjihgfedcba765432zyxwvutsrqponmlkji"
	testSessID = "6a0d8c6e-5b7f-4c41-9d0e-1a2b3c4d5e6f"
)

// fakeOnboardAPI implements the contract-5 machine routes with the
// backend's HTTPRes envelope.
type fakeOnboardAPI struct {
	mu       sync.Mutex
	builds   []BuildStatus // GET answers in order, the last repeats
	gets     int
	starts   []map[string]any
	buildReq []map[string]string
	events   []map[string]any
}

func envelope(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"success": status < 300, "msg": "ok", "message": "ok", "code": status, "data": data})
}

func (f *fakeOnboardAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	auth := r.Header.Get("Authorization")
	if r.Header.Get("X-Organization-ID") != "" || r.URL.RawQuery != "" {
		envelope(w, 400, nil)
		return
	}
	switch {
	case r.Method == "POST" && r.URL.Path == "/v1/onboard/start":
		if auth != "Bearer "+testToken {
			w.WriteHeader(401)
			_, _ = w.Write([]byte(`{"code":"onboard_unauthorized"}`))
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.starts = append(f.starts, body)
		envelope(w, 200, map[string]any{"session_id": testSessID, "session_secret": testSecret,
			"profile": map[string]any{"id": "p1", "name": "Line PCs"}, "fleet": map[string]any{"id": "f1", "name": "Plant A"},
			"capture": true, "requires_disk_encryption": false})
		return
	case !strings.HasPrefix(r.URL.Path, "/v1/onboard/sessions/"+testSessID+"/"):
		envelope(w, 404, nil)
		return
	case auth != "Bearer "+testSecret:
		w.WriteHeader(401)
		_, _ = w.Write([]byte(`{"code":"onboard_unauthorized"}`))
		return
	}
	switch r.Method + " " + strings.TrimPrefix(r.URL.Path, "/v1/onboard/sessions/"+testSessID) {
	case "POST /build":
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.buildReq = append(f.buildReq, body)
		envelope(w, 200, map[string]any{"build_id": "b1", "status": "queued"})
	case "GET /build":
		i := min(f.gets, len(f.builds)-1)
		f.gets++
		envelope(w, 200, f.builds[i])
	case "POST /events":
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.events = append(f.events, body)
		envelope(w, 200, map[string]any{"id": testSessID, "status": body["status"]})
	default:
		envelope(w, 404, nil)
	}
}

func newFakeAPI(t *testing.T, builds ...BuildStatus) (*fakeOnboardAPI, *api.Client) {
	t.Helper()
	f := &fakeOnboardAPI{builds: builds}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	c, err := api.New(srv.URL, "admrl-test")
	if err != nil {
		t.Fatal(err)
	}
	c.OrgID = "org-should-not-be-sent"
	return f, c
}

func TestSessionFlow(t *testing.T) {
	old := BuildPollEvery
	BuildPollEvery = time.Millisecond
	t.Cleanup(func() { BuildPollEvery = old })
	ready := BuildStatus{BuildID: "b1", Status: BuildReady, Download: &BuildDownload{URL: "https://dl.example/iso", SHA256: shaA, Size: 123}}
	f, c := newFakeAPI(t, BuildStatus{BuildID: "b1", Status: BuildQueued}, BuildStatus{BuildID: "b1", Status: BuildBuilding},
		BuildStatus{BuildID: "b1", Status: BuildBuilding}, BuildStatus{BuildID: "b1", Status: BuildReady}, ready)
	ctx := context.Background()
	s, err := Start(ctx, c, testToken, HostInfo{Hostname: "line-pc-07", MachineID: "m1", OSRelease: "Ubuntu", Arch: "amd64", Board: "x86", Disk: "/dev/nvme0n1", Kernel: "6.8"})
	if err != nil {
		t.Fatal(err)
	}
	if s.ID != testSessID || s.Start.Fleet.Name != "Plant A" || !s.Start.Capture || s.Start.RequiresDiskEncryption {
		t.Fatalf("%+v", s.Start)
	}
	if got := f.starts[0]; got["hostname"] != "line-pc-07" || got["machine_id"] != "m1" || got["disk"] != "/dev/nvme0n1" || len(got) != 7 {
		t.Fatalf("start body %v", got)
	}
	if _, err := s.RequestBuild(ctx, BoardX86Nvidia, "amd64", ""); err != nil {
		t.Fatal(err)
	}
	// x86: exactly board and arch, no board_id (byte-identical to before).
	if f.buildReq[0]["board"] != "x86-nvidia" || f.buildReq[0]["arch"] != "amd64" || len(f.buildReq[0]) != 2 {
		t.Fatalf("build body %v", f.buildReq[0])
	}
	var seen []string
	b, err := s.WaitBuild(ctx, func(b *BuildStatus) { seen = append(seen, b.Status) })
	if err != nil {
		t.Fatal(err)
	}
	// "ready" without a download keeps polling until the link is there.
	if b.Download == nil || b.Download.Size != 123 || strings.Join(seen, ",") != "queued,building,ready" {
		t.Fatalf("%+v %v", b, seen)
	}
	if err := s.Event(ctx, EventStaged, 140, strings.Repeat("x", 600)); err != nil {
		t.Fatal(err)
	}
	ev := f.events[0]
	if ev["status"] != "staged" || ev["percent"] != float64(100) || len(ev["message"].(string)) != 500 {
		t.Fatalf("event %v", ev)
	}
}

func TestSessionErrors(t *testing.T) {
	old := BuildPollEvery
	BuildPollEvery = time.Millisecond
	t.Cleanup(func() { BuildPollEvery = old })
	_, c := newFakeAPI(t, BuildStatus{BuildID: "b1", Status: BuildFailed})
	ctx := context.Background()
	if _, err := Start(ctx, c, "aot_wrongwrongwrongwrongwrong", HostInfo{}); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("bad token: %v", err)
	}
	s, err := Start(ctx, c, testToken, HostInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.WaitBuild(ctx, nil); err == nil || !strings.Contains(err.Error(), "failed") {
		t.Fatalf("failed build: %v", err)
	}
	s.secret = "aos_revoked"
	if _, err := s.WaitBuild(ctx, nil); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("revoked session: %v", err)
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := s.WaitBuild(cctx, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel: %v", err)
	}
}

func TestValidToken(t *testing.T) {
	for tok, ok := range map[string]bool{testToken: true, "aot_short": false, "aos_" + testToken[4:]: false, "aot_ABCDEFGHIJKLMNOPQRSTUV": false, "": false} {
		if ValidToken(tok) != ok {
			t.Errorf("%q", tok)
		}
	}
}
