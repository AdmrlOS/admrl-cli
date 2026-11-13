package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/qdynamicsco/admrl-cli/pkg/api"
)

// fakeRateWait replaces the wait between rate-limit retries and records it.
func fakeRateWait(t *testing.T) *[]time.Duration {
	t.Helper()
	var waits []time.Duration
	old := exitRateWait
	exitRateWait = func(_ context.Context, d time.Duration) bool { waits = append(waits, d); return true }
	t.Cleanup(func() { exitRateWait = old })
	return &waits
}

// limitFirst answers the first n calls with the backend's 429 (retryAfter ""
// leaves the header out), then the plan.
func limitFirst(x *exitAPI, key string, n int32, retryAfter, code string) *atomic.Int32 {
	var calls atomic.Int32
	x.on(key, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if calls.Add(1) <= n {
			if retryAfter != "" {
				w.Header().Set("Retry-After", retryAfter)
			}
			w.WriteHeader(http.StatusTooManyRequests)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": code})
			return
		}
		w.WriteHeader(200)
		_, _ = w.Write([]byte(planOK))
	})
	return &calls
}

func TestExitRateLimitWaitsRetryAfterAndRetries(t *testing.T) {
	waits := fakeRateWait(t)
	x := newExitAPI(t, xs("idle"))
	limitFirst(x, "POST "+exitPath+"/plan", 1, "2", "rate_limited")
	code, out, e := exitCLI(t, "", "device", "exit", exitNameArg, "--plan")
	if code != 0 || !strings.Contains(out, "Plan only") {
		t.Fatalf("exit %d\n%s\n%s", code, out, e)
	}
	if len(*waits) != 1 || (*waits)[0] != 2*time.Second {
		t.Fatalf("waits %v, want [2s]", *waits)
	}
	if got := strings.Count(e, "waiting 2 s (device rate limit)"); got != 1 {
		t.Fatalf("want one wait line on stderr, got %d: %q", got, e)
	}
	if n := len(x.requests("POST", exitPath+"/plan")); n != 2 {
		t.Fatalf("%d plan requests, want 2", n)
	}
}

func TestExitRateLimitDefaultsToFiveSecondsAndCaps(t *testing.T) {
	for _, c := range []struct {
		retryAfter string
		want       time.Duration
		line       string
	}{
		{"", 5 * time.Second, "waiting 5 s (device rate limit)"},
		{"junk", 5 * time.Second, "waiting 5 s (device rate limit)"},
		{"120", 30 * time.Second, "waiting 30 s (device rate limit)"},
	} {
		waits := fakeRateWait(t)
		x := newExitAPI(t, xs("idle"))
		limitFirst(x, "POST "+exitPath+"/plan", 1, c.retryAfter, "rate_limited")
		code, _, e := exitCLI(t, "", "device", "exit", exitNameArg, "--plan")
		if code != 0 || len(*waits) != 1 || (*waits)[0] != c.want || !strings.Contains(e, c.line) {
			t.Errorf("Retry-After %q: exit %d waits %v stderr %q", c.retryAfter, code, *waits, e)
		}
	}
}

// The case found live: the plan, then the restore (which plans and arms)
// two seconds later. The plan and the arm are both limited once.
func TestExitRestoreAfterPlanSucceedsThroughRateLimit(t *testing.T) {
	waits := fakeRateWait(t)
	x := newExitAPI(t, restoreStates()...)
	plans := limitFirst(x, "POST "+exitPath+"/plan", 1, "1", "rate_limited")
	var arms atomic.Int32
	x.on("POST "+exitPath, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if arms.Add(1) == 1 {
			w.WriteHeader(http.StatusTooManyRequests)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "rate_limited"})
			return
		}
		w.WriteHeader(202)
		_ = json.NewEncoder(w).Encode(envelope(xs("armed", "url_redacted", "", "sha256", "")))
	})
	code, out, e := exitCLI(t, "", "device", "exit", exitNameArg, "--restore", "--yes")
	if code != 0 || !strings.Contains(out, "Written. edge-1 has its previous OS back") {
		t.Fatalf("exit %d\n%s\n%s", code, out, e)
	}
	if plans.Load() != 2 || arms.Load() != 2 {
		t.Fatalf("plan calls %d, arm calls %d, want 2 and 2", plans.Load(), arms.Load())
	}
	if len(*waits) != 2 || (*waits)[0] != time.Second || (*waits)[1] != 5*time.Second {
		t.Fatalf("waits %v, want [1s 5s]", *waits)
	}
}

func TestExitRateLimitGivesUpAfterThreeRetries(t *testing.T) {
	waits := fakeRateWait(t)
	x := newExitAPI(t, xs("idle"))
	limitFirst(x, "POST "+exitPath+"/plan", 100, "1", "rate_limited")
	code, out, e := exitCLI(t, "", "device", "exit", exitNameArg, "--plan")
	if code != 1 || out != "" {
		t.Fatalf("exit %d\n%s\n%s", code, out, e)
	}
	if !strings.Contains(e, "restore plan of device edge-1: rate_limited") {
		t.Fatalf("the existing message is gone: %q", e)
	}
	if n := len(x.requests("POST", exitPath+"/plan")); n != 4 || len(*waits) != 3 {
		t.Fatalf("%d requests, %d waits; want 4 and 3", n, len(*waits))
	}
}

func TestExitRateLimitOnlyRetriesRateLimited(t *testing.T) {
	cases := []struct {
		name   string
		status int
		code   string
	}{
		{"offline", http.StatusServiceUnavailable, "device_offline"},
		{"conflict", http.StatusConflict, "wrong_phase"},
		{"429 of another kind", http.StatusTooManyRequests, "quota_exceeded"},
		{"server error", http.StatusInternalServerError, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			waits := fakeRateWait(t)
			x := newExitAPI(t, xs("idle"))
			x.errorOn("POST "+exitPath+"/plan", c.status, c.code, "no")
			code, _, e := exitCLI(t, "", "device", "exit", exitNameArg, "--plan")
			if code == 0 {
				t.Fatalf("succeeded: %q", e)
			}
			if n := len(x.requests("POST", exitPath+"/plan")); n != 1 || len(*waits) != 0 {
				t.Fatalf("%d requests, waits %v; want 1 and none", n, *waits)
			}
			if strings.Contains(e, "device rate limit") {
				t.Fatalf("printed a wait line: %q", e)
			}
		})
	}
}

// --status and the other calls share the retry.
func TestExitRateLimitAppliesToStatus(t *testing.T) {
	waits := fakeRateWait(t)
	x := newExitAPI(t, xs("idle"))
	var gets atomic.Int32
	x.on("GET "+exitPath, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if gets.Add(1) == 1 {
			w.Header().Set("Retry-After", "3")
			w.WriteHeader(http.StatusTooManyRequests)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "rate_limited"})
			return
		}
		_ = json.NewEncoder(w).Encode(envelope(xs("idle")))
	})
	code, out, e := exitCLI(t, "", "device", "exit", exitNameArg, "--status")
	if code != 0 || !strings.Contains(out, "No exit in progress on edge-1.") || len(*waits) != 1 || (*waits)[0] != 3*time.Second {
		t.Fatalf("exit %d waits %v\n%s\n%s", code, *waits, out, e)
	}
}

func TestExitRateLimitStopsWaitingWhenCancelled(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Retry-After", "30")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":"rate_limited"}`))
	}))
	defer srv.Close()
	var errb bytes.Buffer
	r := &exitRun{e: &Env{stderr: &errb}, c: &api.Client{BaseURL: srv.URL, HTTP: srv.Client()}, id: testDevice}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	start := time.Now()
	_, err := r.raw(ctx, &api.Request{Method: http.MethodGet, Path: r.path("")})
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("waited %v after the cancel", took)
	}
	if !api.IsStatus(err, http.StatusTooManyRequests) || calls.Load() != 1 {
		t.Fatalf("err %v, %d calls; want the 429 and one call", err, calls.Load())
	}
	if !strings.Contains(errb.String(), "waiting 30 s (device rate limit)") {
		t.Fatalf("stderr %q", errb.String())
	}
}

// A device Admiral no longer has (a finished exit or restore removes it)
// is the normal end, so --status says so and exits 0.
func TestExitStatusOfRemovedDevice(t *testing.T) {
	notFound := map[string]any{"success": false, "message": "Resource not found"}
	for _, arg := range []string{exitNameArg, testDevice} {
		x := newExitAPI(t, xs("idle"))
		x.json("GET "+exitPath, 404, notFound)
		if arg == exitNameArg { // a name no longer lists
			x.json("GET /v1/devices", 200, map[string]any{"code": 200, "data": []any{}, "pagination": map[string]any{"totalPages": 1}})
		}
		code, out, e := exitCLI(t, "", "device", "exit", arg, "--status")
		want := arg + " is not registered: a finished exit (or restore) removes the device from Admiral; if you just ran one, it completed."
		if code != 0 || strings.TrimSpace(out) != want || e != "" {
			t.Errorf("%s: exit %d\nstdout %q\nstderr %q", arg, code, out, e)
		}
	}

	// -o keeps stdout clean for scripts.
	x := newExitAPI(t, xs("idle"))
	x.json("GET "+exitPath, 404, notFound)
	code, out, e := exitCLI(t, "", "device", "exit", exitNameArg, "--status", "-o", "json")
	if code != 0 || out != "" || !strings.Contains(e, "edge-1 is not registered") {
		t.Errorf("-o json: exit %d\nstdout %q\nstderr %q", code, out, e)
	}

	// Other commands still report the 404.
	x = newExitAPI(t, xs("idle"))
	x.json("POST "+exitPath+"/abort", 404, notFound)
	code, _, e = exitCLI(t, "", "device", "exit", exitNameArg, "--abort", "--yes")
	if code == 0 || !strings.Contains(e, "not found") {
		t.Errorf("--abort on a missing device: exit %d %q", code, e)
	}
}
