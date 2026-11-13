package api

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestParseErrorShapes(t *testing.T) {
	cases := []struct {
		status        int
		body          string
		msg, code, dt string
		fields        int
	}{
		{409, `{"message":"resourceVersion mismatch"}`, "resourceVersion mismatch", "", "", 0},
		{400, `{"msg":"bad","data":{"errors":[{"path":"spec.fleet","message":"unknown"},"plain"]}}`, "bad", "", "", 2},
		{503, `{"error":"device_offline","device_id":"d"}`, "device_offline", "device_offline", "", 0},
		{502, `{"error":"device_error","detail":"crun failed"}`, "device_error", "device_error", "crun failed", 0},
		{500, `<html>oops</html>`, "500 Internal Server Error", "", "", 0},
		{404, `not here`, "not here", "", "", 0},
	}
	for _, c := range cases {
		e := ParseError(c.status, []byte(c.body))
		if e.Status != c.status || e.Message != c.msg || e.Code != c.code || e.Detail != c.dt || len(e.Fields) != c.fields {
			t.Errorf("%s -> %+v", c.body, e)
		}
	}
}

func TestUnwrap(t *testing.T) {
	for in, want := range map[string]string{
		`{"message":"ok","data":{"a":1}}`:                                           `{"a":1}`,
		`{"code":200,"msg":"x","data":[1],"pagination":{}}`:                         `[1]`,
		`{"apiVersion":"admrl.co/v1","kind":"Device","data":{"x":1},"message":"m"}`: `{"apiVersion":"admrl.co/v1","kind":"Device","data":{"x":1},"message":"m"}`,
		`{"data":{"a":1}}`: `{"data":{"a":1}}`,
		`[1,2]`:            `[1,2]`,
	} {
		if got := string(Unwrap([]byte(in))); got != want {
			t.Errorf("%s -> %s", in, got)
		}
	}
}

func TestRawHeadersAndStreamIgnoresClientTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(OrgHeader) != "org-1" || r.Header.Get("If-Match") != "rv" || r.Header.Get("Authorization") != "Bearer t" {
			w.WriteHeader(400)
			return
		}
		if r.URL.Path == "/v1/stream" {
			w.(http.Flusher).Flush()
			time.Sleep(300 * time.Millisecond) // longer than the client timeout below
			_, _ = io.WriteString(w, "data: x\n\n")
			return
		}
		if r.Header.Get("Content-Type") != "application/merge-patch+json" || r.URL.RawQuery != "a=1" {
			w.WriteHeader(400)
			return
		}
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer srv.Close()
	c, _ := New(srv.URL, "ua")
	c.Token, c.OrgID = "t", "org-1"
	c.HTTP.Timeout = 100 * time.Millisecond
	h := http.Header{"If-Match": {"rv"}}
	resp, err := c.Raw(context.Background(), &Request{Method: "PATCH", Path: "/v1/x", Query: map[string][]string{"a": {"1"}},
		Header: h, Body: []byte(`{}`), ContentType: "application/merge-patch+json"})
	if err != nil || string(resp.Body) != `{"ok":true}`+"\n" && string(resp.Body) != `{"ok":true}` {
		t.Fatalf("raw: %v %v", resp, err)
	}
	body, _, err := c.Stream(context.Background(), &Request{Method: "GET", Path: "/v1/stream", Header: h})
	if err != nil {
		t.Fatal(err)
	}
	defer body.Close()
	b, err := io.ReadAll(body)
	if err != nil || !strings.Contains(string(b), "data: x") {
		t.Fatalf("stream cut by the client timeout: %q %v", b, err)
	}
}

// A request-level Timeout replaces the client-wide one (scaled down: 50 ms
// stands in for 30 s, 500 ms for 75 s); other requests keep the default.
func TestRawPerRequestTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(150 * time.Millisecond)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()
	c, err := New(srv.URL, "t")
	if err != nil {
		t.Fatal(err)
	}
	c.HTTP.Timeout = 50 * time.Millisecond

	if _, err := c.Raw(context.Background(), &Request{Method: http.MethodPost, Path: "/v1/x"}); err == nil {
		t.Fatal("default-timeout request should have been cut off")
	}
	resp, err := c.Raw(context.Background(), &Request{Method: http.MethodPost, Path: "/v1/x", Timeout: 500 * time.Millisecond})
	if err != nil || resp.Status != http.StatusAccepted {
		t.Fatalf("long request: %v %+v", err, resp)
	}
	if c.HTTP.Timeout != 50*time.Millisecond {
		t.Fatalf("shared client timeout mutated: %v", c.HTTP.Timeout)
	}
}

func TestRawErrorCarriesRetryAfter(t *testing.T) {
	now := time.Now()
	for hdr, want := range map[string]time.Duration{"": 0, "7": 7 * time.Second, "-1": 0, "junk": 0, now.Add(-time.Hour).UTC().Format(http.TimeFormat): 0} {
		if got := parseRetryAfter(hdr, now); got != want {
			t.Errorf("%q -> %v, want %v", hdr, got, want)
		}
	}
	if got := parseRetryAfter(now.Add(20*time.Second).UTC().Format(http.TimeFormat), now); got < 18*time.Second || got > 20*time.Second {
		t.Errorf("http date -> %v", got)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "4")
		w.WriteHeader(429)
		_, _ = io.WriteString(w, `{"error":"rate_limited"}`)
	}))
	defer srv.Close()
	c := &Client{BaseURL: srv.URL, HTTP: srv.Client()}
	_, err := c.Raw(context.Background(), &Request{Method: http.MethodGet, Path: "/v1/x"})
	e, ok := err.(*Error)
	if !ok || e.Status != 429 || e.Code != "rate_limited" || e.RetryAfter != 4*time.Second {
		t.Fatalf("got %#v", err)
	}
}
