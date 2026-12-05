package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Every held answer shape of the backend (customer-held control) is a
// HeldError from Raw and Do; reads, failures and pushes that were sent are
// not.
func TestHeldAnswerShapes(t *testing.T) {
	const id = "0c5e4b1a-1f2d-4e5f-8a9b-000000000001"
	cases := []struct {
		name   string
		method string
		status int
		push   string
		body   string
		items  int // -1: not held
	}{
		{"202 pending_approval (writePendingApproval)", "POST", 202, "",
			`{"success":true,"msg":"Held for organisation approval","code":202,"data":{"pending_approval":{"id":"` + id + `","control":"org","class":"command"}}}`, 1},
		{"pending_approval without envelope", "POST", 202, "", `{"pending_approval":{"id":"` + id + `"}}`, 1},
		{"document write push header held", "PUT", 200, "held", `{"data":{"kind":"Device"}}`, 0},
		{"push header held, other case", "PATCH", 200, " Held ", `{}`, 0},
		{"several held parts", "POST", 202, "",
			`{"success":true,"code":202,"data":{"pending_approval":{"id":"` + id + `"},"pending_approvals":[{"id":"` + id + `"},{"id":"0c5e4b1a-1f2d-4e5f-8a9b-000000000002"}]}}`, 2},
		{"adopt body push held", "POST", 200, "", `{"success":true,"data":{"push":"held","adopted":["workload.env"]}}`, 0},
		{"push sent", "PUT", 200, "sent", `{"data":{"push":"sent"}}`, -1},
		{"plain success", "POST", 202, "", `{"data":{"status":"accepted"}}`, -1},
		{"empty id", "POST", 202, "", `{"data":{"pending_approval":{"id":""}}}`, -1},
		{"GET is a read", "GET", 200, "held", `{"data":{"pending_approval":{"id":"` + id + `"}}}`, -1},
		{"not 2xx", "POST", 409, "held", `{"data":{"pending_approval":{"id":"` + id + `"}}}`, -1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.push != "" {
					w.Header().Set(PushHeader, tc.push)
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			c, err := New(srv.URL, "test")
			if err != nil {
				t.Fatal(err)
			}
			_, rerr := c.Raw(context.Background(), &Request{Method: tc.method, Path: "/v1/x"})
			derr := c.Do(context.Background(), tc.method, "/v1/x", nil, nil)
			for what, err := range map[string]error{"Raw": rerr, "Do": derr} {
				h, ok := AsHeld(err)
				if tc.items < 0 {
					if ok {
						t.Errorf("%s: held %v", what, h)
					}
					continue
				}
				if !ok || len(h.Items) != tc.items || h.Response == nil || h.Response.Status != tc.status {
					t.Fatalf("%s: %v %+v", what, err, h)
				}
				if tc.items >= 1 && h.Items[0].ID != id {
					t.Errorf("%s: item %+v", what, h.Items[0])
				}
			}
		})
	}
}

// A held device write names its pending item in headers (a newer API).
func TestHeldWriteNamesItsItem(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(PushHeader, "held")
		w.Header().Set(PendingHeader, "0c5e4b1a-1f2d-4e5f-8a9b-000000000001")
		w.Header().Set(PendingControlHeader, "org:plant")
		_, _ = w.Write([]byte(`{"data":{"kind":"Device"}}`))
	}))
	defer srv.Close()
	c, err := New(srv.URL, "test")
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Raw(context.Background(), &Request{Method: "PATCH", Path: "/v1/x"})
	h, ok := AsHeld(err)
	want := PendingRef{ID: "0c5e4b1a-1f2d-4e5f-8a9b-000000000001", Control: "org:plant", Class: "config"}
	if !ok || len(h.Items) != 1 || h.Items[0] != want {
		t.Fatalf("held = %+v (%v), want one item %+v", h, err, want)
	}
}

// A write whose push the device refused is a PushRefusedError from Raw and
// Do, with the stored answer; a failed push without a refusal reason (an
// older API, or a push that failed for another cause) is a success as
// before.
func TestPushRefusedShapes(t *testing.T) {
	cases := []struct {
		name, method, push, refused, body, reason string
	}{
		{"headers", "PUT", "failed", "superseded", `{"data":{"kind":"Device"}}`, "superseded"},
		{"headers, other case", "PATCH", " Failed ", " replayed ", `{}`, "replayed"},
		{"adopt body", "POST", "", "", `{"success":true,"data":{"push":"failed","push_refused":"scope"}}`, "scope"},
		{"failed without a reason", "PUT", "failed", "", `{"data":{"push":"failed"}}`, ""},
		{"sent with a stray reason", "PUT", "sent", "scope", `{}`, ""},
		{"GET is a read", "GET", "failed", "scope", `{}`, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.push != "" {
					w.Header().Set(PushHeader, tc.push)
				}
				if tc.refused != "" {
					w.Header().Set(PushRefusedHeader, tc.refused)
				}
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			c, err := New(srv.URL, "test")
			if err != nil {
				t.Fatal(err)
			}
			_, rerr := c.Raw(context.Background(), &Request{Method: tc.method, Path: "/v1/x"})
			derr := c.Do(context.Background(), tc.method, "/v1/x", nil, nil)
			for what, err := range map[string]error{"Raw": rerr, "Do": derr} {
				p, ok := AsPushRefused(err)
				if tc.reason == "" {
					if err != nil {
						t.Errorf("%s: %v", what, err)
					}
					continue
				}
				if !ok || p.Reason != tc.reason || Stored(err) == nil || Stored(err).Status != 200 {
					t.Errorf("%s: %v %+v", what, err, p)
				}
			}
		})
	}
}
