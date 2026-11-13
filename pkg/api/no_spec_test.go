package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAuthenticatedRequestsDoNotSendSpecHeader(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-EdgeWire-Spec") != "" {
			t.Error("obsolete spec header sent")
		}
		if r.Header.Get("Authorization") != "Bearer admrl_cli_test" {
			t.Error("CLI authentication missing")
		}
		reply(w, 200, "ok", nil)
	}))
	defer srv.Close()
	c, _ := New(srv.URL, "test")
	c.Token = "admrl_cli_test"
	if err := c.Logout(context.Background()); err != nil {
		t.Fatal(err)
	}
}
