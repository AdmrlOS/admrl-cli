package cli

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/AdmrlOS/admiral-edgewire-platform/identity"
	"github.com/qdynamicsco/admrl-cli/pkg/api"
	"github.com/qdynamicsco/admrl-core/api/localmode"
)

// The build revision GET asks for the tagged lists when told to and sends
// exactly today's query otherwise.
func TestBuildRevisionTaggedQuery(t *testing.T) {
	key, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		got = append(got, r.URL.RawQuery)
		_ = json.NewEncoder(rw).Encode(localmode.Revision{BoardID: "c-1", Revision: 2, State: localmode.RevisionReady})
	}))
	t.Cleanup(srv.Close)
	b := &buildBoard{e: &Env{stderr: io.Discard}, c: &api.Client{BaseURL: srv.URL, HTTP: srv.Client()}, key: key, id: "c-1"}
	for _, c := range []struct {
		base   string
		tagged bool
		want   string
	}{
		{"v1", true, "base_version=v1&tagged_signatures=1"},
		{"", true, "tagged_signatures=1"},
		{"v1", false, "base_version=v1"},
		{"", false, ""},
	} {
		got = nil
		if _, err := b.wait(context.Background(), 2, c.base, c.tagged); err != nil {
			t.Fatal(err)
		}
		if len(got) != 1 || got[0] != c.want {
			t.Errorf("base %q tagged %v: query %q, want %q", c.base, c.tagged, got, c.want)
		}
	}
}
