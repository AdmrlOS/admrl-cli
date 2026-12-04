package api

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/AdmrlOS/admiral-edgewire-platform/identity"
	"github.com/AdmrlOS/admiral-edgewire-platform/rescue"
)

// The rescue session bodies for an ML-DSA-65 client key are the bodies of
// the release before versions (testdata, captured from that release with the
// same fixed seeds) plus the versions member at the end, byte for byte.
func TestRescueSessionBodiesGolden(t *testing.T) {
	golden, err := os.ReadFile("testdata/session_bodies_mldsa65.golden")
	if err != nil {
		t.Fatal(err)
	}
	kp, err := identity.FromSeeds(bytes.Repeat([]byte{7}, 32), bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	keys := SessionKeys{NATS: "UABCDEFGHIJKLMNOPQRSTUVWXYZ234567ABCDEFGHIJKLMNOPQRSTUVW", Client: kp.Public()}
	var got bytes.Buffer
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		got.WriteString(r.URL.Path + " " + string(raw) + "\n")
		reply(w, 200, "ok", map[string]any{"session_id": "s1", "mode": "workload"})
	}))
	defer srv.Close()
	c, _ := New(srv.URL, "ua")
	ctx := context.Background()
	if _, err := c.ExecSession(ctx, "dev", keys, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ExecSession(ctx, "dev", keys, "web"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.DevSession(ctx, "dev", keys); err != nil {
		t.Fatal(err)
	}
	if _, err := c.FilesSession(ctx, "dev", keys); err != nil {
		t.Fatal(err)
	}
	suffix := fmt.Sprintf(`,"versions":[%d,%d]}`, rescue.GrantVersion, rescue.GrantVersionTagged)
	want := strings.ReplaceAll(string(golden), "}\n", suffix+"\n")
	if strings.Count(want, suffix) != 4 {
		t.Fatalf("golden has %d bodies", strings.Count(want, suffix))
	}
	if got.String() != want {
		t.Fatalf("bodies differ from the golden plus versions:\n got %.400q\nwant %.400q", got.String(), want)
	}
}
