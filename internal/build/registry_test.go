package build

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/qdynamicsco/admrl-core/api/standalone"
)

func TestRegistryOf(t *testing.T) {
	cases := map[string]string{
		"nginx:alpine":                          "docker.io",
		"library/nginx":                         "docker.io",
		"user/app:1":                            "docker.io",
		"ghcr.io/acme/app:1":                    "ghcr.io",
		"GHCR.IO/acme/app":                      "ghcr.io",
		"localhost/app":                         "localhost",
		"registry.local:5000/app@sha256:" + "a": "registry.local:5000",
		"123.dkr.ecr.ap-southeast-2.amazonaws.com/app:latest": "123.dkr.ecr.ap-southeast-2.amazonaws.com",
	}
	for in, want := range cases {
		if got := RegistryOf(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
	if got := Registries([]string{"nginx", "ghcr.io/a/b", "redis:7", "ghcr.io/c/d"}); !reflect.DeepEqual(got, []string{"docker.io", "ghcr.io"}) {
		t.Errorf("Registries: %v", got)
	}
}

func writeJSON(t *testing.T, path string, v any) {
	t.Helper()
	b, _ := json.Marshal(v)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// fakeHelper is a docker credential helper: it knows some servers.
type fakeHelper struct {
	calls []string
	creds map[string][2]string // server -> username, secret
	fail  bool
}

func (f *fakeHelper) run(_ context.Context, helper, server string) ([]byte, error) {
	f.calls = append(f.calls, helper+" "+server)
	if f.fail {
		return nil, errors.New("docker-credential-" + helper + " failed (exit 1)")
	}
	c, ok := f.creds[server]
	if !ok {
		return nil, errHelperNotFound
	}
	return json.Marshal(map[string]string{"ServerURL": server, "Username": c[0], "Secret": c[1]})
}

func TestResolveAuth(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.json")
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	writeJSON(t, cfg, map[string]any{
		"auths": map[string]any{
			"https://index.docker.io/v1/": map[string]any{}, // desktop store marker, no inline creds
			"registry.local:5000":         map[string]any{"auth": b64("bob:pw-inline")},
			"unused.example":              map[string]any{"auth": b64("x:y")},
		},
		"credsStore":  "desktop",
		"credHelpers": map[string]string{"123.dkr.ecr.ap-southeast-2.amazonaws.com": "ecr-login"},
	})
	h := &fakeHelper{creds: map[string][2]string{
		"https://index.docker.io/v1/":              {"alice", "hub-token"},
		"123.dkr.ecr.ap-southeast-2.amazonaws.com": {"AWS", "ecr-pass"},
		"ghcr.io": {"<token>", "identity-tok"},
	}}
	regs := []string{"123.dkr.ecr.ap-southeast-2.amazonaws.com", "docker.io", "ghcr.io", "quay.io", "registry.local:5000"}
	got, notes := ResolveAuth(context.Background(), regs, AuthSources{DockerConfig: cfg, Helper: h.run})
	want := map[string]standalone.AuthEntry{
		"docker.io": {Username: "alice", Password: "hub-token"},
		"123.dkr.ecr.ap-southeast-2.amazonaws.com": {Username: "AWS", Password: "ecr-pass"},
		"ghcr.io":             {IdentityToken: "identity-tok"},
		"registry.local:5000": {Username: "bob", Password: "pw-inline"},
	}
	if !reflect.DeepEqual(got.Auths, want) {
		t.Errorf("auths:\n got %+v\nwant %+v", got.Auths, want)
	}
	if len(notes) != 0 {
		t.Errorf("notes: %v", notes)
	}
	if _, ok := got.Auths["unused.example"]; ok {
		t.Error("a registry the set does not name was passed")
	}
	// The per-registry helper overrides credsStore; Hub is asked by its key.
	wantCalls := []string{"ecr-login 123.dkr.ecr.ap-southeast-2.amazonaws.com", "desktop https://index.docker.io/v1/", "desktop ghcr.io", "desktop quay.io", "desktop registry.local:5000"}
	if !reflect.DeepEqual(h.calls, wantCalls) {
		t.Errorf("helper calls %v", h.calls)
	}

	// A failing helper gives a note without any secret, and the inline auth still applies.
	h2 := &fakeHelper{fail: true}
	got, notes = ResolveAuth(context.Background(), []string{"registry.local:5000"}, AuthSources{DockerConfig: cfg, Helper: h2.run})
	if got.Auths["registry.local:5000"].Password != "pw-inline" || len(notes) != 1 || strings.Contains(notes[0], "pw-inline") {
		t.Errorf("failing helper: %+v %v", got, notes)
	}

	// Podman's auth file is the fallback.
	pod := filepath.Join(dir, "auth.json")
	writeJSON(t, pod, map[string]any{"auths": map[string]any{"quay.io": map[string]any{"auth": b64("q:qp")}}})
	got, _ = ResolveAuth(context.Background(), []string{"quay.io"}, AuthSources{DockerConfig: filepath.Join(dir, "missing.json"), ContainersAuth: []string{pod}, Helper: h.run})
	if got.Auths["quay.io"] != (standalone.AuthEntry{Username: "q", Password: "qp"}) {
		t.Errorf("podman fallback: %+v", got)
	}

	// No config at all: anonymous, no error.
	got, notes = ResolveAuth(context.Background(), []string{"docker.io"}, AuthSources{})
	if len(got.Auths) != 0 || len(notes) != 0 {
		t.Errorf("no config: %+v %v", got, notes)
	}
	b, _ := json.Marshal(got)
	if string(b) != `{"auths":{}}` {
		t.Errorf("empty auth JSON %s", b)
	}
}

func TestExecHelperRejectsBadNames(t *testing.T) {
	for _, n := range []string{"", "../x", "a b", "-rf"} {
		if _, err := ExecHelper(context.Background(), n, "x"); err == nil || !strings.Contains(err.Error(), "not valid") {
			t.Errorf("%q: %v", n, err)
		}
	}
}

// A real helper binary on PATH: proves the exec path and the stdin protocol.
func TestExecHelperRunsBinary(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh")
	}
	dir := t.TempDir()
	script := "#!/bin/sh\n[ \"$1\" = get ] || exit 3\nread s\nif [ \"$s\" = ghcr.io ]; then echo '{\"ServerURL\":\"ghcr.io\",\"Username\":\"u\",\"Secret\":\"s3\"}'; exit 0; fi\necho 'credentials not found in native keychain'; exit 1\n"
	if err := os.WriteFile(filepath.Join(dir, "docker-credential-fake"), []byte(script), 0o700); err != nil { // #nosec G306 -- test helper
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	out, err := ExecHelper(context.Background(), "fake", "ghcr.io")
	if err != nil || !strings.Contains(string(out), `"Secret":"s3"`) {
		t.Fatalf("%s %v", out, err)
	}
	if _, err := ExecHelper(context.Background(), "fake", "other.io"); !errors.Is(err, errHelperNotFound) {
		t.Errorf("not found: %v", err)
	}
}
