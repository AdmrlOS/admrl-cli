//go:build unix

package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestBuildRealEngine runs the real docker/podman command line against a
// stub assembler image (ADMRL_BUILD_DOCKER_TEST=<image>, built from
// testdata/stub-assembler): read-only root, no capabilities, tmpfs, the IN
// and OUT mounts, registry auth on stdin, progress on stderr and the output
// rename. Gated: it needs a container engine and the image.
func TestBuildRealEngine(t *testing.T) {
	image := os.Getenv("ADMRL_BUILD_DOCKER_TEST")
	if image == "" {
		t.Skip("set ADMRL_BUILD_DOCKER_TEST=<stub image> to run against a real container engine")
	}
	w := newBuildWorld(t)
	buildTestDeps.lookPath = exec.LookPath
	buildTestDeps.runner = defaultBuildDeps.runner
	buildTestDeps.imageFunc = func() string { return image }
	if err := os.WriteFile(w.authCfg, []byte(`{"auths":{"ghcr.io":{"auth":"dTpnaGNyLXB3"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errs := w.run("build", "--api", w.api(), "--pair-url", "https://dash.example/p", "--board", "x86")
	if code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, out, errs)
	}
	p := strings.TrimSpace(out)
	if p != filepath.Join(w.dir, "admiral-x86-shop-floor.iso") {
		t.Fatalf("output %q", p)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	got := string(b)
	// The stub writes what it saw: uid, effective capabilities, whether / is
	// writable, the auth registries on stdin, and the IN listing.
	for _, want := range []string{"uid=0", "capeff=0000000000000000", "root=ro", "auth=ghcr.io", "in=agent base.iso build.json"} {
		if !strings.Contains(got, want) {
			t.Errorf("stub saw %q, want %q", got, want)
		}
	}
	if strings.Contains(got, "ghcr-pw") {
		t.Error("the stub echoed the password into the output")
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o644 {
		t.Errorf("mode %v", fi.Mode().Perm())
	}
	if !strings.Contains(errs, "pulling images") {
		t.Errorf("progress:\n%s", errs)
	}
	t.Logf("stub saw: %s", got)
}
