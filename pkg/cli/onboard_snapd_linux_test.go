//go:build linux

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOnboardPlanKeepsContainerStoresByDefault(t *testing.T) {
	for _, exclude := range []bool{false, true} {
		f := newOnboardFixture(t)
		withCapture(t, f)
		p := filepath.Join(f.m.Root, "var/lib/docker/volumes/db/_data")
		if err := os.MkdirAll(p, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, "data"), []byte("volume"), 0644); err != nil {
			t.Fatal(err)
		}
		args := []string{"--token", obToken, "--api", f.api.srv.URL, "--dry-run"}
		if exclude {
			args = append(args, "--exclude", "/var/lib/docker")
		}
		code, out, errs := f.run(t, "", args...)
		if code != 0 {
			t.Fatalf("code %d\n%s\n%s", code, out, errs)
		}
		if strings.Contains(out, "left out by default:") || !strings.Contains(out, "Persistent data, including container images, metadata and volumes") {
			t.Fatal(out)
		}
		if strings.Contains(out, "left out: /var/lib/docker") != exclude {
			t.Fatal(out)
		}
	}
}
