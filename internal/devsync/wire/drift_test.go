package wire

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const corePath = "../../../../code-workspace-admiral/admrl-core/api/devsync"

// TestDriftFromCore compares each file with the admrl-core original.
func TestDriftFromCore(t *testing.T) {
	if p := os.Getenv("ADMRL_CORE_DEVSYNC"); p != "" {
		runDrift(t, p)
		return
	}
	runDrift(t, corePath)
}

func runDrift(t *testing.T, core string) {
	t.Helper()
	if st, err := os.Stat(core); err != nil || !st.IsDir() {
		t.Skip("admrl-core api/devsync not on disk")
	}
	check := func(dir string) {
		ents, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range ents {
			if e.IsDir() {
				continue
			}
			name := e.Name()
			if filepath.Ext(name) != ".go" && dir == "." {
				continue
			}
			want, err := os.ReadFile(filepath.Join(core, dir, name))
			if err != nil {
				continue
			}
			got, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				t.Errorf("%s: missing locally", name)
				continue
			}
			if filepath.Ext(name) == ".go" {
				want = bytes.Replace(want, []byte("package devsync\n"), []byte("package wire\n"), 1)
			}
			if !bytes.Equal(want, got) {
				t.Errorf("%s drifted from admrl-core", filepath.Join(dir, name))
			}
		}
	}
	check(".")
	check("testdata")
	// Every core .go/testdata file must exist here too.
	for _, d := range []string{".", "testdata"} {
		ents, _ := os.ReadDir(filepath.Join(core, d))
		for _, e := range ents {
			if e.IsDir() || (d == "." && !strings.HasSuffix(e.Name(), ".go")) {
				continue
			}
			if _, err := os.Stat(filepath.Join(d, e.Name())); err != nil {
				t.Errorf("%s missing locally", filepath.Join(d, e.Name()))
			}
		}
	}
}
