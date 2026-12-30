package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The test binary is itself a Go binary with build information, so it stands in for the release files.
func release(t *testing.T) (dir, assembler string) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	dir = t.TempDir()
	for _, name := range []string{"admrl-linux-amd64", "admrl-windows-amd64.exe"} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var z bytes.Buffer
	w := gzip.NewWriter(&z)
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	assembler = filepath.Join(t.TempDir(), "admrl-assemble.gz")
	if err := os.WriteFile(assembler, z.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, assembler
}

func TestWriteSumsAndSBOM(t *testing.T) {
	dir, assembler := release(t)
	if err := write(dir, "v1.2.3", "2026-01-01T00:00:00Z", assembler); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, sbomName))
	if err != nil {
		t.Fatal(err)
	}
	sums, err := os.ReadFile(filepath.Join(dir, sumsName))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(sums)), "\n")
	if len(lines) != 3 {
		t.Fatalf("want two binaries and the SBOM in %s, got:\n%s", sumsName, sums)
	}
	for _, line := range lines {
		sum, name, _ := strings.Cut(line, "  ")
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if sha256Hex(data) != sum {
			t.Errorf("%s: wrong sum", name)
		}
	}

	var doc bom
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Format != "CycloneDX" || doc.Metadata.Component.Version != "v1.2.3" || len(doc.Metadata.Authors) == 0 {
		t.Errorf("incomplete identity: %+v", doc.Metadata)
	}
	known := map[string]bool{doc.Metadata.Component.Ref: true}
	for _, c := range doc.Components {
		if c.Name == "" || c.Version == "" || c.Supplier.Name == "" || known[c.Ref] {
			t.Errorf("incomplete or repeated component: %+v", c)
		}
		known[c.Ref] = true
	}
	for _, d := range doc.Dependencies {
		for _, ref := range append(d.DependsOn, d.Ref) {
			if !known[ref] {
				t.Errorf("dependency on an unlisted component %q", ref)
			}
		}
	}

	if err := write(dir, "v1.2.3", "2026-01-01T00:00:00Z", assembler); err != nil {
		t.Fatal(err)
	}
	again, err := os.ReadFile(filepath.Join(dir, sbomName))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, again) {
		t.Error("the same release gave another SBOM")
	}
}

func TestWriteRefusesWhatItCannotDescribe(t *testing.T) {
	dir, assembler := release(t)
	if err := write(t.TempDir(), "v1", "d", assembler); err == nil {
		t.Error("accepted a release without binaries")
	}
	if err := os.WriteFile(filepath.Join(dir, "admrl-linux-arm64"), []byte("not a Go binary"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := write(dir, "v1", "d", assembler); err == nil {
		t.Error("accepted a file that is not a Go binary")
	}
}

func TestSupplier(t *testing.T) {
	for path, want := range map[string]string{
		"stdlib": "The Go Authors", "golang.org/x/sys": "The Go Authors", "github.com/AdmrlOS/edgewire": "Admiral",
		"github.com/qdynamicsco/admrl-core": "Admiral", "github.com/spf13/cobra": "spf13", "gopkg.in/yaml.v3": "gopkg.in",
	} {
		if got := supplier(path); got != want {
			t.Errorf("supplier(%q) = %q, want %q", path, got, want)
		}
	}
}
