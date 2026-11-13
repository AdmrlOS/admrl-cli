package gitignore

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadFile(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, ".gitignore")
	if err := os.WriteFile(p, []byte("# c\n\n*.log\n!keep.log\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ps, err := ReadFile(p, []string{"sub"})
	if err != nil || len(ps) != 2 {
		t.Fatalf("ps=%d err=%v", len(ps), err)
	}
	m := NewMatcher(ps)
	if !m.Match([]string{"sub", "a.log"}, false) || m.Match([]string{"sub", "keep.log"}, false) || m.Match([]string{"a.log"}, false) {
		t.Fatal("domain/negation mismatch")
	}
	if ps, err := ReadFile(filepath.Join(d, "none"), nil); ps != nil || err != nil {
		t.Fatal("missing file should be empty")
	}
}
