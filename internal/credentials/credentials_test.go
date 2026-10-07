package credentials

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestStore(t *testing.T) {
	dir := t.TempDir()
	s := &Store{Path: filepath.Join(dir, "sub", "credentials.json")}
	if _, err := s.Load(); !errors.Is(err, ErrNotSignedIn) {
		t.Fatalf("empty: %v", err)
	}
	exp := time.Date(2026, 10, 3, 0, 0, 0, 0, time.UTC)
	if err := s.Save(&Credentials{API: "https://api", Token: "admrl_cli_x", UserID: "u", ExpiresAt: exp}); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(s.Path)
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
	c, err := s.Load()
	if err != nil || c.Token != "admrl_cli_x" || !c.ExpiresAt.Equal(exp) {
		t.Fatalf("load: %+v %v", c, err)
	}
	if !c.Valid(exp.Add(-2*time.Minute)) || c.Valid(exp.Add(-30*time.Second)) || (*Credentials)(nil).Valid(exp) {
		t.Fatal("validity window")
	}
	if entries, _ := os.ReadDir(filepath.Dir(s.Path)); len(entries) != 1 {
		t.Fatalf("temp files left behind: %v", entries)
	}

	if runtime.GOOS != "windows" {
		_ = os.Chmod(s.Path, 0o644)
		if _, err := s.Load(); err == nil {
			t.Fatal("world-readable credentials accepted")
		}
		_ = os.Chmod(s.Path, 0o600)
	}
	_ = os.WriteFile(s.Path, []byte("{"), 0o600)
	if _, err := s.Load(); err == nil {
		t.Fatal("corrupt file accepted")
	}
	_ = os.WriteFile(s.Path, []byte(`{"token":""}`), 0o600)
	if _, err := s.Load(); !errors.Is(err, ErrNotSignedIn) {
		t.Fatalf("empty token: %v", err)
	}
	if err := s.Clear(); err != nil {
		t.Fatal(err)
	}
	if err := s.Clear(); err != nil {
		t.Fatal("clear is idempotent")
	}
}

func TestDefaultStore(t *testing.T) {
	t.Setenv("ADMRL_CONFIG_DIR", "/tmp/x")
	s, err := DefaultStore()
	if err != nil || s.Path != filepath.Join("/tmp/x", "credentials.json") {
		t.Fatalf("%v %v", s, err)
	}
	t.Setenv("ADMRL_CONFIG_DIR", "")
	s, err = DefaultStore()
	if err != nil || filepath.Base(filepath.Dir(s.Path)) != "admrl" {
		t.Fatalf("%v %v", s, err)
	}
}
