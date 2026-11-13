package ewtrust

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/AdmrlOS/admiral-edgewire-platform/grant"
	"github.com/AdmrlOS/admiral-edgewire-platform/identity"
	"os"
	"path/filepath"
	"testing"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
func TestParseTrust(t *testing.T) {
	if _, err := ParseTrust([]byte(`[]`)); !errors.Is(err, ErrNoTrust) {
		t.Errorf("empty list: %v", err)
	}
	if _, err := ParseTrust([]byte(`nope`)); err == nil {
		t.Error("garbage accepted")
	}
	k := must(identity.Generate())
	ed, ml := k.Public().B64()
	good := fmt.Sprintf(`[{"kid":%q,"scope":"standard","ed25519":%q,"mldsa65":%q}]`, grant.KID(k.Public()), ed, ml)
	if _, err := ParseTrust([]byte(good)); err != nil {
		t.Errorf("good list: %v", err)
	}
	for name, bad := range map[string]string{
		"kid not derived from key": fmt.Sprintf(`[{"kid":"x","scope":"standard","ed25519":%q,"mldsa65":%q}]`, ed, ml),
		"bad scope":                fmt.Sprintf(`[{"kid":%q,"scope":"root","ed25519":%q,"mldsa65":%q}]`, grant.KID(k.Public()), ed, ml),
		"bad key":                  fmt.Sprintf(`[{"kid":%q,"scope":"standard","ed25519":"AA==","mldsa65":%q}]`, grant.KID(k.Public()), ml),
	} {
		if _, err := ParseTrust([]byte(bad)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestEmbeddedProductionTrust(t *testing.T) {
	t.Setenv(trustEnv, "")
	if _, err := LoadTrust(); err != nil {
		t.Fatalf("normal builds must load embedded issuer trust without an override: %v", err)
	}
	var entries []map[string]string
	if err := json.Unmarshal(trustJSON, &entries); err != nil {
		t.Fatal(err)
	}
	approved := map[string]string{
		"caf357dec4f8ad36": grant.ScopeStandard,
		"b839f7eea346fa81": "rescue",
	}
	seen := make(map[string]bool)
	for _, entry := range entries {
		if len(entry) != 4 {
			t.Fatal("embedded trust must contain only public kid/scope/ed25519/mldsa65 fields")
		}
		for _, field := range []string{"kid", "scope", "ed25519", "mldsa65"} {
			if entry[field] == "" {
				t.Fatalf("missing public trust field %s", field)
			}
		}
		if seen[entry["kid"]] {
			t.Fatal("duplicate embedded issuer KID")
		}
		seen[entry["kid"]] = true
		pub, err := identity.ParseB64(entry["ed25519"], entry["mldsa65"])
		if err != nil || grant.KID(pub) != entry["kid"] {
			t.Fatalf("invalid embedded public root: %v", err)
		}
		if scope, ok := approved[entry["kid"]]; ok {
			if scope != entry["scope"] {
				t.Fatalf("approved root has wrong scope: %s", entry["kid"])
			}
			delete(approved, entry["kid"])
		}
	}
	if len(approved) != 0 {
		t.Fatalf("approved standard/rescue production roots missing: %v", approved)
	}
}

func TestJSONOverrideReplacesEmbedded(t *testing.T) {
	name := filepath.Join(t.TempDir(), "trust.json")
	if err := os.WriteFile(name, []byte("[]"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(trustEnv, name)
	raw, err := JSON()
	if err != nil || !bytes.Equal(raw, []byte("[]")) {
		t.Fatalf("%s %v", raw, err)
	}
	if _, err = LoadTrust(); !errors.Is(err, ErrNoTrust) {
		t.Fatal(err)
	}
}

func TestSetOverride(t *testing.T) {
	t.Setenv(trustEnv, "")
	k := must(identity.Generate())
	ed, ml := k.Public().B64()
	keys := []byte(fmt.Sprintf(`[{"kid":%q,"scope":"standard","ed25519":%q,"mldsa65":%q}]`, grant.KID(k.Public()), ed, ml))
	SetOverride(keys)
	t.Cleanup(func() { SetOverride(nil) })
	if b, err := JSON(); err != nil || !bytes.Equal(b, keys) {
		t.Fatalf("override not used: %v", err)
	}
	if _, err := LoadTrust(); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "trust.json")
	if err := os.WriteFile(p, []byte(`[]`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(trustEnv, p)
	if _, err := LoadTrust(); !errors.Is(err, ErrNoTrust) {
		t.Fatalf("the file must win over the override: %v", err)
	}
	SetOverride(nil)
	t.Setenv(trustEnv, "")
	if b, _ := JSON(); !bytes.Equal(b, trustJSON) {
		t.Fatal("nil did not restore the embedded keys")
	}
}
