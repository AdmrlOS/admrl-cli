package onboard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	yaml "go.yaml.in/yaml/v2"
)

func TestPreAdmiralComposeGolden(t *testing.T) {
	for _, c := range []struct {
		golden string
		o      ComposeOptions
	}{
		{"compose-systemd.yaml", ComposeOptions{Systemd: true,
			TTY: true, Devices: []string{"/dev/ttyUSB0", "/dev/ttyS1"}}},
		{"compose-plain.yaml", ComposeOptions{}},
	} {
		got, err := PreAdmiralCompose(c.o)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join("testdata", c.golden)
		if os.Getenv("ADMRL_UPDATE_GOLDEN") == "1" {
			if err := os.WriteFile(path, got, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		want, err := os.ReadFile(path) // #nosec G304 -- test fixture
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(want) {
			t.Fatalf("%s:\n got:\n%s\nwant:\n%s", c.golden, got, want)
		}
		// It is valid YAML with the keys the backend import reads.
		var doc map[string]any
		if err := yaml.Unmarshal(got, &doc); err != nil {
			t.Fatal(err)
		}
		if doc["x-admrl"].(map[any]any)["version"] != 1 || doc["name"] != "pre-admiral" {
			t.Fatalf("%v", doc)
		}
		// Shared by every device of the pre-admiral fleet (addendum C2):
		// the per-device alias, no hostname.
		svc := doc["services"].(map[any]any)["pre-admiral"].(map[any]any)
		if svc["image"] != PreAdmiralCurrentRef || svc["hostname"] != nil {
			t.Fatalf("%v", svc)
		}
	}
}

func TestPreAdmiralComposeRefuses(t *testing.T) {
	for name, o := range map[string]ComposeOptions{
		"bad device":   {Devices: []string{"/etc/passwd"}},
		"device colon": {Devices: []string{"/dev/ttyS0:/dev/x"}},
	} {
		if _, err := PreAdmiralCompose(o); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := ValidDevicePath("/dev/../etc"); err == nil || !strings.Contains(err.Error(), "--devices") {
		t.Fatal(err)
	}
}
