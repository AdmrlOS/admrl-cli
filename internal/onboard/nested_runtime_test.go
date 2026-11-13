package onboard

import (
	"testing"

	yaml "go.yaml.in/yaml/v2"
)

// Captured runtimes must be able to mount their existing overlay snapshots.
// An explicit cap_add also makes the elevation visible to the backend's
// host-access policy; privileged would unnecessarily remove other barriers.
func TestPreAdmiralNestedRuntimeMountCapability(t *testing.T) {
	for _, systemd := range []bool{false, true} {
		data, err := PreAdmiralCompose(ComposeOptions{Systemd: systemd})
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Services map[string]struct {
				CapAdd     []string `yaml:"cap_add"`
				Privileged bool     `yaml:"privileged"`
			} `yaml:"services"`
		}
		if err := yaml.Unmarshal(data, &doc); err != nil {
			t.Fatal(err)
		}
		svc := doc.Services[PreAdmiralService]
		if len(svc.CapAdd) != 1 || svc.CapAdd[0] != "SYS_ADMIN" {
			t.Fatalf("systemd=%v: cap_add=%v, want explicit SYS_ADMIN for nested mounts", systemd, svc.CapAdd)
		}
		if svc.Privileged {
			t.Fatal("nested mounts must not require privileged")
		}
	}
}
