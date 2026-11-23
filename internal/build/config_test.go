package build

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseConfigFull(t *testing.T) {
	src := `board: x86
compose: app/docker-compose.yml
format: img
network:
  clientNetworks:
    - ssid: plant
      psk: secret-psk
  nameservers: [1.1.1.1]
telemetry: off
install:
  requireDiskEncryption: true
  requireTPM: true
  requireSecureBoot: false
`
	c, err := ParseConfig([]byte(src), "admiral.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if c.Board != "x86" || c.Compose != "app/docker-compose.yml" || c.Format != "img" {
		t.Errorf("scalars: %+v", c)
	}
	if c.TelemetryOn() {
		t.Error("telemetry: off read as on")
	}
	if c.Network == nil || len(c.Network.ClientNetworks) != 1 || c.Network.ClientNetworks[0].SSID != "plant" || c.Network.ClientNetworks[0].PSK != "secret-psk" || c.Network.Nameservers[0] != "1.1.1.1" {
		t.Errorf("network: %+v", c.Network)
	}
	if !c.Install.RequireDiskEncryption || !c.Install.RequireTPM {
		t.Errorf("install: %+v", c.Install)
	}
	p := c.InstallPolicy()
	if p["version"] != 1 || p["fleet_id"] != "" || p["require_tpm"] != true || p["require_disk_encryption"] != true || p["require_secure_boot"] != false {
		t.Errorf("install policy: %v", p)
	}
}

func TestParseConfigDefaults(t *testing.T) {
	for _, src := range []string{"", "# only a comment\n", "board: x86\n"} {
		c, err := ParseConfig([]byte(src), "admiral.yaml")
		if err != nil {
			t.Fatalf("%q: %v", src, err)
		}
		if !c.TelemetryOn() || c.Network != nil || c.Install != (Install{}) {
			t.Errorf("%q: defaults %+v", src, c)
		}
	}
	for _, v := range []string{"on", "true", "On"} {
		c, err := ParseConfig([]byte("telemetry: "+v+"\n"), "a")
		if err != nil || !c.TelemetryOn() {
			t.Errorf("telemetry %s: %v %v", v, c, err)
		}
	}
}

func TestParseConfigStrict(t *testing.T) {
	cases := []struct{ src, want string }{
		{"boards: x86\n", `line 1: unknown key "boards" (allowed: board, compose, format, network, telemetry, install, root, devices, lan)`},
		{"board: x86\nfleet: f\n", `unknown key "fleet"`},
		{"org: o\n", "no organisation until it is claimed"},
		{"token: t\n", "carry no token"},
		{"wifi: on\n", `unknown key "wifi"`},
		{"install:\n  requireTPM: true\n  wipe: true\n", `unknown key "install.wipe" (allowed: requireDiskEncryption, requireTPM)`},
		{"install:\n  requireSecureBoot: true\n", "install.requireSecureBoot needs an organisation"},
		{"install:\n  enrollSecureBootKeys: true\n", "install.enrollSecureBootKeys needs an organisation"},
		{"install:\n  requireRecoveryKeyEscrow: true\n", "install.requireRecoveryKeyEscrow needs an organisation"},
		{"install:\n  requireTPM: yes\n", "install.requireTPM must be true or false"},
		{"network:\n  wifi: [{ssid: a}]\n", `network: unknown key "wifi"`},
		{"network:\n  clientNetworks: [{ssid: a, colour: red}]\n", `network: unknown key "colour"`},
		{"network:\n  nameservers: 5\n", "network.nameservers: wrong type"},
		{"format: vmdk\n", "format must be iso or img"},
		{"board: X 86\n", "is not a board id"},
		{"telemetry: maybe\n", "telemetry must be on or off"},
		{"board: x86\nboard: x86\n", `key "board" appears twice`},
		{"- board\n", "must be a mapping"},
		{"board: [x86\n", "not valid YAML"},
		{"compose: ''\n", "compose is empty"},
	}
	for _, c := range cases {
		_, err := ParseConfig([]byte(c.src), "admiral.yaml")
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: got %v, want %q", c.src, err, c.want)
			continue
		}
		if !strings.HasPrefix(err.Error(), "admiral.yaml: ") {
			t.Errorf("%q: error does not name the file: %v", c.src, err)
		}
		var ce *ConfigError
		if !asConfigError(err, &ce) {
			t.Errorf("%q: not a ConfigError", c.src)
		}
	}
}

func asConfigError(err error, out **ConfigError) bool {
	ce, ok := err.(*ConfigError)
	*out = ce
	return ok
}

func TestLoadConfigSetsDir(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "admiral.yaml")
	if err := os.WriteFile(p, []byte("board: x86\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := LoadConfig(p)
	if err != nil || c.Dir != dir {
		t.Fatalf("%+v %v", c, err)
	}
}

func TestFindComposeOrder(t *testing.T) {
	dir := t.TempDir()
	write := func(n string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, n), []byte("services: {}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := FindCompose("", nil, dir); err == nil || !strings.Contains(err.Error(), "compose.yaml, compose.yml, docker-compose.yaml, docker-compose.yml") {
		t.Fatalf("empty dir: %v", err)
	}
	// docker compose order: compose.yaml, compose.yml, docker-compose.yaml, docker-compose.yml.
	for i := len(ComposeCandidates) - 1; i >= 0; i-- {
		write(ComposeCandidates[i])
		got, err := FindCompose("", nil, dir)
		if err != nil || got != filepath.Join(dir, ComposeCandidates[i]) {
			t.Errorf("with %s: %s %v", ComposeCandidates[i], got, err)
		}
	}
	// The config's compose is relative to the config file, and wins.
	cfg := &Config{Compose: "sub/app.yml", Dir: dir}
	if got, _ := FindCompose("", cfg, "/elsewhere"); got != filepath.Join(dir, "sub", "app.yml") {
		t.Errorf("config compose: %s", got)
	}
	// Without compose: the config's directory is searched, not the cwd.
	if got, _ := FindCompose("", &Config{Dir: dir}, "/elsewhere"); got != filepath.Join(dir, "compose.yaml") {
		t.Errorf("config dir search: %s", got)
	}
	// The flag wins over everything.
	flag := filepath.Join(dir, "other.yml")
	if got, _ := FindCompose(flag, cfg, dir); got != flag {
		t.Errorf("flag: %s", got)
	}
}
