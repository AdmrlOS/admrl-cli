// Package build holds the host side of `admrl build` that does not depend
// on the command tree: admiral.yaml, compose discovery, release trust,
// registry credentials, the media cache, the tools container command line
// and its progress stream. The contract with the tools container is
// admrl-core api/standalone; the media index is api/mediaindex.
package build

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/qdynamicsco/admrl-core/api/localmode"
	"github.com/qdynamicsco/admrl-core/api/mediaindex"
	"github.com/qdynamicsco/admrl-core/api/network"
	yaml "go.yaml.in/yaml/v3"
)

// ConfigFileName is the file `admrl build` reads when -f is not given.
const ConfigFileName = "admiral.yaml"

// maxConfigBytes bounds admiral.yaml.
const maxConfigBytes = 1 << 20

// Config is admiral.yaml (contract 1.1). Workload settings never go here:
// they live in the compose file (x-admrl).
type Config struct {
	// Board is the Admiral board the media is for: `board: x86`, or
	// `board: {base: x86}`.
	Board   string
	Compose string // relative to Dir unless absolute
	Format  string
	Network *network.NetworkConfiguration
	// Telemetry is the metrics-and-logs tier; nil means on (the default).
	Telemetry *bool
	Install   Install
	// Root is the build root kid (written by the first build), Devices the
	// addresses of this build's devices (skip discovery), LAN false turns
	// local mode off.
	Root    string
	Devices []string
	LAN     *bool
	// DTS is the build board's device tree source: a file (relative to Dir)
	// or, when DTSInline, the text itself. Modules are extra_modules.
	DTS       string
	DTSInline bool
	Modules   []string
	// Dir is the directory of the file ("" when there is no file) and Path
	// the file itself.
	Dir, Path string
}

// Install is the install-policy part of admiral.yaml.
type Install struct {
	RequireDiskEncryption bool
	RequireTPM            bool
}

// LocalOn reports whether the media carry a local root (lan: false turns it off).
func (c *Config) LocalOn() bool { return c == nil || c.LAN == nil || *c.LAN }

// TelemetryOn reports the metrics-and-logs tier.
func (c *Config) TelemetryOn() bool { return c == nil || c.Telemetry == nil || *c.Telemetry }

var topKeys = []string{"board", "compose", "format", "network", "telemetry", "install", "root", "devices", "lan"}

var boardKeys = []string{"base", "dts", "modules"}

var moduleRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)

var installKeys = []string{"requireDiskEncryption", "requireTPM"}

// needOrg are install fields that need an organisation (refused).
var needOrg = map[string]string{
	"requireSecureBoot":        "Secure Boot keys are enrolled per organisation",
	"enrollSecureBootKeys":     "Secure Boot keys are enrolled per organisation",
	"requireRecoveryKeyEscrow": "recovery keys are escrowed to an organisation",
}

// keyHints explain keys people try that the file does not take.
var keyHints = map[string]string{
	"name":         "the media has no name; the compose file's name is used",
	"fleet":        "a device has no fleet until it is claimed",
	"org":          "a device has no organisation until it is claimed",
	"organisation": "a device has no organisation until it is claimed",
	"organization": "a device has no organisation until it is claimed",
	"token":        "standalone media carry no token",
	"services":     "services belong in the compose file",
}

// ConfigError is a mistake in admiral.yaml.
type ConfigError struct{ Msg string }

func (e *ConfigError) Error() string { return e.Msg }

func cfgErr(file string, line int, format string, a ...any) error {
	msg := fmt.Sprintf(format, a...)
	if line > 0 {
		return &ConfigError{Msg: fmt.Sprintf("%s: line %d: %s", file, line, msg)}
	}
	return &ConfigError{Msg: file + ": " + msg}
}

// LoadConfig reads and parses path.
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, err
	}
	c, err := ParseConfig(data, filepath.Base(path))
	if err != nil {
		return nil, err
	}
	abs, err := filepath.Abs(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	c.Dir, c.Path = abs, filepath.Join(abs, filepath.Base(path))
	return c, nil
}

// ParseConfig parses admiral.yaml strictly; name is the file name used in
// error messages.
func ParseConfig(data []byte, name string) (*Config, error) {
	if len(data) > maxConfigBytes {
		return nil, cfgErr(name, 0, "larger than 1 MiB")
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, cfgErr(name, 0, "not valid YAML: %s", strings.TrimPrefix(err.Error(), "yaml: "))
	}
	c := &Config{}
	if doc.Kind == 0 || len(doc.Content) == 0 {
		return c, nil // empty file: flags supply everything
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return nil, cfgErr(name, root.Line, "must be a mapping of keys (board, compose, ...)")
	}
	err := eachKey(name, root, func(key string, k, v *yaml.Node) error {
		switch key {
		case "board":
			return parseBoard(name, v, c)
		case "root":
			s, err := scalarString(name, key, v)
			if err != nil {
				return err
			}
			if !localmode.ValidKID(s) {
				return cfgErr(name, v.Line, "root %q is not a build root id (lr_ and 16 hex digits); the first 'admrl build' writes it", s)
			}
			c.Root = s
		case "devices":
			if v.Kind != yaml.SequenceNode || len(v.Content) > 16 {
				return cfgErr(name, v.Line, "devices must be a list of at most 16 addresses (192.168.1.40 or edge-2.local)")
			}
			for _, it := range v.Content {
				a, err := scalarString(name, "devices", it)
				if err != nil {
					return err
				}
				if a == "" || strings.ContainsAny(a, " /\t") {
					return cfgErr(name, it.Line, "devices: %q is not an address", a)
				}
				c.Devices = append(c.Devices, a)
			}
		case "lan":
			b, err := boolValue(name, key, v)
			if err != nil {
				return err
			}
			c.LAN = &b
		case "compose":
			s, err := scalarString(name, key, v)
			if err != nil {
				return err
			}
			if s == "" {
				return cfgErr(name, v.Line, "compose is empty")
			}
			c.Compose = s
		case "format":
			s, err := scalarString(name, key, v)
			if err != nil {
				return err
			}
			if !mediaindex.ValidFormat(s) {
				return cfgErr(name, v.Line, "format must be iso or img, not %q", s)
			}
			c.Format = s
		case "telemetry":
			on, err := onOff(name, v)
			if err != nil {
				return err
			}
			c.Telemetry = &on
		case "network":
			n, err := parseNetwork(name, v)
			if err != nil {
				return err
			}
			c.Network = n
		case "install":
			return parseInstall(name, v, &c.Install)
		default:
			return unknownKey(name, "", key, k.Line, topKeys)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return c, nil
}

// parseBoard reads `board: <id>` or `board: {base, dts, modules}`.
func parseBoard(file string, v *yaml.Node, c *Config) error {
	if v.Kind != yaml.MappingNode {
		s, err := scalarString(file, "board", v)
		if err != nil {
			return err
		}
		if !mediaindex.ValidBoardID(s) {
			return cfgErr(file, v.Line, "board %q is not a board id (see 'admrl build boards')", s)
		}
		c.Board = s
		return nil
	}
	err := eachKey(file, v, func(key string, k, val *yaml.Node) error {
		switch key {
		case "base":
			s, err := scalarString(file, "board.base", val)
			if err != nil {
				return err
			}
			if !mediaindex.ValidBoardID(s) {
				return cfgErr(file, val.Line, "board.base %q is not a board id (see 'admrl build boards')", s)
			}
			c.Board = s
		case "dts":
			if val.Kind != yaml.ScalarNode || strings.TrimSpace(val.Value) == "" {
				return cfgErr(file, val.Line, "board.dts must be a file name or the device tree source text")
			}
			c.DTS, c.DTSInline = val.Value, strings.Contains(strings.TrimSpace(val.Value), "\n")
			if !c.DTSInline {
				c.DTS = strings.TrimSpace(val.Value)
			}
		case "modules":
			if val.Kind != yaml.SequenceNode {
				return cfgErr(file, val.Line, "board.modules must be a list of module names")
			}
			for _, it := range val.Content {
				m, err := scalarString(file, "board.modules", it)
				if err != nil {
					return err
				}
				if !moduleRe.MatchString(m) {
					return cfgErr(file, it.Line, "board.modules: %q is not a module name", m)
				}
				c.Modules = append(c.Modules, m)
			}
		default:
			return unknownKey(file, "board", key, k.Line, boardKeys)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if c.Board == "" {
		return cfgErr(file, v.Line, "board.base is required (the Admiral board whose boot firmware the device uses)")
	}
	return nil
}

func unknownKey(file, parent, key string, line int, allowed []string) error {
	full := key
	if parent != "" {
		full = parent + "." + key
	}
	msg := fmt.Sprintf("unknown key %q (allowed: %s)", full, strings.Join(allowed, ", "))
	if h, ok := keyHints[key]; ok && parent == "" {
		msg += "; " + h
	}
	return cfgErr(file, line, "%s", msg)
}

// eachKey walks a mapping node, refusing duplicate and non-string keys.
func eachKey(file string, m *yaml.Node, fn func(key string, k, v *yaml.Node) error) error {
	seen := map[string]bool{}
	for i := 0; i+1 < len(m.Content); i += 2 {
		k, v := m.Content[i], m.Content[i+1]
		if k.Kind != yaml.ScalarNode || k.Tag == "!!merge" {
			return cfgErr(file, k.Line, "keys must be plain names")
		}
		if seen[k.Value] {
			return cfgErr(file, k.Line, "key %q appears twice", k.Value)
		}
		seen[k.Value] = true
		if err := fn(k.Value, k, v); err != nil {
			return err
		}
	}
	return nil
}

func scalarString(file, key string, v *yaml.Node) (string, error) {
	if v.Kind != yaml.ScalarNode || (v.Tag != "!!str" && v.Tag != "!!int" && v.Tag != "!!float") {
		return "", cfgErr(file, v.Line, "%s must be a string", key)
	}
	return strings.TrimSpace(v.Value), nil
}

func boolValue(file, key string, v *yaml.Node) (bool, error) {
	var b bool
	if v.Kind != yaml.ScalarNode || v.Tag != "!!bool" || v.Decode(&b) != nil {
		return false, cfgErr(file, v.Line, "%s must be true or false", key)
	}
	return b, nil
}

// onOff reads telemetry: on|off (YAML 1.2 reads on/off as strings) or a
// boolean.
func onOff(file string, v *yaml.Node) (bool, error) {
	if v.Kind == yaml.ScalarNode {
		switch strings.ToLower(v.Value) {
		case "on", "true":
			return true, nil
		case "off", "false":
			return false, nil
		}
	}
	return false, cfgErr(file, v.Line, "telemetry must be on or off")
}

func parseInstall(file string, v *yaml.Node, out *Install) error {
	if v.Kind != yaml.MappingNode {
		return cfgErr(file, v.Line, "install must be a mapping (requireDiskEncryption, requireTPM)")
	}
	return eachKey(file, v, func(key string, k, val *yaml.Node) error {
		switch key {
		case "requireDiskEncryption":
			b, err := boolValue(file, "install."+key, val)
			out.RequireDiskEncryption = b
			return err
		case "requireTPM":
			b, err := boolValue(file, "install."+key, val)
			out.RequireTPM = b
			return err
		}
		if why, ok := needOrg[key]; ok {
			b, err := boolValue(file, "install."+key, val)
			if err != nil {
				return err
			}
			if b {
				return cfgErr(file, k.Line, "install.%s needs an organisation (%s): claim the device and set it in the fleet's install policy", key, why)
			}
			return nil
		}
		return unknownKey(file, "install", key, k.Line, installKeys)
	})
}

// parseNetwork decodes the network node as api/network NetworkConfiguration
// with its JSON keys, refusing unknown ones.
func parseNetwork(file string, v *yaml.Node) (*network.NetworkConfiguration, error) {
	if v.Kind != yaml.MappingNode {
		return nil, cfgErr(file, v.Line, "network must be a mapping (interfaces, clientNetworks, bridges, nameservers)")
	}
	var raw any
	if err := v.Decode(&raw); err != nil {
		return nil, cfgErr(file, v.Line, "network: %v", err)
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return nil, cfgErr(file, v.Line, "network: %v", err)
	}
	var n network.NetworkConfiguration
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&n); err != nil {
		msg := err.Error()
		if f, ok := strings.CutPrefix(msg, "json: unknown field "); ok {
			return nil, cfgErr(file, v.Line, "network: unknown key %s (keys are those of the dashboard's network configuration: interfaces, clientNetworks, bridges, nameservers)", f)
		}
		var te *json.UnmarshalTypeError
		if errors.As(err, &te) && te.Field != "" {
			return nil, cfgErr(file, v.Line, "network.%s: wrong type (want %s)", te.Field, te.Type)
		}
		return nil, cfgErr(file, v.Line, "network: %s", strings.TrimPrefix(msg, "json: "))
	}
	return &n, nil
}

// ComposeCandidates are the names docker compose looks for, in order.
var ComposeCandidates = []string{"compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml"}

// FindCompose returns the compose file to build: flag (relative to the
// working directory), then the config's compose (relative to its file),
// then the first of ComposeCandidates in dir.
func FindCompose(flag string, c *Config, dir string) (string, error) {
	if flag != "" {
		return filepath.Abs(flag)
	}
	if c != nil && c.Compose != "" {
		p := c.Compose
		if !filepath.IsAbs(p) {
			p = filepath.Join(c.Dir, p)
		}
		return p, nil
	}
	if c != nil && c.Dir != "" {
		dir = c.Dir
	}
	for _, n := range ComposeCandidates {
		p := filepath.Join(dir, n)
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() {
			return p, nil
		}
	}
	return "", fmt.Errorf("no compose file in %s (looked for %s); pass --compose FILE", dir, strings.Join(ComposeCandidates, ", "))
}

// InstallPolicy is install-policy.json for standalone media: version 1, no
// fleet, nothing that needs an organisation.
func (c *Config) InstallPolicy() map[string]any {
	var in Install
	if c != nil {
		in = c.Install
	}
	return map[string]any{
		"version":                     1,
		"fleet_id":                    "",
		"require_tpm":                 in.RequireTPM,
		"require_secure_boot":         false,
		"require_disk_encryption":     in.RequireDiskEncryption,
		"require_recovery_key_escrow": false,
		"enroll_secure_boot_keys":     false,
	}
}
