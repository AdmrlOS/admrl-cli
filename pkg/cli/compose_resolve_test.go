package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func envMap(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
}

// resolveText returns the resolved document text.
func resolveText(t *testing.T, dir, src string, env map[string]string) (string, []string) {
	t.Helper()
	out, notes, err := resolveCompose([]byte(src), dir, envMap(env))
	if err != nil {
		t.Fatalf("resolve: %v\nnotes: %v", err, notes)
	}
	return string(out), notes
}

func mustContain(t *testing.T, text string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(text, w) {
			t.Errorf("missing %q in:\n%s", w, text)
		}
	}
}

func mustNotContain(t *testing.T, text string, bad ...string) {
	t.Helper()
	for _, w := range bad {
		if strings.Contains(text, w) {
			t.Errorf("unexpected %q in:\n%s", w, text)
		}
	}
}

func TestInterpolate(t *testing.T) {
	env := map[string]string{"A": "a", "EMPTY": "", "PORT": "8080"}
	var unset []string
	for _, tc := range []struct{ in, want string }{
		{"plain", "plain"},
		{"$A and ${A}", "a and a"},
		{"$$A", "$A"},
		{"${MISSING:-def}", "def"},
		{"${EMPTY:-def}", "def"},
		{"${EMPTY-def}", ""},
		{"${A:-def}", "a"},
		{"${MISSING-def}", "def"},
		{"${A:+alt}|${MISSING:+alt}|${EMPTY:+alt}|${EMPTY+alt}", "alt|||alt"},
		{"${MISSING:-${A}x}", "ax"},
		{"host:${PORT:-80}:80", "host:8080:80"},
		{"cost $ 5", "cost $ 5"},
		{"end$", "end$"},
		{"${MISSING}", ""},
	} {
		got, err := interpolate(tc.in, envMap(env), func(n string) { unset = append(unset, n) })
		if err != nil || got != tc.want {
			t.Errorf("%q = %q, %v; want %q", tc.in, got, err, tc.want)
		}
	}
	if strings.Join(unset, ",") != "MISSING" {
		t.Errorf("unset reports: %v", unset)
	}
	for _, bad := range []string{"${MISSING:?need it}", "${MISSING?need it}", "${EMPTY:?e}", "${}", "${A", "${1X}"} {
		if got, err := interpolate(bad, envMap(env), func(string) {}); err == nil {
			t.Errorf("%q = %q, want an error", bad, got)
		}
	}
	if _, err := interpolate("${MISSING:?need it}", envMap(env), func(string) {}); err == nil || !strings.Contains(err.Error(), "need it") {
		t.Errorf("message lost: %v", err)
	}
}

func TestParseDotenv(t *testing.T) {
	kv, err := parseDotenv([]byte("# c\nA=1\nexport B = two words # trailing\nC=\"q $A\\n\"\nD='raw $A'\nE=${A}${B:-x}\nF\nG\nH=\"multi\nline\"\nA=2\n"), envMap(map[string]string{"G": "from shell"}))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, e := range kv {
		got[e.k] = e.v
	}
	want := map[string]string{"A": "2", "B": "two words", "C": "q 1\n", "D": "raw $A", "E": "1two words", "G": "from shell", "H": "multi\nline"}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
	if _, has := got["F"]; has {
		t.Error("a bare KEY that is not set anywhere must be skipped")
	}
	if _, err := parseDotenv([]byte("not a line\n"), envMap(nil)); err == nil {
		t.Error("want an error for a line without =")
	}
	if _, err := parseDotenv([]byte("A=\"open\n"), envMap(nil)); err == nil {
		t.Error("want an error for an unterminated quote")
	}
}

func TestResolveInterpolatesAndKeepsYAML12Strings(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, ".env", "TAG=1.4\nFROM_ENV=file\nSHELL_WINS=file\n")
	out, notes := resolveText(t, dir, `
services:
  web:
    image: ghcr.io/acme/web:${TAG}
    restart: no
    privileged: true
    environment:
      DEBUG: yes
      ON: "off"
      FROM_ENV: ${FROM_ENV}
      SHELL_WINS: ${SHELL_WINS}
      PRICE: "$$5"
      N: 3
      WHEN: 2024-01-02
    ports: ["8080:80"]
    healthcheck:
      test: [CMD, "true"]
      retries: 3
`, map[string]string{"SHELL_WINS": "shell"})
	mustContain(t, out, "image: ghcr.io/acme/web:1.4", `restart: "no"`, "privileged: true", `DEBUG: "yes"`, `"ON": "off"`,
		"FROM_ENV: file", "SHELL_WINS: shell", "PRICE: $$5", `"N": 3`, `WHEN: "2024-01-02"`, `- 8080:80`, "retries: 3")
	mustNotContain(t, out, "restart: false", "DEBUG: true")
	mustContain(t, strings.Join(notes, "\n"), ".env loaded")
}

func TestResolveKeyThatYAML11ReadsAsBool(t *testing.T) {
	out, _ := resolveText(t, t.TempDir(), "services:\n  web:\n    image: x\n    environment:\n      YES: a\n      ON: b\n      n: c\n", nil)
	mustContain(t, out, `"YES": a`, `"ON": b`, `"n": c`)
	mustNotContain(t, out, "true:", "false:")
}

func TestResolveReescapesDollars(t *testing.T) {
	// A value that came out of interpolation or a file may hold a "$"; the
	// server interpolates again, so every one is doubled.
	dir := t.TempDir()
	writeFile(t, dir, "p.sh", "echo $HOME\n")
	out, _ := resolveText(t, dir, "services:\n  web:\n    image: x\n    command: [\"sh\", \"-c\", \"echo $$HOME ${V}\"]\n    volumes: [\"./p.sh:/p.sh\"]\n", map[string]string{"V": "a$b"})
	mustContain(t, out, "echo $$HOME a$$b", "echo $$HOME\n")
}

func TestResolveEnvFile(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "a.env", "A=file-a\nB=file-b\n")
	writeFile(t, dir, "b.env", "B=second\nA2=x\nC=${A2}-c\n")
	out, notes := resolveText(t, dir, `
services:
  web:
    image: x
    env_file:
      - ./a.env
      - path: ./b.env
      - path: ./absent.env
        required: false
    environment:
      - B=own
      - FROM_SHELL
      - UNSET_ONE
  db:
    image: y
    env_file: ./a.env
`, map[string]string{"FROM_SHELL": "sh"})
	mustContain(t, out, "A: file-a", "B: own", "C: x-c", "FROM_SHELL: sh", "B: file-b")
	mustNotContain(t, out, "env_file", "UNSET_ONE", "B: second")
	mustContain(t, strings.Join(notes, "\n"), "UNSET_ONE has no value", "absent.env does not exist", "inlined into environment (2 variables)")
	// A missing required file is an error naming the file.
	_, _, err := resolveCompose([]byte("services:\n  web:\n    image: x\n    env_file: ./nope.env\n"), dir, envMap(nil))
	if err == nil || !strings.Contains(err.Error(), "nope.env") {
		t.Errorf("err = %v", err)
	}
}

func TestResolveFileBinds(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "conf/mosquitto.conf", "listener 1883\n")
	writeFile(t, dir, "other/mosquitto.conf", "listener 9\n")
	writeFile(t, dir, "ha/configuration.yaml", "default_config:\n")
	if err := os.MkdirAll(filepath.Join(dir, "data"), 0o750); err != nil {
		t.Fatal(err)
	}
	out, notes := resolveText(t, dir, `
services:
  broker:
    image: eclipse-mosquitto
    volumes:
      - ./conf/mosquitto.conf:/mosquitto/config/mosquitto.conf:ro
      - ./data:/mosquitto/data
      - named:/var/lib/x
      - type: bind
        source: ./ha/configuration.yaml
        target: /config/configuration.yaml
        read_only: true
      - ./missing.conf:/etc/missing.conf
      - /etc/localtime:/etc/localtime:ro
  second:
    image: eclipse-mosquitto
    volumes:
      - ./conf/mosquitto.conf:/other/path.conf
      - ./other/mosquitto.conf:/etc/other.conf
volumes:
  named: {}
`, nil)
	mustContain(t, out, "mosquitto.conf:\n    content: |", "listener 1883", "mosquitto.conf-2:", "listener 9", "configuration.yaml:",
		"source: mosquitto.conf\n      target: /mosquitto/config/mosquitto.conf", "source: mosquitto.conf\n      target: /other/path.conf",
		"source: mosquitto.conf-2\n      target: /etc/other.conf", "target: /config/configuration.yaml",
		"- ./data:/mosquitto/data", "- named:/var/lib/x", "- ./missing.conf:/etc/missing.conf", "- /etc/localtime:/etc/localtime:ro")
	mustNotContain(t, out, "./conf/mosquitto.conf:", "read_only")
	if n := strings.Count(out, "listener 1883"); n != 1 {
		t.Errorf("a file bound twice is one config, found %d copies", n)
	}
	mustContain(t, strings.Join(notes, "\n"), "./missing.conf does not exist locally; left for the server")
}

func TestResolveConfigLimits(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "big.conf", strings.Repeat("x", maxConfigFileBytes+1))
	writeFile(t, dir, "bin.dat", "ok\xff\xfe")
	for _, tc := range []struct{ file, want string }{{"big.conf", "256 KiB"}, {"bin.dat", "not UTF-8"}} {
		_, _, err := resolveCompose([]byte("services:\n  web:\n    image: x\n    volumes: [\"./"+tc.file+":/c\"]\n"), dir, envMap(nil))
		if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "secret file") {
			t.Errorf("%s: %v", tc.file, err)
		}
	}
	// The set total is 1 MiB.
	var vols []string
	for i := 0; i < 5; i++ {
		name := string(rune('a'+i)) + ".conf"
		writeFile(t, dir, name, strings.Repeat("y", 250<<10))
		vols = append(vols, "\"./"+name+":/c"+name+"\"")
	}
	_, _, err := resolveCompose([]byte("services:\n  web:\n    image: x\n    volumes: ["+strings.Join(vols, ",")+"]\n"), dir, envMap(nil))
	if err == nil || !strings.Contains(err.Error(), "1 MiB") {
		t.Errorf("total: %v", err)
	}
}

func TestResolveTopLevelConfigFile(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "prom.yml", "global:\n  scrape_interval: 15s\n")
	out, _ := resolveText(t, dir, "services:\n  p:\n    image: prom\n    configs:\n      - source: prom\n        target: /etc/prom.yml\nconfigs:\n  prom:\n    file: ./prom.yml\n  inline:\n    content: hi\n", nil)
	mustContain(t, out, "prom:\n    content: |", "scrape_interval: 15s", "content: hi")
	mustNotContain(t, out, "file:")
}

func TestResolveExtends(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "common/base.yml", `
services:
  app:
    image: base-image
    env_file: ./app.env
    environment:
      - LEVEL=info
      - KEEP=1
    ports: ["80:80"]
    volumes: ["./cfg.txt:/etc/cfg.txt", "data:/data"]
    command: ["old"]
`)
	writeFile(t, dir, "common/app.env", "FROM_BASE=yes-file\n")
	writeFile(t, dir, "common/cfg.txt", "cfg\n")
	out, notes := resolveText(t, dir, `
services:
  template:
    image: tmpl
    labels: {a: "1"}
  web:
    extends:
      file: ./common/base.yml
      service: app
    environment:
      LEVEL: debug
    ports: ["443:443"]
    command: ["new"]
  worker:
    extends: template
    labels: {b: "2"}
`, nil)
	mustContain(t, out, "image: base-image", "LEVEL: debug", "KEEP: \"1\"", "FROM_BASE: yes-file", "- 80:80", "- 443:443",
		"- new", "data:/data", "target: /etc/cfg.txt", "image: tmpl", "a: \"1\"", "b: \"2\"")
	mustNotContain(t, out, "extends", "old", "LEVEL=info")
	mustContain(t, strings.Join(notes, "\n"), "services.web extends app from ./common/base.yml")
	// Cycles and unknown services are errors.
	for _, bad := range []string{
		"services:\n  a:\n    extends: b\n  b:\n    extends: a\n",
		"services:\n  a:\n    extends: nope\n",
		"services:\n  a:\n    extends: {file: ./common/base.yml, service: nope}\n",
	} {
		if _, _, err := resolveCompose([]byte(bad), dir, envMap(nil)); err == nil {
			t.Errorf("%q: want an error", bad)
		}
	}
}

func TestResolveInclude(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "db/compose.yml", "services:\n  db:\n    image: postgres:${PG:-16}\n    volumes: [\"./init.sql:/docker-entrypoint-initdb.d/init.sql\"]\nvolumes:\n  pgdata: {}\n")
	writeFile(t, dir, "db/init.sql", "create table t();\n")
	writeFile(t, dir, "db/.env", "PG=15\n")
	writeFile(t, dir, "cache.yml", "services:\n  cache:\n    image: redis:7\n")
	out, notes := resolveText(t, dir, "include:\n  - ./db/compose.yml\n  - path: ./cache.yml\nservices:\n  web:\n    image: web\n", nil)
	mustContain(t, out, "image: postgres:15", "image: redis:7", "image: web", "create table t();", "pgdata:", "init.sql:")
	mustNotContain(t, out, "include")
	mustContain(t, strings.Join(notes, "\n"), "include ./db/compose.yml merged (1 services)")

	// The same service in two files is an error, as in compose.
	if _, _, err := resolveCompose([]byte("include: [./cache.yml]\nservices:\n  cache:\n    image: other\n"), dir, envMap(nil)); err == nil || !strings.Contains(err.Error(), `"cache" is already defined`) {
		t.Errorf("duplicate: %v", err)
	}
	// A file that includes itself.
	writeFile(t, dir, "loop.yml", "include: [./loop.yml]\nservices: {a: {image: x}}\n")
	if _, _, err := resolveCompose([]byte("include: [./loop.yml]\nservices: {}\n"), dir, envMap(nil)); err == nil {
		t.Error("a cycle must be an error")
	}
	// Several override files in one include are not supported.
	if _, _, err := resolveCompose([]byte("include:\n  - path: [./cache.yml, ./db/compose.yml]\n"), dir, envMap(nil)); err == nil || !strings.Contains(err.Error(), "override files") {
		t.Errorf("path list: %v", err)
	}
}

func TestResolveRejectsNonCompose(t *testing.T) {
	for _, bad := range []string{"", "- a\n- b\n", "services: [unclosed\n", "just text"} {
		if _, _, err := resolveCompose([]byte(bad), t.TempDir(), envMap(nil)); err == nil {
			t.Errorf("%q: want an error", bad)
		}
	}
	if _, _, err := resolveCompose([]byte("services:\n  a:\n    image: ${NEED:?set NEED}\n"), t.TempDir(), envMap(nil)); err == nil || !strings.Contains(err.Error(), "set NEED") || !strings.Contains(err.Error(), "services.a.image") {
		t.Errorf("required variable: %v", err)
	}
}

func TestConfigBaseName(t *testing.T) {
	for in, want := range map[string]string{"mosquitto.conf": "mosquitto.conf", ".htpasswd": "htpasswd", "my file.cfg": "my-file.cfg", "_x": "x", "a+b.conf": "a_b.conf", "...": "config"} {
		if got := configBaseName(in); got != want {
			t.Errorf("%q = %q, want %q", in, got, want)
		}
	}
	if got := configBaseName(strings.Repeat("a", 90)); len(got) != 64 {
		t.Errorf("long name: %d", len(got))
	}
}
