package cli

import (
	"bytes"
	"context"
	"io"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/rescue"
	"github.com/qdynamicsco/admrl-cli/pkg/api"
	"github.com/spf13/cobra"
)

// The customer binary has none of the platform-admin commands or flags.
func TestCustomerHasNoAdminSurface(t *testing.T) {
	t.Setenv("ADMRL_CONFIG_DIR", t.TempDir())
	for _, name := range []string{"ssh-proxy", "ssh-config"} {
		code, out, e := cli(t, name, "x")
		if code != 2 || out != "" || !strings.Contains(e, `unknown command "`+name+`"`) || strings.Contains(e, "Did you mean") {
			t.Errorf("%s: %d %q %q", name, code, out, e)
		}
	}
	for _, args := range [][]string{
		{"exec", "x", "--debug", "--", "ls"}, {"shell", "x", "--debug"}, {"dump", "device", "x", "--unredacted"},
	} {
		code, _, e := cli(t, args...)
		if code != 2 || !strings.Contains(e, "unknown flag: --") {
			t.Errorf("%v: %d %q", args, code, e)
		}
	}
	for _, args := range [][]string{{"--help"}, {"exec", "--help"}, {"shell", "--help"}, {"dump", "device", "--help"}} {
		_, out, _ := cli(t, args...)
		for _, w := range []string{"ssh-proxy", "ssh-config", "--debug", "--unredacted", "ProxyCommand"} {
			if strings.Contains(out, w) {
				t.Errorf("%v: help mentions %q", args, w)
			}
		}
	}
}

// An extension adds commands, adds flags to built-in commands and uses them
// through Config.ExecSession and Config.DumpQuery.
func TestExtensionPoints(t *testing.T) {
	t.Setenv("ADMRL_CONFIG_DIR", t.TempDir())
	ran := false
	cfg := Config{Name: "admrl-x", Extend: func(e *Env, root *cobra.Command) {
		root.AddCommand(&cobra.Command{
			Use: "hello", Short: "test", GroupID: GroupOther, Annotations: map[string]string{AnnotationNoStore: "1"},
			RunE: func(*cobra.Command, []string) error {
				ran = true
				_, err := io.WriteString(e.Stdout(), "hi from "+e.Name())
				return err
			},
		}, &cobra.Command{
			Use: "bad", Short: "test", RunE: func(*cobra.Command, []string) error { return UsageError("try admrl hello") },
		})
		for _, path := range [][]string{{"exec"}, {"dump", "device"}} {
			c, _, _ := root.Find(path)
			c.Flags().Bool("extra", false, "an extension flag")
		}
	}}
	runCfg := func(args ...string) (int, string, string) {
		var out, errb bytes.Buffer
		code := Run(args, io.NopCloser(strings.NewReader("")), &out, &errb, cfg)
		return code, out.String(), errb.String()
	}
	if code, out, e := runCfg("hello"); code != 0 || !ran || out != "hi from admrl-x" {
		t.Fatalf("extension: %d %q %q", code, out, e)
	}
	if _, out, _ := runCfg("--help"); !strings.Contains(out, "hello") {
		t.Errorf("help: %q", out)
	}
	if _, out, _ := runCfg("exec", "--help"); !strings.Contains(out, "--extra") || !strings.Contains(out, "'admrl-x use-org'") {
		t.Errorf("exec help: %q", out)
	}
	if code, _, e := runCfg("bad"); code != 2 || !strings.Contains(e, "admrl-x: try admrl-x hello") || !strings.Contains(e, "Run 'admrl-x bad --help'") {
		t.Errorf("usage error: %d %q", code, e)
	}
	if code, out, _ := runCfg("completion", "zsh"); code != 0 || !strings.Contains(out, "#compdef admrl-x") {
		t.Errorf("completion: %.80q", out)
	}
	if _, out, _ := runCfg("version"); !strings.HasPrefix(out, "admrl-x ") {
		t.Errorf("version: %q", out)
	}

	// DumpQuery sees the parsed flags and adds to the query.
	d := newDocAPI(t)
	d.json(dumpPath, 200, dumpFixture(false))
	cfg.DumpQuery = func(cmd *cobra.Command, q url.Values) {
		if on, _ := cmd.Flags().GetBool("extra"); on {
			q.Set("extra", "1")
		}
	}
	if code, _, e := runCfg("dump", "device", testDevice, "--extra", "--live"); code != 0 {
		t.Fatalf("dump: %d %q", code, e)
	}
	if q := d.one("GET", "/v1/devices/"+testDevice+"/dump").Query; !strings.Contains(q, "extra=1") || !strings.Contains(q, "live=1") {
		t.Errorf("dump query %q", q)
	}
}

// Config.ExecSession picks the session shell and exec open; the grant must
// carry the chosen application and target, and the notice is printed.
func TestExecSessionHook(t *testing.T) {
	var service string
	kind := &ExecSession{
		Issue: func(ctx context.Context, c *api.Client, deviceID, svc string, k api.SessionKeys) (*api.ExecSession, error) {
			service = svc
			return c.ExecSession(ctx, deviceID, k, svc)
		},
		Application: rescue.ApplicationWorkloadExec, Target: "exec", Notice: "custom session",
	}
	cfg := Config{ExecSession: func(cmd *cobra.Command) *ExecSession {
		if cmd.Name() != "exec" {
			t.Errorf("asked for %s", cmd.Name())
		}
		return kind
	}}
	runCfg := func(args ...string) (int, string) {
		var errb lockedBuf
		code := Run(args, emptyStdin(), io.Discard, &errb, cfg)
		return code, errb.String()
	}
	newExecFixture(t, nil)
	if code, e := runCfg("exec", testDevice, "--relay", "--service", "web", "--", "ls"); code != 3 || !strings.Contains(e, "admrl: custom session") || service != "web" {
		t.Fatalf("code=%d service=%q %q", code, service, e)
	}
	kind.Application = rescue.ApplicationWorkloadDev
	if code, e := runCfg("exec", testDevice, "--relay", "--", "ls"); code != 1 || !strings.Contains(e, "different kind of session") || strings.Contains(e, "custom session") {
		t.Fatalf("wrong application accepted: %d %q", code, e)
	}
}

// Config.Interactive and Config.OpenURL drive the inline sign-in.
func TestSignInHooks(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ADMRL_CONFIG_DIR", dir)
	a := newLoginAPI(t)
	t.Setenv("ADMRL_API", a.srv.URL)
	var opened []string
	cfg := Config{Interactive: func() bool { return true }, OpenURL: func(u string) { opened = append(opened, u) }}
	var out, errb bytes.Buffer
	code := Run([]string{"exec", dev, "--", "true"}, noRead{t}, &out, &errb, cfg)
	if code != 1 || !strings.Contains(errb.String(), "workload_exec access") || len(opened) != 1 || a.starts.Load() != 1 {
		t.Fatalf("%d %v %q", code, opened, errb.String())
	}
}

func TestNameChangesErrorPrefix(t *testing.T) {
	t.Setenv("ADMRL_CONFIG_DIR", t.TempDir())
	var out, errb bytes.Buffer
	code := Run([]string{"gte"}, io.NopCloser(strings.NewReader("")), &out, &errb, Config{Name: "admrl-admin"})
	e := errb.String()
	if code != 2 || !strings.HasPrefix(e, `admrl-admin: unknown command "gte"`) || !strings.Contains(e, "Run 'admrl-admin --help' for usage.") || strings.Contains(e, "admrl:") {
		t.Fatalf("%d %q", code, e)
	}
	errb.Reset()
	code = Run([]string{"whoami"}, io.NopCloser(strings.NewReader("")), &out, &errb, Config{Name: "admrl-admin"})
	if code != 1 || !strings.HasPrefix(errb.String(), "admrl-admin: not signed in: run `admrl-admin login`") {
		t.Fatalf("%d %q", code, errb.String())
	}
}

func TestConfigDirAndAPI(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ADMRL_CONFIG_DIR", "")
	t.Setenv("ADMRL_API", "")
	a := newLoginAPI(t)
	writeCreds(t, dir, a.srv.URL, "admrl_cli_new", time.Now().Add(time.Hour))
	cfg := Config{ConfigDir: dir, APIURL: a.srv.URL}
	var out, errb bytes.Buffer
	if code := Run([]string{"whoami"}, io.NopCloser(strings.NewReader("")), &out, &errb, cfg); code != 0 || !strings.Contains(out.String(), a.srv.URL) {
		t.Fatalf("whoami: %d %q %q", code, out.String(), errb.String())
	}
	e := &Env{cfg: cfg}
	if s, err := e.Store(); err != nil || s.Path != filepath.Join(dir, "credentials.json") {
		t.Fatalf("store: %v %v", s, err)
	}
	if got := e.apiURL("", nil); got != a.srv.URL {
		t.Errorf("api: %q", got)
	}
	t.Setenv("ADMRL_CONFIG_DIR", filepath.Join(dir, "env"))
	e = &Env{cfg: cfg}
	if s, _ := e.Store(); s.Path != filepath.Join(dir, "env", "credentials.json") {
		t.Errorf("ADMRL_CONFIG_DIR must win: %s", s.Path)
	}
}
