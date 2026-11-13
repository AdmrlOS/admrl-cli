package cli

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/spf13/cobra"
)

func TestHelpOnEnter(t *testing.T) {
	cases := []struct {
		args []string
		want []string
	}{
		{nil, []string{"admrl - Admiral command-line tool", "Commands:", "Session:", "Devices and fleets:", "Rollouts:", "Access:", "Other:",
			"Environment:", "ADMRL_API", "Exit codes:", "Getting help:"}},
		{[]string{"get"}, []string{"Usage:\n  admrl get <command> [flags]", "Subcommands:", "devices", "list devices", "organisation", "Examples:"}},
		{[]string{"rollout"}, []string{"Subcommands:", "create", "status", "pause", "resume", "cancel", "rollback"}},
		{[]string{"rollouts"}, []string{"Subcommands:", "create"}},
		{[]string{"dev"}, []string{"Subcommands:", "start", "run", "sync", "watch", "status", "end", "Exit status: 3 device busy"}},
		{[]string{"edgewire"}, []string{"Subcommands:", "forward", "stdio", "token"}},
		{[]string{"get", "?"}, []string{"Subcommands:", "devices"}},
		{[]string{"get", "-?"}, []string{"Subcommands:", "devices"}},
		{[]string{"rollout", "status", "?"}, []string{"Usage:\n  admrl rollout status <id|name> [flags]", "--watch"}},
		{[]string{"?"}, []string{"Commands:"}},
		{[]string{"help", "rollout", "status"}, []string{"admrl rollout status <id|name>", "Examples:"}},
		{[]string{"help", "rollout"}, []string{"Subcommands:", "pause"}},
		{[]string{"rollout", "status", "-h"}, []string{"admrl rollout status <id|name>", "Global flags:", "--color"}},
		{[]string{"get", "devices", "--help"}, []string{"Usage:\n  admrl get devices [<id|name>] [flags]", "--selector", "-l,"}},
		{[]string{"exec", "-h"}, []string{"-i, --stdin", "-t, --tty", "127"}},
		{[]string{"completion"}, []string{"bash", "zsh", "fish", "powershell"}},
	}
	for _, c := range cases {
		code, out, e := cli(t, c.args...)
		if code != 0 || e != "" {
			t.Errorf("%v: exit %d, stderr %q", c.args, code, e)
		}
		for _, w := range c.want {
			if !strings.Contains(out, w) {
				t.Errorf("%v: help lacks %q:\n%s", c.args, w, out)
			}
		}
		if strings.Contains(out, "\x1b[") {
			t.Errorf("%v: escape codes in help written to a buffer", c.args)
		}
	}
}

func TestHelpHidesDevelopmentFlags(t *testing.T) {
	for _, args := range [][]string{{"--help"}, {"shell", "--help"}, {"dev", "start", "--help"}} {
		_, out, _ := cli(t, args...)
		if strings.Contains(out, "--nats") || strings.Contains(out, "ADMRL_EDGEWIRE_TRUST") || strings.Contains(out, "_daemon") {
			t.Errorf("%v: development detail in customer help", args)
		}
	}
}

func TestQuestionHelpDoesNotRun(t *testing.T) {
	// No config dir and no login: help must not need either.
	t.Setenv("ADMRL_CONFIG_DIR", t.TempDir())
	if code, out, _ := cli(t, "apply", "?"); code != 0 || !strings.Contains(out, "admrl apply -f") {
		t.Errorf("apply ?: %d %q", code, out)
	}
	// After --, a ? is the remote command's argument, not a help request.
	if _, ok := questionArgs([]string{"exec", "d", "--", "?"}); ok {
		t.Error("? after -- treated as help")
	}
	code, _, e := cli(t, "get", "bogus", "?")
	if code != 2 || !strings.Contains(e, `unknown command "bogus"`) {
		t.Errorf("get bogus ?: %d %q", code, e)
	}
}

func TestUsageErrors(t *testing.T) {
	t.Setenv("ADMRL_CONFIG_DIR", t.TempDir())
	cases := []struct {
		args []string
		want []string
	}{
		{[]string{"gte"}, []string{`admrl: unknown command "gte"`, "Did you mean this?  get", "Run 'admrl --help' for usage."}},
		{[]string{"get", "devcies"}, []string{`unknown command "devcies" for "admrl get"`, "Did you mean this?  devices", "Run 'admrl get --help' for usage."}},
		{[]string{"rollout", "pasue"}, []string{"Did you mean this?  pause"}},
		{[]string{"get", "devices", "--nope"}, []string{"admrl: unknown flag: --nope", "Run 'admrl get devices --help' for usage."}},
		{[]string{"get", "devices", "-z"}, []string{"unknown shorthand flag: 'z'"}},
		{[]string{"get", "device"}, []string{"admrl get device: missing <id|name>", "Usage: admrl get device <id|name> [flags]", "Run 'admrl get device --help' for usage."}},
		{[]string{"rollback", "device", "x"}, []string{"admrl rollback device: missing <system|agent>"}},
		{[]string{"cp", "a"}, []string{"admrl cp: missing <device:volume>"}},
		{[]string{"whoami", "extra"}, []string{`admrl whoami: unexpected argument "extra"`}},
		{[]string{"--color", "rainbow", "version"}, []string{`invalid --color "rainbow"`}},
		{[]string{"exec", "a", "ls"}, []string{"put the command after --: admrl exec a [flags] -- ls"}},
	}
	for _, c := range cases {
		code, out, e := cli(t, c.args...)
		if code != 2 || out != "" {
			t.Errorf("%v: exit %d, stdout %q", c.args, code, out)
		}
		for _, w := range c.want {
			if !strings.Contains(e, w) {
				t.Errorf("%v: stderr lacks %q:\n%s", c.args, w, e)
			}
		}
		if strings.Contains(e, "Usage:\n  admrl") || strings.Contains(e, "Flags:") {
			t.Errorf("%v: usage error dumped the help:\n%s", c.args, e)
		}
	}
}

func TestBadOutputFormat(t *testing.T) {
	newDocAPI(t)
	code, _, e := cli(t, "get", "devices", "-o", "xml")
	if code != 2 || !strings.Contains(e, `unknown output format "xml"`) || !strings.Contains(e, "Run 'admrl get devices --help' for usage.") {
		t.Errorf("%d %s", code, e)
	}
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

func TestNetworkProblem(t *testing.T) {
	const raw = "https://api.admrl.co/v1/devices"
	dial := func(inner error) error {
		return &url.Error{Op: "Get", URL: raw, Err: &net.OpError{Op: "dial", Net: "tcp", Addr: &net.TCPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 443}, Err: inner}}
	}
	cases := []struct {
		name string
		err  error
		want string
		hint string
	}{
		{"refused", dial(os.NewSyscallError("connect", syscall.ECONNREFUSED)), "cannot reach api.admrl.co: connection refused", netHint},
		{"dns", &url.Error{Op: "Get", URL: raw, Err: &net.OpError{Op: "dial", Err: &net.DNSError{Err: "no such host", Name: "api.admrl.co", IsNotFound: true}}}, "cannot reach api.admrl.co: name lookup failed (no such host)", netHint},
		{"deadline", &url.Error{Op: "Get", URL: raw, Err: context.DeadlineExceeded}, "cannot reach api.admrl.co: timed out", netHint},
		{"net timeout", &url.Error{Op: "Get", URL: raw, Err: &net.OpError{Op: "read", Err: timeoutErr{}}}, "cannot reach api.admrl.co: timed out", netHint},
		{"bare deadline", context.DeadlineExceeded, "cannot reach the server: timed out", netHint},
		{"unknown CA", &url.Error{Op: "Get", URL: raw, Err: x509.UnknownAuthorityError{}}, "cannot verify the TLS certificate of api.admrl.co: certificate signed by unknown authority", "TLS"},
		{"eof", &url.Error{Op: "Get", URL: raw, Err: io.EOF}, "cannot reach api.admrl.co: the connection closed unexpectedly", netHint},
		{"reset", &url.Error{Op: "Get", URL: raw, Err: &net.OpError{Op: "read", Err: os.NewSyscallError("read", syscall.ECONNRESET)}}, "cannot reach api.admrl.co: connection reset", netHint},
		{"unreachable", dial(os.NewSyscallError("connect", syscall.ENETUNREACH)), "network is unreachable", netHint},
		{"proxy", &url.Error{Op: "Get", URL: raw, Err: &net.OpError{Op: "proxyconnect", Net: "tcp", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}}, "the proxy did not accept the connection", "HTTPS_PROXY"},
		{"wrapped", errors.Join(errors.New("list devices"), dial(os.NewSyscallError("connect", syscall.ECONNREFUSED))), "cannot reach api.admrl.co", netHint},
	}
	for _, c := range cases {
		msg, hint, ok := networkProblem(c.err)
		if !ok || !strings.Contains(msg, c.want) || !strings.Contains(hint, c.hint) {
			t.Errorf("%s: ok=%v msg=%q hint=%q", c.name, ok, msg, hint)
		}
	}
	for _, err := range []error{errors.New("boom"), io.EOF, &net.OpError{Op: "listen", Err: syscall.EADDRINUSE}} {
		if msg, _, ok := networkProblem(err); ok {
			t.Errorf("%v mapped to %q", err, msg)
		}
	}
}

func TestReportHidesGoErrorText(t *testing.T) {
	var out strings.Builder
	e := &Env{stderr: &out}
	err := &url.Error{Op: "Post", URL: "https://api.admrl.co/v1/cli/auth/device", Err: &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}}
	if code := e.report(nil, err); code != 1 {
		t.Errorf("code %d", code)
	}
	if got := out.String(); !strings.HasPrefix(got, "admrl: cannot reach api.admrl.co: connection refused\n"+netHint) || strings.Contains(got, `Post "`) || strings.Contains(got, "dial tcp") {
		t.Errorf("friendly output expected, got %q", got)
	}
	out.Reset()
	t.Setenv("ADMRL_DEBUG", "1")
	e.report(nil, err)
	if !strings.Contains(out.String(), `debug: Post "https://api.admrl.co`) {
		t.Errorf("ADMRL_DEBUG=1 should append the raw error: %q", out.String())
	}
}

func TestLoginUnreachableAPI(t *testing.T) {
	t.Setenv("ADMRL_CONFIG_DIR", t.TempDir())
	code, _, e := cli(t, "login", "--api", "http://127.0.0.1:1")
	if code != 1 || !strings.Contains(e, "cannot reach 127.0.0.1: connection refused") || strings.Contains(e, "dial tcp") {
		t.Errorf("%d %q", code, e)
	}
}

func TestServerErrorsAreShort(t *testing.T) {
	d := newDocAPI(t)
	d.on("GET /v1/devices", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(502)
		_, _ = io.WriteString(w, "<html><body>"+strings.Repeat("bad gateway ", 400)+"</body></html>")
	})
	code, _, e := cli(t, "get", "devices")
	if code != 1 || len(e) > 200 || strings.Contains(e, "<html>") || !strings.Contains(e, "try again shortly") {
		t.Errorf("%d (%d bytes) %q", code, len(e), e)
	}
}

func TestPanicIsRecovered(t *testing.T) {
	extraCommands = append(extraCommands, func(*Env) *cobra.Command {
		return &cobra.Command{Use: "boom", Short: "test", RunE: func(*cobra.Command, []string) error { panic("kaput") }}
	})
	t.Cleanup(func() { extraCommands = nil })
	t.Setenv("ADMRL_CONFIG_DIR", t.TempDir())
	code, _, e := cli(t, "boom")
	if code != 1 || !strings.Contains(e, "admrl: internal error: kaput") || !strings.Contains(e, "This is a bug. Please report it with: admrl version") ||
		strings.Contains(e, "goroutine") {
		t.Errorf("%d %q", code, e)
	}
	t.Setenv("ADMRL_DEBUG", "1")
	if _, _, e = cli(t, "boom"); !strings.Contains(e, "goroutine") {
		t.Errorf("ADMRL_DEBUG=1 should print the stack: %q", e)
	}
}

func TestFinishCodes(t *testing.T) {
	extraCommands = append(extraCommands,
		func(*Env) *cobra.Command {
			return &cobra.Command{Use: "pipe", Short: "test", RunE: func(*cobra.Command, []string) error {
				return &os.PathError{Op: "write", Path: "|1", Err: syscall.EPIPE}
			}}
		},
		func(*Env) *cobra.Command {
			return &cobra.Command{Use: "silent", Short: "test", RunE: func(*cobra.Command, []string) error { return errSilent{code: 7} }}
		})
	t.Cleanup(func() { extraCommands = nil })
	t.Setenv("ADMRL_CONFIG_DIR", t.TempDir())
	if code, out, e := cli(t, "pipe"); code != 141 || out != "" || e != "" {
		t.Errorf("broken pipe: %d %q %q", code, out, e)
	}
	if code, _, e := cli(t, "silent"); code != 7 || e != "" {
		t.Errorf("silent: %d %q", code, e)
	}
}

func TestVersionForms(t *testing.T) {
	_, out, _ := cli(t, "version")
	for _, w := range []string{"admrl ", "commit: ", "built: ", "go: go", "os/arch: "} {
		if !strings.Contains(out, w) {
			t.Errorf("version lacks %q: %q", w, out)
		}
	}
	for _, flag := range []string{"--version", "-V"} {
		_, one, _ := cli(t, flag)
		if strings.Count(one, "\n") != 1 || !strings.HasPrefix(one, "admrl ") {
			t.Errorf("%s: %q", flag, one)
		}
	}
}

func TestNoANSIInMachineOutput(t *testing.T) {
	d := newDocAPI(t)
	d.json("GET /v1/devices", 200, map[string]any{"code": 200, "msg": "Success", "data": []any{map[string]any{"id": testDevice, "name": "edge-1", "status": "online"}}})
	t.Setenv("NO_COLOR", "")
	t.Setenv("CLICOLOR_FORCE", "1")
	for _, format := range []string{"json", "yaml"} {
		_, out, _ := cli(t, "get", "devices", "-o", format)
		if out == "" || strings.Contains(out, "\x1b[") {
			t.Errorf("-o %s: %q", format, out)
		}
	}
	code, out, errs := cli(t, "get", "devices")
	if !strings.Contains(out, "\x1b[32monline\x1b[0m") {
		t.Fatalf("forced colour should paint the status: %d %q %q", code, out, errs)
	}
	// Alignment is computed on the plain text.
	plain := stripANSI(out)
	lines := strings.Split(strings.TrimSpace(plain), "\n")
	if strings.Index(lines[0], "STATUS") != strings.Index(lines[1], "online") {
		t.Errorf("columns misaligned:\n%s", plain)
	}
	if _, out, _ = cli(t, "--color", "never", "get", "devices"); strings.Contains(out, "\x1b[") {
		t.Errorf("--color never: %q", out)
	}
}

func stripANSI(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == 0x1b {
			for i < len(s) && s[i] != 'm' {
				i++
			}
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func TestColourInHelpAndErrors(t *testing.T) {
	t.Setenv("NO_COLOR", "")
	_, out, _ := cli(t, "--color", "always", "get")
	if !strings.Contains(out, "\x1b[1mUsage:\x1b[0m") {
		t.Errorf("headings not bold: %q", out)
	}
	_, _, e := cli(t, "--color=always", "gte")
	if !strings.Contains(e, "\x1b[31madmrl:\x1b[0m") || !strings.Contains(e, "\x1b[2mRun 'admrl --help' for usage.\x1b[0m") {
		t.Errorf("error not coloured: %q", e)
	}
	t.Setenv("NO_COLOR", "1")
	_, out, _ = cli(t, "get")
	if strings.Contains(out, "\x1b[") {
		t.Errorf("NO_COLOR: %q", out)
	}
}

// ---- completion ----

func TestCompletionScripts(t *testing.T) {
	for _, shell := range []string{"bash", "zsh", "fish", "powershell"} {
		code, out, e := cli(t, "completion", shell)
		if code != 0 || len(out) < 500 || !strings.Contains(out, "admrl") {
			t.Errorf("%s: %d %d bytes %q", shell, code, len(out), e)
		}
	}
	for shell, want := range map[string]string{"bash": "source <(admrl completion bash)", "zsh": "fpath", "fish": "completions/admrl.fish", "powershell": "Invoke-Expression"} {
		if _, out, _ := cli(t, "completion", shell, "--help"); !strings.Contains(out, want) {
			t.Errorf("%s help lacks the install line %q", shell, want)
		}
	}
}

func TestStaticCompletion(t *testing.T) {
	t.Setenv("ADMRL_CONFIG_DIR", t.TempDir())
	complete := func(args ...string) string {
		_, out, _ := cli(t, append([]string{"__complete"}, args...)...)
		return out
	}
	if out := complete("get", ""); !strings.Contains(out, "devices\tlist devices") || !strings.Contains(out, "organisation\t") {
		t.Errorf("get: %q", out)
	}
	if out := complete(""); !strings.Contains(out, "get\t") || strings.Contains(out, "_daemon") || strings.Contains(out, "__complete") {
		t.Errorf("root: %q", out)
	}
	if out := complete("get", "devices", "-o", ""); !strings.HasPrefix(out, "wide\nyaml\njson\n") {
		t.Errorf("-o: %q", out)
	}
	if out := complete("get", "device", "x", "-o", ""); strings.Contains(out, "wide") {
		t.Errorf("-o on a single document offers wide: %q", out)
	}
	for flagArgs, want := range map[string]string{
		"rollback device x ": "system\nagent", "probe device x --section ": "network", "dev start d . --restart ": "on-change",
		"--color ": "always", "rollout create --rollback ": "agent", "dev run d --signal ": "HUP",
	} {
		args := strings.Fields(flagArgs)
		if out := complete(append(args, "")...); !strings.Contains(out, want) {
			t.Errorf("%s: %q lacks %q", flagArgs, out, want)
		}
	}
	// Non-file flags do not fall back to files; file flags do.
	if out := complete("get", "devices", "--org", ""); !strings.Contains(out, ":4") {
		t.Errorf("--org: %q", out)
	}
	if out := complete("apply", "-f", ""); !strings.Contains(out, ":0") {
		t.Errorf("apply -f should complete files: %q", out)
	}
	if out := complete("dev", "start", "d", ".", "--ignore-file", ""); !strings.Contains(out, ":0") {
		t.Errorf("--ignore-file should complete files: %q", out)
	}
	if out := complete("cp", ""); !strings.Contains(out, ":0") {
		t.Errorf("cp should complete local files: %q", out)
	}
	if out := complete("help", "rollout", ""); !strings.Contains(out, "status\t") {
		t.Errorf("help rollout: %q", out)
	}
}

func TestDynamicCompletion(t *testing.T) {
	d := newDocAPI(t)
	d.json("GET /v1/devices", 200, map[string]any{"code": 200, "msg": "Success", "data": []any{
		map[string]any{"id": testDevice, "name": "edge-1"}, map[string]any{"id": "7a0d8c6e-5b7f-4c41-9d0e-1a2b3c4d5e6f", "name": "edge-2"}, map[string]any{"id": "x", "name": "lab-1"}}})
	d.json("GET /v1/fleets", 200, map[string]any{"code": 200, "msg": "Success", "data": []any{map[string]any{"id": "f1", "name": "prod"}}})
	complete := func(args ...string) string {
		_, out, e := cli(t, append([]string{"__complete"}, args...)...)
		if strings.Contains(e, "admrl:") {
			t.Errorf("completion printed an error: %q", e)
		}
		return out
	}
	out := complete("state", "device", "edge")
	if !strings.Contains(out, "edge-1\t"+testDevice) || !strings.Contains(out, "edge-2\t") || strings.Contains(out, "lab-1") || !strings.HasSuffix(strings.TrimSpace(out), ":4") {
		t.Errorf("devices: %q", out)
	}
	if out := complete("exec", ""); !strings.Contains(out, "lab-1") {
		t.Errorf("exec: %q", out)
	}
	if out := complete("move", "device", "edge-1", "--fleet", ""); !strings.Contains(out, "prod\tf1") {
		t.Errorf("--fleet: %q", out)
	}
	if out := complete("fleets", "duplicate", ""); !strings.Contains(out, "prod\tf1") {
		t.Errorf("fleets: %q", out)
	}
	if out := complete("rollback", "device", "edge-1", ""); strings.Contains(out, "edge-") || !strings.Contains(out, "system") {
		t.Errorf("rollback second arg: %q", out)
	}
	// Already has its argument: nothing more to offer.
	if out := complete("state", "device", "edge-1", ""); strings.Contains(out, "edge-") {
		t.Errorf("second arg: %q", out)
	}
	// --org given on the line is used.
	d.json("GET /v1/devices", 200, map[string]any{"code": 200, "msg": "Success", "data": []any{}})
	complete("state", "device", "--org", "9a0d8c6e-5b7f-4c41-9d0e-1a2b3c4d5e6f", "")
	last := d.requests("GET", "/v1/devices")
	if got := last[len(last)-1].Header.Get("X-Organization-ID"); got != "9a0d8c6e-5b7f-4c41-9d0e-1a2b3c4d5e6f" {
		t.Errorf("--org on the line was not used: %q", got)
	}
}

func TestCompletionFailsQuietly(t *testing.T) {
	// Not signed in: no candidates, no prompt, no error text.
	t.Setenv("ADMRL_CONFIG_DIR", t.TempDir())
	if code, out, e := cli(t, "__complete", "state", "device", ""); code != 0 || strings.TrimSpace(strings.Split(out, "\n")[0]) != ":4" || strings.Contains(e, "admrl:") {
		t.Errorf("signed out: %d %q %q", code, out, e)
	}
	// Offline.
	t.Setenv("ADMRL_API", "http://127.0.0.1:1")
	if _, out, _ := cli(t, "__complete", "state", "device", ""); !strings.HasPrefix(out, ":4") {
		t.Errorf("offline: %q", out)
	}
}

func TestCompletionTimesOut(t *testing.T) {
	d := newDocAPI(t)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	d.on("GET /v1/devices", func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})
	old := completeTimeout
	completeTimeout = 150 * time.Millisecond
	t.Cleanup(func() { completeTimeout = old })
	start := time.Now()
	_, out, _ := cli(t, "__complete", "state", "device", "")
	if !strings.HasPrefix(out, ":4") || time.Since(start) > 2*time.Second {
		t.Errorf("slow API: %q after %v", out, time.Since(start))
	}
}
