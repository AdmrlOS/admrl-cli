package cli

import (
	"strings"
	"testing"
)

func TestLoginManualApproval(t *testing.T) {
	for _, tc := range []struct {
		name        string
		interactive bool
		args        []string
	}{
		{name: "noninteractive"},
		{name: "no-browser", interactive: true, args: []string{"--no-browser"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("ADMRL_CONFIG_DIR", t.TempDir())
			a := newLoginAPI(t)
			t.Setenv("ADMRL_API", a.srv.URL)
			opened := interactive(t)
			isInteractive = func() bool { return tc.interactive }
			code, _, stderr := cli(t, append([]string{"login"}, tc.args...)...)
			if code != 0 || len(*opened) != 0 {
				t.Fatalf("login: %d opened=%v stderr=%q", code, *opened, stderr)
			}
			if !strings.Contains(stderr, "https://p/activate") || !strings.Contains(stderr, "BCDF-GHJK") || !strings.Contains(stderr, "Signed in") {
				t.Fatalf("manual instructions: %q", stderr)
			}
		})
	}
}

func TestLoginOpenerFailureIsNonfatal(t *testing.T) {
	t.Setenv("ADMRL_CONFIG_DIR", t.TempDir())
	a := newLoginAPI(t)
	t.Setenv("ADMRL_API", a.srv.URL)
	interactive(t)
	// No opener executable can be found; never launch a real browser.
	t.Setenv("PATH", t.TempDir())
	t.Setenv("DISPLAY", ":0")
	openBrowser = defaultOpenBrowser
	if code, _, stderr := cli(t, "login"); code != 0 || !strings.Contains(stderr, "Signed in") {
		t.Fatalf("opener failure stopped login: %d %q", code, stderr)
	}
}

func TestLoginOpensApprovalPage(t *testing.T) {
	t.Setenv("ADMRL_CONFIG_DIR", t.TempDir())
	a := newLoginAPI(t)
	t.Setenv("ADMRL_API", a.srv.URL)
	opened := interactive(t)

	code, out, stderr := cli(t, "login")
	if code != 0 || out != "" {
		t.Fatalf("login: %d stdout=%q stderr=%q", code, out, stderr)
	}
	if len(*opened) != 1 || (*opened)[0] != "https://p/activate" {
		t.Fatalf("browser: %v", *opened)
	}
	if !strings.Contains(stderr, "https://p/activate") || !strings.Contains(stderr, "check the code matches:  BCDF-GHJK") || !strings.Contains(stderr, "Signed in") {
		t.Fatalf("instructions: %q", stderr)
	}
}
