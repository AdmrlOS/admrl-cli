package cli

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
)

// resolveForm resolves args against the tree without running anything:
// the command, its parsed flags and its positional arguments.
func resolveForm(t *testing.T, args ...string) (*cobra.Command, []string) {
	t.Helper()
	e := &Env{stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
	cmd, rest, err := e.newRoot().Find(args)
	if err != nil {
		t.Fatalf("%v: find: %v", args, err)
	}
	if err := cmd.ParseFlags(rest); err != nil {
		t.Fatalf("%v: flags: %v", args, err)
	}
	pos := cmd.Flags().Args()
	if err := cmd.ValidateArgs(pos); err != nil {
		t.Fatalf("%v: args: %v", args, err)
	}
	return cmd, pos
}

// TestEveryDocumentedInvocationResolves guards the migration: each form the
// old usage text showed must still reach the right command with the right
// flags and arguments.
func TestEveryDocumentedInvocationResolves(t *testing.T) {
	const id = "6a0d8c6e-5b7f-4c41-9d0e-1a2b3c4d5e6f"
	cases := []struct {
		args  []string
		path  string
		flags []string // flags that must be marked as set
		pos   int      // expected positional arguments
	}{
		{[]string{"login", "--api", "https://x.example", "--no-browser"}, "admrl login", []string{"api", "no-browser"}, 0},
		{[]string{"login", "--org", id}, "admrl login", []string{"org"}, 0},
		{[]string{"whoami"}, "admrl whoami", nil, 0},
		{[]string{"logout"}, "admrl logout", nil, 0},
		{[]string{"shell", "edge-1"}, "admrl shell", nil, 1},
		{[]string{"shell", "-v", "--relay", "--org", id, "--api", "https://x", "--no-login", "edge-1"}, "admrl shell", []string{"verbose", "relay", "org", "api", "no-login"}, 1},
		{[]string{"exec", "edge-1", "--", "ls", "-l", "/data"}, "admrl exec", nil, 4},
		{[]string{"exec", "edge-1", "-it", "--", "sh"}, "admrl exec", []string{"stdin", "tty"}, 2},
		{[]string{"exec", "edge-1", "-i", "--", "tar", "x", "-C", "/data"}, "admrl exec", []string{"stdin"}, 5},
		{[]string{"exec", "-i", "-t", "edge-1"}, "admrl exec", []string{"stdin", "tty"}, 1},
		{[]string{"dev", "start", "edge-1", "./out:/opt/app"}, "admrl dev start", nil, 2},
		{[]string{"dev", "start", "edge-1", "./a:/a", "./b:/b", "--image", "r/i:1", "--restart", "signal=HUP", "--ttl", "2h", "--max-life", "8h",
			"--ignore-file", ".x", "--max-file-size", "10", "--keep", "--relay", "--json"}, "admrl dev start",
			[]string{"image", "restart", "ttl", "max-life", "ignore-file", "max-file-size", "keep", "relay", "json"}, 3},
		{[]string{"dev", "run", "edge-1", "--", "./app", "--selftest"}, "admrl dev run", nil, 3},
		{[]string{"dev", "run", "edge-1", "--restart", "--signal", "HUP", "--no-sync", "-i", "-t", "--cwd", "/x", "--env", "A=b", "--json", "--", "x"}, "admrl dev run",
			[]string{"restart", "signal", "no-sync", "stdin", "tty", "cwd", "env", "json"}, 2},
		{[]string{"dev", "sync", "edge-1", "--json"}, "admrl dev sync", []string{"json"}, 1},
		{[]string{"dev", "watch", "edge-1"}, "admrl dev watch", nil, 1},
		{[]string{"dev", "status"}, "admrl dev status", nil, 0},
		{[]string{"dev", "status", "edge-1", "--json"}, "admrl dev status", []string{"json"}, 1},
		{[]string{"dev", "end", "edge-1", "--no-apply", "--json"}, "admrl dev end", []string{"no-apply", "json"}, 1},
		{[]string{"dev", "end", "edge-1", "--apply"}, "admrl dev end", []string{"apply"}, 1},
		{[]string{"cp", "./config.yaml", "./certs", "edge-1:data/etc"}, "admrl cp", nil, 3},
		{[]string{"cp", "--max-file-size", "5", "a", "edge-1:data"}, "admrl cp", []string{"max-file-size"}, 2},
		{[]string{"cp", "./fix.conf", id + ":data", "--lan", "only"}, "admrl cp", []string{"lan"}, 2},
		{[]string{"exec", "edge-1", "--lan", "only", "--lan-addr", "192.0.2.10", "--", "uptime"}, "admrl exec", []string{"lan", "lan-addr"}, 2},
		{[]string{"shell", "--lan", "never", "edge-1"}, "admrl shell", []string{"lan"}, 1},
		{[]string{"dev", "run", "edge-1", "--lan", "auto", "--", "x"}, "admrl dev run", []string{"lan"}, 2},
		{[]string{"rescue", "lan", "issue", "--device", "edge-1", "--app", "exec", "--app", "files"}, "admrl rescue lan issue", []string{"device", "app"}, 0},
		{[]string{"rescue", "lan", "issue", "--fleet", "site-a", "--app", "exec", "--ttl", "72h"}, "admrl rescue lan issue", []string{"fleet", "app", "ttl"}, 0},
		{[]string{"rescue", "lan", "issue", "--device", "edge-1", "--app", "dev", "--service", "web"}, "admrl rescue lan issue", []string{"device", "app", "service"}, 0},
		{[]string{"rescue", "lan", "list"}, "admrl rescue lan list", nil, 0},
		{[]string{"mcu", "upload", "build/door.s3.aot", "--ref", "https://example.com/door.wasm", "--json"}, "admrl mcu upload", []string{"ref", "json"}, 1},
		{[]string{"mcu", "list", "--json", "--org", id}, "admrl mcu list", []string{"json", "org"}, 0},
		{[]string{"rescue", "lan", "list", "--local"}, "admrl rescue lan list", []string{"local"}, 0},
		{[]string{"rescue", "lan", "revoke", "rl_0123456789abcdef0123"}, "admrl rescue lan revoke", nil, 1},
		{[]string{"edgewire", "forward", "--relay", "-v", "edge-1", "web", "127.0.0.1:8080"}, "admrl edgewire forward", []string{"relay", "verbose"}, 3},
		{[]string{"edgewire", "stdio", "--direct", "--debug", "edge-1", "web"}, "admrl edgewire stdio", []string{"direct", "debug"}, 2},
		{[]string{"edgewire", "token", "--ttl", "1h", "--device", "a", "--device", "b", "--target", "t"}, "admrl edgewire token", []string{"ttl", "device", "target"}, 0},
		{[]string{"edgewire", "token", "revoke", "tok1"}, "admrl edgewire token revoke", nil, 1},
		{[]string{"use-org"}, "admrl use-org", nil, 0},
		{[]string{"use-org", id}, "admrl use-org", nil, 1},
		{[]string{"get", "devices"}, "admrl get devices", nil, 0},
		{[]string{"get", "devices", "-l", "a=b", "-l", "c=d", "-o", "wide"}, "admrl get devices", []string{"selector", "output"}, 0},
		{[]string{"get", "fleets", "-o", "yaml"}, "admrl get fleets", []string{"output"}, 0},
		{[]string{"get", "configurations", "-o", "json"}, "admrl get configurations", []string{"output"}, 0},
		{[]string{"get", "device", "edge-1", "-o", "json"}, "admrl get device", []string{"output"}, 1},
		{[]string{"get", "-o", "json", "fleet", "prod"}, "admrl get fleet", []string{"output"}, 1}, // flags may precede the noun, as before
		{[]string{"get", "configuration", "c1"}, "admrl get configuration", nil, 1},
		{[]string{"get", "organisation", "-o", "yaml"}, "admrl get organisation", []string{"output"}, 0},
		{[]string{"get", "org"}, "admrl get organisation", nil, 0},
		{[]string{"get", "dev", "edge-1"}, "admrl get device", nil, 1},
		{[]string{"get", "configs"}, "admrl get configurations", nil, 0},
		{[]string{"edit", "device", "edge-1", "--yes"}, "admrl edit device", []string{"yes"}, 1},
		{[]string{"edit", "fleet", "f"}, "admrl edit fleet", nil, 1},
		{[]string{"edit", "configuration", "c"}, "admrl edit configuration", nil, 1},
		{[]string{"edit", "organisation"}, "admrl edit organisation", nil, 0},
		{[]string{"apply", "-f", "x.yaml", "--dry-run"}, "admrl apply", []string{"filename", "dry-run"}, 0},
		{[]string{"apply", "-f", "-"}, "admrl apply", []string{"filename"}, 0},
		{[]string{"diff", "-f", "x.yaml"}, "admrl diff", []string{"filename"}, 0},
		{[]string{"fleets", "duplicate", "prod", "--name", "N", "--description", "D", "--no-configuration"}, "admrl fleets duplicate", []string{"name", "description", "no-configuration"}, 1},
		{[]string{"fleet", "duplicate", "prod", "--name", "N"}, "admrl fleets duplicate", []string{"name"}, 1},
		{[]string{"fleet", "bootloader", "get", "prod", "--json"}, "admrl fleets bootloader get", []string{"json"}, 1},
		{[]string{"fleets", "bootloader", "set", "prod", "--kind", "admiral-boot", "--finalize", "--yes", "--json"}, "admrl fleets bootloader set", []string{"kind", "finalize", "yes", "json"}, 1},
		{[]string{"fleet", "bootloader", "devices", "prod", "--stage", "blocked", "--search", "e", "--page", "2", "--limit", "50", "--json"}, "admrl fleets bootloader devices", []string{"stage", "search", "page", "limit", "json"}, 1},
		{[]string{"fleet", "attestation", "get", "prod", "--json"}, "admrl fleets attestation get", []string{"json"}, 1},
		{[]string{"fleets", "attestation", "set", "prod", "--mode", "enforce", "--yes", "--json"}, "admrl fleets attestation set", []string{"mode", "yes", "json"}, 1},
		{[]string{"device", "attestation", "show", "edge-1", "--json"}, "admrl device attestation show", []string{"json"}, 1},
		{[]string{"device", "attestation", "waive", "edge-1", "--reason", "r", "--minutes", "30", "--json"}, "admrl device attestation waive", []string{"reason", "minutes", "json"}, 1},
		{[]string{"device", "attestation", "unwaive", "edge-1"}, "admrl device attestation unwaive", nil, 1},
		{[]string{"configurations", "duplicate", "c", "--name", "N", "--version", "3"}, "admrl configurations duplicate", []string{"name", "version"}, 1},
		{[]string{"configuration", "duplicate", "c", "--name", "N"}, "admrl configurations duplicate", []string{"name"}, 1},
		{[]string{"move", "device", "edge-1", "--fleet", "prod"}, "admrl move device", []string{"fleet"}, 1},
		{[]string{"override", "device", "edge-1", "--set", "a=b", "--set", "c=d", "--reset", "p", "--unset", "q", "--expires", "2h"}, "admrl override device", []string{"set", "reset", "unset", "expires"}, 1},
		{[]string{"override", "device", "edge-1", "--clear"}, "admrl override device", []string{"clear"}, 1},
		{[]string{"watch", "device", "edge-1"}, "admrl watch device", nil, 1},
		{[]string{"diagnose", "device", "edge-1", "-o", "json"}, "admrl diagnose device", []string{"output"}, 1},
		{[]string{"dump", "device", "edge-1", "--section", "usb", "-f", "x", "--live", "--probe", "-o", "json"}, "admrl dump device", []string{"section", "file", "live", "probe", "output"}, 1},
		{[]string{"device", "exit", "edge-1", "--image", "https://h/i.img.xz", "--sha256", "ab", "--size", "5", "--yes"}, "admrl device exit", []string{"image", "sha256", "size", "yes"}, 1},
		{[]string{"device", "exit", "edge-1", "--confirm"}, "admrl device exit", []string{"confirm"}, 1},
		{[]string{"device", "exit", "edge-1", "--abort", "--yes"}, "admrl device exit", []string{"abort", "yes"}, 1},
		{[]string{"device", "exit", "edge-1", "--retry"}, "admrl device exit", []string{"retry"}, 1},
		{[]string{"device", "exit", "edge-1", "--status", "-o", "json"}, "admrl device exit", []string{"status", "output"}, 1},
		{[]string{"onboard", "--token", "aot_x", "--api", "https://x", "--disk", "/dev/sda", "--stage", "/dev/sdb", "--handoff", "bootnext",
			"--no-capture", "--yes", "--dry-run"}, "admrl onboard", []string{"token", "api", "disk", "stage", "handoff", "no-capture", "yes", "dry-run"}, 0},
		{[]string{"state", "device", "edge-1", "--live"}, "admrl state device", []string{"live"}, 1},
		{[]string{"probe", "device", "edge-1", "--section", "network", "--timeout", "20s"}, "admrl probe device", []string{"section", "timeout"}, 1},
		{[]string{"rollback", "device", "edge-1", "system", "--to", "1.2", "--force", "--yes"}, "admrl rollback device", []string{"to", "force", "yes"}, 2},
		{[]string{"rollback", "device", "edge-1", "agent"}, "admrl rollback device", nil, 2},
		{[]string{"rollout", "create", "-f", "fleet.yaml", "--canary", "1", "--max-in-flight", "50", "--max-unavailable", "2",
			"--failure-threshold", "0.1", "--progress-deadline", "30m", "--name", "n", "--dry-run", "--watch"}, "admrl rollout create",
			[]string{"filename", "canary", "max-in-flight", "max-unavailable", "failure-threshold", "progress-deadline", "name", "dry-run", "watch"}, 0},
		{[]string{"rollout", "create", "-f", "fleet.yaml", "--rollback", "system", "--to", "v"}, "admrl rollout create", []string{"rollback", "to"}, 0},
		{[]string{"rollout", "create", "-f", "fleet.yaml", "--soak", "15m", "--gate", "a", "--gate", "b", "--on-gate-failure", "rollback"}, "admrl rollout create",
			[]string{"soak", "gate", "on-gate-failure"}, 0},
		{[]string{"rollout", "status", "r1", "--watch", "-o", "json"}, "admrl rollout status", []string{"watch", "output"}, 1},
		{[]string{"rollout", "status", "r1", "-w"}, "admrl rollout status", []string{"watch"}, 1},
		{[]string{"rollout", "get", "r1"}, "admrl rollout status", nil, 1},
		{[]string{"rollouts", "status", "r1"}, "admrl rollout status", nil, 1},
		{[]string{"rollout", "pause", "r1"}, "admrl rollout pause", nil, 1},
		{[]string{"rollout", "resume", "r1"}, "admrl rollout resume", nil, 1},
		{[]string{"rollout", "cancel", "r1", "--yes"}, "admrl rollout cancel", []string{"yes"}, 1},
		{[]string{"rollout", "rollback", "r1", "--yes"}, "admrl rollout rollback", []string{"yes"}, 1},
		{[]string{"version"}, "admrl version", nil, 0},
		{[]string{"completion", "zsh"}, "admrl completion zsh", nil, 0},
		{[]string{"help", "get"}, "admrl help", nil, 1},
		{[]string{"dev", "_daemon", "--no-login", "edge-1", "./out:/opt"}, "admrl dev _daemon", []string{"no-login"}, 2},
	}
	for _, c := range cases {
		args := c.args
		cmd, pos := resolveForm(t, args...)
		if cmd.CommandPath() != c.path {
			t.Errorf("%v: resolved %q, want %q", args, cmd.CommandPath(), c.path)
		}
		for _, f := range c.flags {
			if !cmd.Flags().Changed(f) {
				t.Errorf("%v: flag --%s not set", args, f)
			}
		}
		if len(pos) != c.pos {
			t.Errorf("%v: positionals %v, want %d", args, pos, c.pos)
		}
	}
}

// The command after -- is never parsed as flags, and the arguments before
// it are the device.
func TestExecDashDash(t *testing.T) {
	cmd, pos := resolveForm(t, "exec", "edge-1", "-it", "--", "sh", "-c", "ls -l")
	if cmd.ArgsLenAtDash() != 1 || len(pos) != 4 || pos[1] != "sh" || pos[3] != "ls -l" {
		t.Errorf("dash=%d pos=%q", cmd.ArgsLenAtDash(), pos)
	}
	if !cmd.Flags().Changed("stdin") || !cmd.Flags().Changed("tty") {
		t.Error("-it did not set -i and -t")
	}
	cmd, _ = resolveForm(t, "dev", "run", "edge-1", "--", "./app", "--selftest", "-i")
	if cmd.Flags().Changed("stdin") {
		t.Error("-i after -- was parsed as a flag")
	}
}

func TestEveryCommandHasHelpAndExamples(t *testing.T) {
	e := &Env{stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		if c.Hidden {
			return
		}
		if c.HasParent() && (c.Short == "" || c.Short != strings.ToLower(c.Short[:1])+c.Short[1:] || strings.HasSuffix(c.Short, ".")) {
			t.Errorf("%s: Short %q must be non-empty, start lower-case, no trailing period", c.CommandPath(), c.Short)
		}
		if c.Example == "" && c.HasParent() {
			t.Errorf("%s has no examples", c.CommandPath())
		}
		for _, s := range c.Commands() {
			walk(s)
		}
	}
	walk(e.newRoot())
}

// The daemon is started with the flags the user set plus the positionals;
// they must parse back to the same session.
func TestDaemonArgsRoundTrip(t *testing.T) {
	dir := t.TempDir()
	e := &Env{stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
	cmd, pos := resolveForm(t, "dev", "start", "edge-1", dir+":/opt/app", "--image", "r/i:1", "--restart", "signal=HUP",
		"--ttl", "90m", "--max-life", "8h", "--keep", "--relay", "--max-file-size", "77", "--ignore-file", ".nope", "-v", "--color", "never")
	args := daemonArgs(cmd.Flags(), pos)
	f, err := e.parseStart("dev _daemon", args)
	if err != nil {
		t.Fatalf("%v: %v", args, err)
	}
	if f.device != "edge-1" || f.image != "r/i:1" || f.restart != "signal=HUP" || f.ttl != 90*time.Minute || f.maxLife != 8*time.Hour ||
		!f.keep || !f.relay || f.maxFileSize != 77 || f.ignoreFile != ".nope" || !f.verbose || len(f.mounts) != 1 {
		t.Errorf("round trip lost something: %+v from %v", f, args)
	}
	for _, a := range args {
		if a == "--help" || a == "--help=false" {
			t.Errorf("help flag leaked into the daemon args: %v", args)
		}
	}
}
