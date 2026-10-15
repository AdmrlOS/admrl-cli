// Command admrl is the Admiral command-line tool.
//
//	admrl login                    sign in through the portal (once a day)
//	admrl whoami                   show who is signed in
//	admrl logout                   sign out and revoke the token
//	admrl ssh-proxy <device-id>    ProxyCommand for OpenSSH
//	admrl ssh-config               print an ~/.ssh/config block
//	admrl shell <device>           shell in the device's workload container
//	admrl exec <device> [-- cmd]   run a command in the workload container
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/qdynamicsco/admrl-cli/internal/api"
	"github.com/qdynamicsco/admrl-cli/internal/credentials"
	"github.com/qdynamicsco/admrl-cli/internal/login"
	"github.com/qdynamicsco/admrl-cli/internal/sshproxy"
	"github.com/qdynamicsco/admrl-cli/internal/version"
)

const usage = `admrl - Admiral command-line tool

Usage:
  admrl login [--api URL]          sign in through the portal
  admrl whoami                     show the signed-in user
  admrl logout                     sign out (revokes the token)
  admrl ssh-proxy [flags] <device> carry an SSH connection to a device (--no-login: never prompt)
  admrl ssh-config                 print an ~/.ssh/config entry
  admrl shell [flags] <device>     interactive shell in the device's workload container
  admrl exec [flags] <device> [-- command args...]   run a command in the workload container
  admrl edgewire forward [flags] <device> <target> <listen>   forward a local port or unix socket to a device target
  admrl edgewire stdio [flags] <device> <target>              pipe stdin/stdout to a device target
  admrl edgewire token [--ttl 1h] [--device id]... [--target id]...   print an EdgeWire token for other programs (shown once)
  admrl edgewire token revoke <id>
  admrl use-org [<org-id>]         show or set the organisation for the commands below
  admrl version

Devices, fleets and configurations (documents):
  admrl get devices|fleets|configurations [-l k=v] [-o wide|yaml|json]
  admrl get device|fleet|configuration <id|name> [-o yaml|json]
  admrl edit device|fleet|configuration <id|name> [--yes]
  admrl apply -f <file|-> [--dry-run]
  admrl diff -f <file|->
  admrl get|edit organisation [-o yaml|json]   the organisation document (spec.policy: device policy)
  admrl fleets duplicate <id|name> --name N [--description D] [--no-configuration]
  admrl configurations duplicate <id|name> --name N [--description D] [--version V]
  admrl move device <id|name> --fleet <id|name>
  admrl override device <id|name> --set k=v... [--unset k] [--expires 2h] | --clear
  admrl watch device <id|name>      stream condition, workload and progress changes
  admrl diagnose device <id|name>   verdict and issues
  admrl state device <id|name> [--live]
  admrl probe device <id|name> [--section s] [--timeout 20s]
  Common flags: --org <id>, --api URL. Exit codes: 0 ok, 1 error, 2 usage, 3 conflict.

Rollouts:
  admrl rollout create -f fleet.yaml [--canary 1] [--max-in-flight 50] [--max-unavailable 2]
        [--failure-threshold 0.1] [--progress-deadline 30m] [--name n] [--dry-run] [--watch]
  admrl rollout status <id|name> [--watch] [-o yaml|json]
  admrl rollout pause|resume <id|name>
  admrl rollout cancel|rollback <id|name> [--yes]

Signed out, expired or revoked? Commands that need the login start the sign-in
themselves (prompt on stderr, browser opened, then they carry on) when a
terminal is available; without one they fail with the old message.

Shell and exec (device by name or id; needs the workload_exec permission, and remote access enabled on the fleet):
  admrl shell edge-1                        interactive shell, detected automatically
  admrl exec edge-1 -- ls -l /data          one command; stdout/stderr/exit code pass through
  admrl exec edge-1 -it -- sh               -i keep stdin open, -t allocate a terminal
  tar c . | admrl exec edge-1 -i -- tar x -C /data
  Flags: -i, -t, --debug, -v, --relay, --direct, --org, --api, --no-login.
  -t is the default with no command when stdin and stdout are terminals.
  --debug: host busybox shell entered into the container's namespaces, for
  images without a shell (needs the shell permission, not just workload_exec).
  Exit codes: the command's own, 128+N when killed by signal N, 127 when the
  container has no shell, 125 for any other failure of the session itself.
  Ctrl-C reaches the remote process; without a terminal INT/TERM/HUP are forwarded.

SSH:
  ssh -o ProxyCommand='admrl ssh-proxy %%h' root@<device-id>
  or add the 'admrl ssh-config' block and run:  ssh root@<device-id>.admrl

Environment:
  ADMRL_API          API URL (default %s)
  ADMRL_CONFIG_DIR   where the login is stored
  ADMRL_ORG          organisation for document commands
  EDITOR, VISUAL     editor for admrl edit
  NO_COLOR           disable colour
  ADMRL_DEBUG=1      same as ssh-proxy -v
  ADMRL_EDGEWIRE_TRUST  dev: JSON file of EdgeWire issuer keys (replaces the embedded set)
  ADMRL_NO_AUTO_LOGIN=1  never start a sign-in inline (also --no-login); errors instead
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

type env struct {
	stdin  io.ReadCloser
	stdout io.Writer
	stderr io.Writer
	store  *credentials.Store // set by needStore, only for commands that use the login
	now    func() time.Time
	ctx    context.Context // command context, for docClient
	// noLogin turns off the inline sign-in (--no-login).
	noLogin bool
}

// needStore resolves the credentials file. Only commands that read or
// write the login call it, so `admrl version` and `admrl ssh-config` work
// without a config directory (no $HOME / %AppData%).
func (e *env) needStore() error {
	if e.store != nil {
		return nil
	}
	store, err := credentials.DefaultStore()
	if err != nil {
		return err
	}
	e.store = store
	return nil
}

// shutdownSignals end the command cleanly. OpenSSH sends SIGHUP to the
// ProxyCommand when ssh exits; without it the proxy dies before it can
// publish the relay's EOF marker and the device's sshd lingers.
var shutdownSignals = []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP}

func run(args []string, stdin io.ReadCloser, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprintf(stderr, usage, api.DefaultBaseURL)
		if len(args) == 0 {
			return 2
		}
		return 0
	}
	e := &env{stdin: stdin, stdout: stdout, stderr: stderr, now: time.Now}

	ctx, stop := context.WithCancel(context.Background())
	if args[0] != "shell" && args[0] != "exec" {
		// shell and exec handle INT/TERM/HUP themselves: they forward them to
		// the remote process rather than just ending.
		ctx, stop = signal.NotifyContext(context.Background(), shutdownSignals...)
	}
	defer stop()
	e.ctx = ctx

	var cmdErr error
	switch args[0] {
	case "login", "whoami", "logout", "ssh-proxy", "use-org", "shell", "exec", "edgewire",
		"get", "edit", "apply", "diff", "move", "override", "watch", "diagnose", "state", "probe", "rollout",
		"fleets", "fleet", "configurations", "configuration":
		if err := e.needStore(); err != nil {
			fmt.Fprintln(stderr, "admrl:", err)
			return 1
		}
	}
	switch args[0] {
	case "login":
		cmdErr = e.login(ctx, args[1:])
	case "whoami":
		cmdErr = e.whoami(ctx)
	case "logout":
		cmdErr = e.logout(ctx)
	case "ssh-proxy":
		cmdErr = e.sshProxy(ctx, args[1:])
	case "shell":
		cmdErr = e.shell(ctx, args[1:])
	case "exec":
		cmdErr = e.execCmd(ctx, args[1:])
	case "edgewire":
		cmdErr = e.edgewireCmd(ctx, args[1:])
	case "use-org":
		cmdErr = e.useOrg(args[1:])
	case "get":
		cmdErr = e.get(ctx, args[1:])
	case "edit":
		cmdErr = e.edit(ctx, args[1:])
	case "apply":
		cmdErr = e.apply(ctx, args[1:])
	case "diff":
		cmdErr = e.diff(ctx, args[1:])
	case "move":
		cmdErr = e.move(ctx, args[1:])
	case "override":
		cmdErr = e.override(ctx, args[1:])
	case "watch":
		cmdErr = e.watch(ctx, args[1:])
	case "diagnose":
		cmdErr = e.diagnose(ctx, args[1:])
	case "state":
		cmdErr = e.state(ctx, args[1:])
	case "probe":
		cmdErr = e.probe(ctx, args[1:])
	case "rollout", "rollouts":
		cmdErr = e.rollout(ctx, args[1:])
	case "fleets", "fleet":
		cmdErr = e.duplicateCmd(ctx, "fleets", args[1:])
	case "configurations", "configuration":
		cmdErr = e.duplicateCmd(ctx, "configurations", args[1:])
	case "ssh-config":
		fmt.Fprint(stdout, sshConfig)
	case "version", "--version":
		fmt.Fprintln(stdout, version.String())
	default:
		fmt.Fprintf(stderr, "admrl: unknown command %q\n\n", args[0])
		fmt.Fprintf(stderr, usage, api.DefaultBaseURL)
		return 2
	}
	if cmdErr != nil {
		return reportErr(stderr, cmdErr)
	}
	return 0
}

const sshConfig = `# Admiral devices: ssh root@<device-id>.admrl
Host *.admrl
    ProxyCommand admrl ssh-proxy %h
    # Device host keys are per device; keep them apart from your other hosts.
    UserKnownHostsFile ~/.ssh/known_hosts_admrl
    ServerAliveInterval 30
`

func apiURL(flagVal string, saved *credentials.Credentials) string {
	switch {
	case flagVal != "":
		return flagVal
	case os.Getenv("ADMRL_API") != "":
		return os.Getenv("ADMRL_API")
	case saved != nil && saved.API != "":
		return saved.API
	}
	return api.DefaultBaseURL
}

func (e *env) login(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	fs.SetOutput(e.stderr)
	apiFlag := fs.String("api", "", "API URL")
	orgFlag := fs.String("org", "", "default organisation for document commands")
	if err := fs.Parse(args); err != nil {
		return err
	}
	base := apiURL(*apiFlag, nil)
	c, err := api.New(base, version.UserAgent())
	if err != nil {
		return err
	}
	host, _ := os.Hostname()
	tok, err := login.Run(ctx, c, login.Options{
		ClientName: "admrl", ClientHost: host, ClientVersion: version.Version, Out: e.stderr,
	})
	if err != nil {
		return err
	}
	if err := e.store.Save(&credentials.Credentials{API: c.BaseURL, Token: tok.AccessToken, UserID: tok.UserID, ExpiresAt: tok.ExpiresAt, Org: *orgFlag}); err != nil {
		return fmt.Errorf("save login: %w", err)
	}
	fmt.Fprintf(e.stderr, "Signed in. The login lasts until %s.\n", tok.ExpiresAt.Local().Format("Mon 2 Jan 15:04"))
	return nil
}

// client returns an API client with the stored, unexpired login.
func (e *env) client(apiFlag string) (*api.Client, error) {
	saved, err := e.store.Load()
	if err != nil {
		return nil, err
	}
	if !saved.Valid(e.now()) {
		return nil, &needLoginError{msg: "your login has expired: run `admrl login`"}
	}
	base := apiURL(apiFlag, saved)
	if strings.TrimRight(base, "/") != strings.TrimRight(saved.API, "/") {
		return nil, &needLoginError{msg: fmt.Sprintf("signed in to %s, not %s: run `admrl login --api %s`", saved.API, base, base)}
	}
	c, err := api.New(base, version.UserAgent())
	if err != nil {
		return nil, err
	}
	c.Token = saved.Token
	return c, nil
}

// signedOut maps a 401 to the actionable message and clears a dead login.
func (e *env) signedOut(err error) error {
	if api.IsStatus(err, 401) {
		_ = e.store.Clear()
		return errors.New("your login is no longer valid (expired or signed out elsewhere): run `admrl login`")
	}
	return err
}

func (e *env) whoami(ctx context.Context) error {
	c, err := e.client("")
	if err != nil {
		return err
	}
	w, err := c.Whoami(ctx)
	if err != nil {
		return e.signedOut(err)
	}
	fmt.Fprintf(e.stdout, "user:    %s\napi:     %s\nexpires: %s (in %s)\n", w.UserID, c.BaseURL,
		w.ExpiresAt.Local().Format("Mon 2 Jan 15:04"), w.ExpiresAt.Sub(e.now()).Round(time.Minute))
	return nil
}

func (e *env) logout(ctx context.Context) error {
	c, err := e.client("")
	if err == nil {
		if rerr := c.Logout(ctx); rerr != nil && !api.IsStatus(rerr, 401) {
			fmt.Fprintln(e.stderr, "admrl: could not revoke the token server-side:", rerr)
		}
	}
	if err := e.store.Clear(); err != nil {
		return err
	}
	fmt.Fprintln(e.stderr, "Signed out.")
	return nil
}

func (e *env) sshProxy(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("ssh-proxy", flag.ContinueOnError)
	fs.SetOutput(e.stderr)
	relay := fs.Bool("relay", false, "skip the direct path and relay through the mesh")
	direct := fs.Bool("direct", false, "fail rather than relay")
	verbose := fs.Bool("v", false, "log transport details to stderr")
	natsURL := fs.String("nats", "", "mesh URL override (debugging)")
	apiFlag := fs.String("api", "", "API URL")
	noLogin := fs.Bool("no-login", false, "fail instead of starting a sign-in when signed out (or ADMRL_NO_AUTO_LOGIN=1)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	e.noLogin = *noLogin
	if d := os.Getenv("ADMRL_DEBUG"); d == "1" || d == "true" {
		*verbose = true
	}
	if fs.NArg() != 1 {
		return errors.New("usage: admrl ssh-proxy [--relay|--direct] [-v] <device-id>")
	}
	if *relay && *direct {
		return errors.New("--relay and --direct are mutually exclusive")
	}
	device := strings.TrimSuffix(strings.ToLower(fs.Arg(0)), ".admrl")
	if isTerminal(e.stdin) {
		// OpenSSH always pipes the ProxyCommand's stdin. A terminal means a
		// person ran it by hand: the device's sshd would print its banner,
		// read the next line typed as the client banner and hang up. Refuse
		// before signing in or opening a session on the device.
		return usageErr("admrl ssh-proxy carries an SSH connection for OpenSSH and is not run by hand.\n"+
			"Connect with:  ssh root@%[1]s.admrl   (once: admrl ssh-config >> ~/.ssh/config)\n"+
			"or:            ssh -o ProxyCommand='admrl ssh-proxy %%h' root@%[1]s\n"+
			"For the workload, use:  admrl shell %[1]s", device)
	}

	c, err := e.authClient(ctx, *apiFlag)
	if err != nil {
		return err
	}
	mode := sshproxy.Auto
	if *relay {
		mode = sshproxy.RelayOnly
	} else if *direct {
		mode = sshproxy.DirectOnly
	}
	logger := log.New(e.stderr, "admrl: ", 0)
	open := func(c *api.Client) (*sshproxy.Session, error) {
		src := e.ewSource(c) // the EdgeWire token is exchanged lazily, at the first renew/end
		return sshproxy.Open(ctx, c, sshproxy.Options{
			DeviceID: device, Mode: mode, NATSURL: *natsURL, Log: logger, Debug: *verbose,
			Renew: src.Renew, End: src.End,
		})
	}
	s, err := open(c)
	if api.IsStatus(err, 401) && e.autoLoginOK() {
		// Revoked or expired server-side: sign in again once and retry once.
		if lerr := e.ensureLogin(ctx, c.BaseURL, c.Token, "your login is no longer valid (expired or signed out elsewhere)"); lerr != nil {
			return lerr
		}
		if c, err = e.client(*apiFlag); err != nil {
			return err
		}
		s, err = open(c)
	}
	if err != nil {
		var apiErr *api.Error
		if errors.As(err, &apiErr) && apiErr.Status != 401 {
			return errors.New(apiErr.Message)
		}
		return e.signedOut(err)
	}
	defer s.Close()
	if *verbose {
		cred := s.Credential()
		name := cred.DeviceName
		if name == "" {
			name = cred.DeviceID
		}
		logger.Printf("connecting to %s", name)
	}
	return s.Proxy(ctx, e.stdin, e.stdout)
}
