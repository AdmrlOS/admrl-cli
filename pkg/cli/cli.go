// Package cli is the admrl command tree. cmd/admrl runs it as the customer
// binary; another program can run the same tree under its own name, add
// commands and flags through Config.Extend, and change what shell, exec and
// dump device do with their flags through Config.ExecSession and
// Config.DumpQuery.
package cli

import (
	"context"
	"io"
	"net/url"
	"os"

	"github.com/qdynamicsco/admrl-cli/pkg/api"
	"github.com/qdynamicsco/admrl-cli/pkg/credentials"
	"github.com/qdynamicsco/admrl-cli/pkg/ewtrust"
	"github.com/qdynamicsco/admrl-cli/pkg/ui"
	"github.com/spf13/cobra"
)

// Config selects the program a Run builds.
type Config struct {
	// Name is the program name: the root command, the prefix of error
	// lines ("<name>: ..."), the completion script names and the commands
	// shown in help text. Empty means "admrl".
	Name string
	// ConfigDir is where the login is stored when $ADMRL_CONFIG_DIR is
	// unset. Empty means <user config dir>/admrl.
	ConfigDir string
	// APIURL is the API used when neither --api, $ADMRL_API nor the saved
	// login names one (build, board and onboard: --api, $ADMRL_API_URL,
	// $ADMRL_API). Empty means api.DefaultBaseURL.
	APIURL string
	// EdgeWireTrust, if set, replaces the embedded EdgeWire issuer keys
	// (a trust file: roots and legacy issuer entries) for the whole process;
	// $ADMRL_EDGEWIRE_TRUST still wins. See ewtrust.SetOverride.
	EdgeWireTrust []byte
	// Extend, if set, is called with the root command after the built-in
	// commands are added, to add more. Root groups GroupSession,
	// GroupDevices, GroupRollouts, GroupAccess and GroupOther exist;
	// AnnotationNoStore marks a command that works without a config
	// directory. Errors a command returns are reported like every other
	// command's (see UsageError). Extend may also add flags to the
	// built-in commands (root.Find) and wrap their RunE.
	Extend func(e *Env, root *cobra.Command)
	// ExecSession, if set, is asked by shell and exec (cmd is the command
	// running, flags parsed) which session to open; nil means the workload
	// exec session.
	ExecSession func(cmd *cobra.Command) *ExecSession
	// DumpQuery, if set, may add parameters to the query of the dump
	// device request (cmd is the command running, flags parsed).
	DumpQuery func(cmd *cobra.Command, q url.Values)
	// Interactive, if set, replaces the check whether a person can approve
	// an inline sign-in (by default: a controlling terminal exists).
	Interactive func() bool
	// OpenURL, if set, replaces opening the sign-in page in the browser.
	OpenURL func(url string)
}

// Root command group IDs, for cobra.Command.GroupID.
const (
	GroupSession  = grpSession
	GroupDevices  = grpDevices
	GroupRollouts = grpRollout
	GroupAccess   = grpAccess
	GroupOther    = grpOther
)

// AnnotationNoStore, set to "1" in cobra.Command.Annotations, marks a command
// that does not read or write the login, so it runs without a config
// directory (no $HOME).
const AnnotationNoStore = annNoStore

// Run is the whole program: it runs args (without the program name) and
// returns the exit code. It never calls os.Exit.
func Run(args []string, stdin io.ReadCloser, stdout, stderr io.Writer, cfg Config) int {
	// The SDK drives QUIC over pion's packet conn, so quic-go cannot size the
	// socket buffers and logs a once-per-process warning through the standard
	// logger. It is noise for a CLI; honour an explicit user setting.
	if os.Getenv("QUIC_GO_DISABLE_RECEIVE_BUFFER_WARNING") == "" {
		_ = os.Setenv("QUIC_GO_DISABLE_RECEIVE_BUFFER_WARNING", "true")
	}
	if cfg.Name == "" {
		cfg.Name = "admrl"
	}
	if cfg.EdgeWireTrust != nil {
		ewtrust.SetOverride(cfg.EdgeWireTrust)
	}
	return runCfg(args, stdin, stdout, stderr, cfg)
}

// run is the customer program; tests use it.
func run(args []string, stdin io.ReadCloser, stdout, stderr io.Writer) int {
	return Run(args, stdin, stdout, stderr, Config{})
}

// name is the program name.
func (e *Env) name() string {
	if e.cfg.Name == "" {
		return "admrl"
	}
	return e.cfg.Name
}

// Name is the program name (Config.Name).
func (e *Env) Name() string { return e.name() }

// Stdin is the program's standard input.
func (e *Env) Stdin() io.ReadCloser { return e.stdin }

// Stdout is the program's standard output.
func (e *Env) Stdout() io.Writer { return e.stdout }

// Stderr is the program's standard error: diagnostics, prompts and the
// inline sign-in go here.
func (e *Env) Stderr() io.Writer { return e.stderr }

// Style is the colour style for w, following --color, NO_COLOR and whether
// w is a terminal. Never colour a data stream.
func (e *Env) Style(w io.Writer) ui.Style { return ui.For(w, e.color) }

// StdinIsTerminal reports whether stdin is a terminal.
func (e *Env) StdinIsTerminal() bool { return isTerminal(e.stdin) }

// Store is the credentials store holding the login, resolved from
// $ADMRL_CONFIG_DIR, Config.ConfigDir or the user config directory.
func (e *Env) Store() (*credentials.Store, error) {
	if err := e.needStore(); err != nil {
		return nil, err
	}
	return e.store, nil
}

// AuthClient returns an API client carrying the stored login for apiFlag
// ("" means $ADMRL_API, the saved login, Config.APIURL, then production).
// When the login is missing, expired or for another API it starts the
// portal sign-in on stderr (never reading stdin or writing stdout) and
// carries on, unless noLogin, $ADMRL_NO_AUTO_LOGIN or no terminal forbid it;
// then the error tells the user to sign in.
func (e *Env) AuthClient(ctx context.Context, apiFlag string, noLogin bool) (*api.Client, error) {
	if err := e.needStore(); err != nil {
		return nil, err
	}
	e.noLogin = noLogin
	return e.authClient(ctx, apiFlag)
}

// Relogin handles a 401 from rejected (a client from AuthClient): when an
// inline sign-in is allowed it signs in again (once, shared with other
// processes) and returns a fresh client for apiFlag. Otherwise, or if the
// sign-in fails, it returns an error; pass a 401 that remains to SignedOut.
func (e *Env) Relogin(ctx context.Context, apiFlag string, rejected *api.Client) (*api.Client, error) {
	if !e.autoLoginOK() {
		return nil, e.SignedOut(&api.Error{Status: 401})
	}
	if err := e.ensureLogin(ctx, rejected.BaseURL, rejected.Token, "your login is no longer valid (expired or signed out elsewhere)"); err != nil {
		return nil, err
	}
	return e.client(apiFlag)
}

// SignedOut maps an API 401 to the "run login" message and clears the dead
// login; other errors are returned unchanged.
func (e *Env) SignedOut(err error) error {
	if e.store == nil {
		return err
	}
	return e.signedOut(err)
}

// Args requires min and allows at most max (negative: any) positional
// arguments, named by names in the "missing <name>" usage error (exit 2).
func Args(min, max int, names ...string) cobra.PositionalArgs { return posArgs(min, max, names...) }

// UsageError is a usage mistake: it exits 2 and, for a one-line message,
// is followed by the command's "Run '<name> <path> --help'" hint.
func UsageError(format string, a ...any) error { return usageErr(format, a...) }
