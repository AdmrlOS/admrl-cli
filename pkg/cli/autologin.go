package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"

	"github.com/qdynamicsco/admrl-cli/pkg/api"
	"github.com/qdynamicsco/admrl-cli/pkg/credentials"
	"github.com/qdynamicsco/admrl-cli/pkg/login"
	"github.com/qdynamicsco/admrl-cli/pkg/version"
)

// Inline sign-in. When the login is missing, expired, for another API or
// revoked, commands that need it start the portal sign-in themselves and
// carry on, instead of asking the user to run `admrl login`.
//
// Everything here writes to stderr and never reads stdin: for a
// ProxyCommand stdout and stdin are the SSH byte stream.

// needLoginError marks a stored login that cannot be used as is (expired, or
// for a different API). A missing login is credentials.ErrNotSignedIn.
type needLoginError struct{ msg string }

func (e *needLoginError) Error() string { return e.msg }

// Hooks replaced by tests.
var (
	// isInteractive reports whether a person can approve a sign-in.
	isInteractive = defaultInteractive
	// openBrowser opens a URL, best effort.
	openBrowser = defaultOpenBrowser
)

func defaultInteractive() bool {
	if runtime.GOOS == "windows" {
		fi, err := os.Stderr.Stat()
		return err == nil && fi.Mode()&os.ModeCharDevice != 0
	}
	// ssh runs the ProxyCommand with stdin/stdout piped, but the controlling
	// terminal (if any) stays reachable.
	f, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return false
	}
	_ = f.Close()
	return true
}

func defaultOpenBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url) // #nosec G204 -- fixed opener binary; url is a login URL passed as a single argument
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url) // #nosec G204 -- fixed opener binary; url is a single argument
	default:
		if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
			return
		}
		cmd = exec.Command("xdg-open", url) // #nosec G204 -- fixed opener binary; url is a single argument
	}
	// nil Stdin/Stdout/Stderr connect to the null device, so the opener can
	// never write into the ssh stream.
	if err := cmd.Start(); err != nil {
		return
	}
	go func() { _ = cmd.Wait() }()
}

// autoLoginOK reports whether this invocation may start a sign-in.
func (e *Env) autoLoginOK() bool {
	if e.noLogin {
		return false
	}
	if v := strings.ToLower(os.Getenv("ADMRL_NO_AUTO_LOGIN")); v == "1" || v == "true" {
		return false
	}
	return e.interactive()
}

// interactive is Config.Interactive, else isInteractive.
func (e *Env) interactive() bool {
	if e.cfg.Interactive != nil {
		return e.cfg.Interactive()
	}
	return isInteractive()
}

// openURL is Config.OpenURL, else openBrowser.
func (e *Env) openURL(u string) {
	if e.cfg.OpenURL != nil {
		e.cfg.OpenURL(u)
		return
	}
	openBrowser(u)
}

// authClient is e.client plus inline sign-in when the login is unusable.
func (e *Env) authClient(ctx context.Context, apiFlag string) (*api.Client, error) {
	c, err := e.client(apiFlag)
	if err == nil {
		return c, nil
	}
	var nle *needLoginError
	if !errors.Is(err, credentials.ErrNotSignedIn) && !errors.As(err, &nle) {
		return nil, err
	}
	if !e.autoLoginOK() {
		return nil, err
	}
	saved, _ := e.store.Load()
	base := e.apiURL(apiFlag, saved)
	why := "you are not signed in"
	switch {
	case nle != nil && strings.Contains(nle.msg, "expired"):
		why = "your login has expired"
	case nle != nil:
		why = fmt.Sprintf("you are signed in to %s, not %s; signing in to %s replaces that login", saved.API, base, base)
	}
	if err := e.ensureLogin(ctx, base, "", why); err != nil {
		return nil, err
	}
	return e.client(apiFlag)
}

// ensureLogin runs the sign-in against base unless another process already
// did. rejected is the token the API just refused ("" if none): a stored
// login with a different token is the fresh one and is used as is.
func (e *Env) ensureLogin(ctx context.Context, base, rejected, why string) error {
	unlock, err := e.store.Lock(ctx, func() {
		fmt.Fprintln(e.stderr, e.name()+": another "+e.name()+" is signing in; waiting for it...")
	})
	if err != nil {
		return fmt.Errorf("sign in: %w", err)
	}
	defer unlock()

	saved, _ := e.store.Load()
	if saved.Valid(e.now()) && saved.Token != rejected &&
		strings.TrimRight(saved.API, "/") == strings.TrimRight(base, "/") {
		return nil
	}

	c, err := api.New(base, version.UserAgent())
	if err != nil {
		return err
	}
	fmt.Fprintf(e.stderr, e.name()+": %s; starting sign-in (disable with --no-login or ADMRL_NO_AUTO_LOGIN=1)\n", why)
	host, _ := os.Hostname()
	tok, err := login.Run(ctx, c, login.Options{
		ClientName: e.name(), ClientHost: host, ClientVersion: version.Version,
		Out: e.stderr, OpenURL: e.openURL,
	})
	if err != nil {
		return err
	}
	creds := &credentials.Credentials{API: c.BaseURL, Token: tok.AccessToken, UserID: tok.UserID, ExpiresAt: tok.ExpiresAt}
	if saved != nil && strings.TrimRight(saved.API, "/") == strings.TrimRight(c.BaseURL, "/") {
		creds.Org = saved.Org // an organisation id belongs to one API
	}
	if err := e.store.Save(creds); err != nil {
		return fmt.Errorf("save login: %w", err)
	}
	fmt.Fprintf(e.stderr, e.name()+": signed in until %s\n", tok.ExpiresAt.Local().Format("Mon 2 Jan 15:04"))
	return nil
}
