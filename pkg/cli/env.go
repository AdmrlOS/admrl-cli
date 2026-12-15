package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/qdynamicsco/admrl-cli/pkg/api"
	"github.com/qdynamicsco/admrl-cli/pkg/credentials"
	"github.com/qdynamicsco/admrl-cli/pkg/login"
	"github.com/qdynamicsco/admrl-cli/pkg/ui"
	"github.com/qdynamicsco/admrl-cli/pkg/version"
)

// Env is one invocation of the CLI: its stdio, login store and settings.
// Commands added through Config.Extend receive it; its exported methods are
// what they may rely on.
type Env struct {
	cfg    Config
	stdin  io.ReadCloser
	stdout io.Writer
	stderr io.Writer
	store  *credentials.Store // set by needStore, only for commands that use the login
	now    func() time.Time
	ctx    context.Context // command context, for docClient
	// noLogin turns off the inline sign-in (--no-login).
	noLogin bool
	// color is --color; the zero value means auto.
	color ui.Mode
	// rescueApps are extra --app names of `rescue lan issue` (AddRescueApp).
	rescueApps map[string]string
}

// style is the colour style for stdout.
func (e *Env) style() ui.Style { return ui.For(e.stdout, e.color) }

// needStore resolves the credentials file. Only commands that read or
// write the login call it, so `admrl version` works without a config
// directory (no $HOME / %AppData%).
func (e *Env) needStore() error {
	if e.store != nil {
		return nil
	}
	if e.cfg.ConfigDir != "" && os.Getenv("ADMRL_CONFIG_DIR") == "" {
		e.store = &credentials.Store{Path: filepath.Join(e.cfg.ConfigDir, "credentials.json")}
		return nil
	}
	store, err := credentials.DefaultStore()
	if err != nil {
		return fmt.Errorf("%w (set ADMRL_CONFIG_DIR to choose where the login is stored)", err)
	}
	e.store = store
	return nil
}

// apiURL picks the API every command talks to: flag, $ADMRL_API_URL,
// $ADMRL_API, the saved login, Config.APIURL, then production. One order for
// every command, so a login to one API never mixes with another API's media,
// release keys or boards.
func (e *Env) apiURL(flagVal string, saved *credentials.Credentials) string {
	vals := []string{flagVal, os.Getenv("ADMRL_API_URL"), os.Getenv("ADMRL_API")}
	if saved != nil {
		vals = append(vals, saved.API)
	}
	for _, v := range append(vals, e.cfg.APIURL) {
		if v = strings.TrimSpace(v); v != "" {
			return strings.TrimRight(v, "/")
		}
	}
	return api.DefaultBaseURL
}

// apiFor is apiURL with the saved login read from the store, for commands
// that never sign in (build, board check, onboard).
func (e *Env) apiFor(flagVal string) string {
	var saved *credentials.Credentials
	if e.needStore() == nil {
		saved, _ = e.store.Load()
	}
	return e.apiURL(flagVal, saved)
}

func (e *Env) login(ctx context.Context, apiFlag, orgFlag string, noBrowser bool) error {
	base := e.apiURL(apiFlag, nil)
	c, err := api.New(base, version.UserAgent())
	if err != nil {
		return err
	}
	var openURL func(string)
	if !noBrowser && e.interactive() {
		openURL = e.openURL
	}
	host, _ := os.Hostname()
	tok, err := login.Run(ctx, c, login.Options{
		ClientName: e.name(), ClientHost: host, ClientVersion: version.Version, Out: e.stderr,
		OpenURL: openURL,
	})
	if err != nil {
		return err
	}
	if err := e.store.Save(&credentials.Credentials{API: c.BaseURL, Token: tok.AccessToken, UserID: tok.UserID, ExpiresAt: tok.ExpiresAt, Org: orgFlag}); err != nil {
		return fmt.Errorf("save login: %w", err)
	}
	st := ui.For(e.stderr, e.color)
	fmt.Fprintf(e.stderr, "%s The login lasts until %s.\n", st.Green("Signed in."), tok.ExpiresAt.Local().Format("Mon 2 Jan 15:04"))
	return nil
}

// client returns an API client with the stored, unexpired login. A command
// that is local-first (annNoStore: board try/promote) opens the store only
// when it turns out to need the login.
func (e *Env) client(apiFlag string) (*api.Client, error) {
	if err := e.needStore(); err != nil {
		return nil, err
	}
	saved, err := e.store.Load()
	if err != nil {
		return nil, err
	}
	if !saved.Valid(e.now()) {
		return nil, &needLoginError{msg: "your login has expired: run `admrl login`"}
	}
	base := e.apiURL(apiFlag, saved)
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
func (e *Env) signedOut(err error) error {
	if api.IsStatus(err, 401) {
		_ = e.store.Clear()
		return errors.New("your login is no longer valid (expired or signed out elsewhere): run `admrl login`")
	}
	return err
}

func (e *Env) whoami(ctx context.Context) error {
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

func (e *Env) logout(ctx context.Context) error {
	c, err := e.client("")
	if err == nil {
		if rerr := c.Logout(ctx); rerr != nil && !api.IsStatus(rerr, 401) {
			fmt.Fprintln(e.stderr, e.name()+": could not revoke the token server-side:", rerr)
		}
	}
	if err := e.store.Clear(); err != nil {
		return err
	}
	fmt.Fprintln(e.stderr, ui.For(e.stderr, e.color).Green("Signed out."))
	return nil
}
