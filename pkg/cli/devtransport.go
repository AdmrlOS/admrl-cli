package cli

import (
	"context"
	"errors"
	"log"
	"strings"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/rescue"
	"github.com/qdynamicsco/admrl-cli/internal/devsync"
	"github.com/qdynamicsco/admrl-cli/pkg/api"
	"github.com/qdynamicsco/admrl-cli/pkg/sshproxy"
)

// devTransport issues developer-session (or file upload) credentials and
// dials the device over an EdgeWire rescue session, again after a link loss.
type devTransport struct {
	e         *Env
	df        *docFlags
	f         *devFlags
	deviceArg string
	target    string // "dev" or "files"
	base      context.Context
	logger    *log.Logger

	s        *sshproxy.Session
	deviceID string
	maxLife  int // seconds, from the fleet setting via the session response

	lastAuth bool // the last open failed on authentication
	gate     devsync.AuthGate
}

func (e *Env) newDevTransport(base context.Context, f *devFlags, deviceArg, target string) *devTransport {
	return &devTransport{e: e, df: &f.df, f: f, deviceArg: deviceArg, target: target, base: base, logger: log.New(e.stderr, e.name()+": ", 0)}
}

// application is the rescue application of the target.
func (t *devTransport) application() string {
	if t.target == "files" {
		return sshproxy.ApplicationWorkloadFiles
	}
	return sshproxy.ApplicationWorkloadDev
}

// open obtains a credential and connects to the mesh. A 401 triggers one
// inline sign-in, as in exec.
func (t *devTransport) open(ctx context.Context) error {
	e := t.e
	t.lastAuth = false
	e.noLogin = t.df.noLogin
	mode := sshproxy.Auto
	if t.f.relay {
		mode = sshproxy.RelayOnly
	} else if t.f.direct {
		mode = sshproxy.DirectOnly
	}
	attempt := func() (*sshproxy.Session, error) {
		c, err := e.execAPIClient(ctx, t.df, t.deviceArg)
		if err != nil {
			return nil, err
		}
		id, err := resolve(ctx, c, "devices", strings.TrimSuffix(t.deviceArg, ".admrl"))
		if err != nil {
			return nil, err
		}
		t.deviceID = id
		issue := func(ctx context.Context, device string, k api.SessionKeys) (*api.SSHSession, error) {
			if t.target == "files" {
				return c.FilesSession(ctx, device, k)
			}
			ds, err := c.DevSession(ctx, device, k)
			if err != nil {
				return nil, err
			}
			t.maxLife = ds.MaxLifeS
			return &ds.SSHSession, nil
		}
		src := e.ewSource(c)
		s, err := sshproxy.OpenWith(ctx, issue, sshproxy.Options{
			DeviceID: id, Mode: mode, NATSURL: t.f.natsURL, Log: t.logger, Debug: t.f.verbose, Quiet: true,
			Name: t.target, Application: t.application(), RenewCert: src.RenewCert, End: src.End,
		})
		if api.IsStatus(err, 401) {
			err = &reloginError{err: err, token: c.Token, base: c.BaseURL}
		}
		return s, err
	}
	s, err := attempt()
	var rl *reloginError
	if errors.As(err, &rl) && e.autoLoginOK() {
		if lerr := e.ensureLogin(ctx, rl.base, rl.token, "your login is no longer valid (expired or signed out elsewhere)"); lerr != nil {
			return lerr
		}
		s, err = attempt()
	}
	if err != nil {
		if errors.As(err, &rl) {
			err = rl.err
		}
		t.lastAuth = api.IsStatus(err, 401) || api.IsStatus(err, 403)
		var apiErr *api.Error
		if errors.As(err, &apiErr) && apiErr.Status != 401 {
			return errors.New(apiErr.Message)
		}
		return e.signedOut(err)
	}
	t.s = s
	return nil
}

// grantExpired reports whether the session's current grant can no longer be
// used to dial, so the credential has to be issued again.
func (t *devTransport) grantExpired() bool {
	cred := t.s.Credential()
	if cred.SignedGrant == nil {
		return true
	}
	g, err := rescue.DecodeSigned(*cred.SignedGrant)
	return err != nil || g == nil || g.EXP <= time.Now().Unix()
}

// sessionID is the rescue SID of the current credential (the dev session id).
func (t *devTransport) sessionID() string { return t.s.Credential().SessionID }

// dial is the devsync.Dialer: a connection that lives as long as the
// transport, not the call.
func (t *devTransport) dial(callCtx context.Context) (devsync.Conn, error) {
	if t.s == nil || t.grantExpired() {
		if t.s != nil {
			t.s.Close()
			t.s = nil
		}
		if err := t.open(callCtx); err != nil {
			return nil, t.gate.Observe(err, t.lastAuth)
		}
		_ = t.gate.Observe(nil, false)
	}
	ctx, cancel := context.WithCancel(t.base)
	stop := context.AfterFunc(callCtx, cancel)
	c, err := t.s.Connect(ctx)
	stop()
	if err != nil {
		cancel()
		return nil, err
	}
	return &devConn{Conn: c, cancel: cancel}, nil
}

func (t *devTransport) close() {
	if t.s != nil {
		t.s.Close()
		t.s = nil
	}
}

type devConn struct {
	*sshproxy.Conn
	cancel context.CancelFunc
}

func (c *devConn) Close() error { c.cancel(); return c.Conn.Close() }
