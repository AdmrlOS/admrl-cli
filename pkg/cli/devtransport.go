package cli

import (
	"context"
	"errors"
	"log"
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
	rs       *Rescue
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
	issue := func(c *api.Client) sshproxy.SessionFunc {
		return func(ctx context.Context, device string, k api.SessionKeys) (*api.SSHSession, error) {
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
	}
	rs, err := e.openRescue(ctx, RescueOpen{
		API: t.df.api, Org: t.df.org, NoLogin: t.df.noLogin, Device: t.deviceArg, Application: t.application(),
		LAN: t.f.lan, Issue: issue, Verbose: t.f.verbose, NoWait: t.f.noWait,
		Options: sshproxy.Options{Mode: mode, NATSURL: t.f.natsURL, Log: t.logger, Debug: t.f.verbose, Quiet: true, Name: t.target},
	})
	if err != nil {
		if isHeldEnd(err) {
			return &devsync.FatalError{Err: err} // a redial would hold a new session
		}
		var ue *exitErr
		if errors.As(err, &ue) {
			return err
		}
		t.lastAuth = api.IsStatus(err, 401) || api.IsStatus(err, 403)
		if errors.Is(err, errClientUpgrade) {
			return &devsync.FatalError{Err: err} // ends the redial loop
		}
		var apiErr *api.Error
		if errors.As(err, &apiErr) && apiErr.Status != 401 {
			return errors.New(apiErr.Message)
		}
		return e.signedOut(err)
	}
	t.rs, t.s, t.deviceID = rs, rs.Session, rs.DeviceID
	return nil
}

// grantExpired reports whether the session's current grant can no longer be
// used to dial, so the credential has to be issued again.
func (t *devTransport) grantExpired() bool {
	if t.s.LAN() {
		return false // a LAN session has no grant; each dial checks the credential
	}
	cred := t.s.Credential()
	if cred.SignedGrant == nil {
		return true
	}
	g, err := rescue.DecodeSigned(*cred.SignedGrant)
	return err != nil || g == nil || g.EXP <= time.Now().Unix()
}

// sessionID is the rescue SID of the current credential (the dev session id).
// Over the LAN there is no grant id: "" (files sessions ignore it; a dev
// session over the LAN can only rejoin one started online).
func (t *devTransport) sessionID() string { return t.s.Credential().SessionID }

// dial is the devsync.Dialer: a connection that lives as long as the
// transport, not the call.
func (t *devTransport) dial(callCtx context.Context) (devsync.Conn, error) {
	if t.s == nil || t.grantExpired() {
		if t.s != nil {
			t.rs.Close()
			t.s, t.rs = nil, nil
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
		t.rs.Close()
		t.s, t.rs = nil, nil
	}
}

type devConn struct {
	*sshproxy.Conn
	cancel context.CancelFunc
}

func (c *devConn) Close() error { c.cancel(); return c.Conn.Close() }
