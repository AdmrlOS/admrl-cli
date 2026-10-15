package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AdmrlOS/edgewire/grant"
	"github.com/qdynamicsco/admrl-cli/internal/api"
	"github.com/qdynamicsco/admrl-cli/internal/credentials"
)

// ewReuseMargin is how long a cached EdgeWire token must still live to be
// reused; a shorter one is exchanged again.
const ewReuseMargin = 5 * time.Minute

// ewMaxForced caps how many times one process may discard a cached EdgeWire
// token and exchange a new one after a 401. Without it a backend that
// answers 401 to every token would make each renewal mint (and leak) another
// token.
const ewMaxForced = 3

var ewForced atomic.Int32

// ewSource supplies the EdgeWire token the session routes need, cached
// beside the CLI login (credentials.json) per API URL + organisation.
type ewSource struct {
	e   *env
	c   *api.Client
	org string
	// mu serialises run: it sets c.EdgeWireToken, which Renew (the renewal
	// goroutine) and End (shutdown) would otherwise race on.
	mu sync.Mutex
}

// orgID resolves the organisation: explicit, $ADMRL_ORG, then the saved one.
func (e *env) orgID(explicit string) string {
	if explicit != "" {
		return explicit
	}
	if o := os.Getenv("ADMRL_ORG"); o != "" {
		return o
	}
	if e.store != nil {
		if saved, err := e.store.Load(); err == nil {
			return saved.Org
		}
	}
	return ""
}

// ewSource returns a source for c. The organisation comes from c.OrgID,
// else the usual defaults; a session's own org (api.WithOrg on the call's
// context) wins for calls about that session.
func (e *env) ewSource(c *api.Client) *ewSource {
	return &ewSource{e: e, c: c, org: e.orgID(c.OrgID)}
}

// token returns a usable EdgeWire token for org: the cached one with more
// than five minutes left, else a freshly exchanged (and cached) one. force
// skips the cache.
func (s *ewSource) token(ctx context.Context, org string, force bool) (string, error) {
	now := s.e.now()
	if force {
		if ewForced.Add(1) > ewMaxForced {
			return "", errors.New("the API keeps rejecting EdgeWire tokens; giving up (run `admrl login` again)")
		}
	} else if saved, err := s.e.store.Load(); err == nil {
		if t := saved.EdgeWireFor(s.c.BaseURL, org, now, ewReuseMargin); t != nil {
			return t.Token, nil
		}
	}
	// The exchange needs the org header; c may be an org-less client.
	xc := *s.c
	xc.OrgID = org
	tok, id, exp, err := xc.ExchangeEdgeWireToken(ctx, api.EdgeWireScope{})
	if err != nil {
		return "", err
	}
	// Merge under the file lock so a login saved meanwhile is not
	// overwritten with stale data.
	_ = s.e.store.Update(func(saved *credentials.Credentials) error {
		saved.SetEdgeWire(credentials.EdgeWireToken{API: s.c.BaseURL, Org: org, Token: tok, ID: id, ExpiresAt: exp}, now)
		return nil
	}) // best effort: the token still works uncached
	return tok, nil
}

func (s *ewSource) drop(org string) {
	_ = s.e.store.Update(func(saved *credentials.Credentials) error {
		saved.DropEdgeWire(s.c.BaseURL, org)
		return nil
	})
}

// run calls f with the EdgeWire token set on the client. On a 401 it drops
// the cached token, exchanges once and retries once.
func (s *ewSource) run(ctx context.Context, f func() error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	org := s.org
	if o := api.OrgFrom(ctx); o != "" {
		org = o
	}
	for attempt := 0; ; attempt++ {
		tok, err := s.token(ctx, org, attempt > 0)
		if err != nil {
			return err
		}
		s.c.EdgeWireToken = tok
		err = f()
		if attempt == 0 && api.IsStatus(err, 401) {
			s.drop(org)
			continue
		}
		return err
	}
}

// Session, Renew and End are the api.Client calls behind run.
func (s *ewSource) Session(ctx context.Context, device string, targets []string, preset string, k api.SessionKeys) (out *api.SSHSession, err error) {
	err = s.run(ctx, func() (e error) { out, e = s.c.EdgeWireSession(ctx, device, targets, preset, k); return })
	return
}

func (s *ewSource) Renew(ctx context.Context, sid string, cur grant.SignedGrant, natsPub string) (out grant.SignedGrant, err error) {
	err = s.run(ctx, func() (e error) { out, e = s.c.RenewEdgeWire(ctx, sid, cur, natsPub); return })
	return
}

func (s *ewSource) End(ctx context.Context, sid string) error {
	return s.run(ctx, func() error { return s.c.EndEdgeWire(ctx, sid) })
}

// edgewireToken implements `admrl edgewire token [flags]` and
// `admrl edgewire token revoke <id>`.
func (e *env) edgewireToken(ctx context.Context, args []string) error {
	const usage = "usage: admrl edgewire token [--ttl 1h] [--device id]... [--target id]...\n" +
		"       admrl edgewire token revoke <id>"
	var df docFlags
	var ttl time.Duration = time.Hour
	var devices, targets stringList
	if len(args) > 0 && args[0] == "revoke" {
		fs := e.flags("edgewire token revoke", &df)
		pos, err := parseArgs(fs, args[1:])
		if err != nil {
			return err
		}
		if len(pos) != 1 {
			return usageErr("%s", usage)
		}
		c, err := e.docClient(&df)
		if err != nil {
			return err
		}
		if err := c.RevokeEdgeWireToken(ctx, pos[0]); err != nil {
			return e.ewAPIError(err)
		}
		// Forget a cached copy of the revoked token.
		_ = e.store.Update(func(saved *credentials.Credentials) error {
			keep := saved.EdgeWire[:0:0]
			for _, t := range saved.EdgeWire {
				if t.ID != pos[0] {
					keep = append(keep, t)
				}
			}
			saved.EdgeWire = keep
			return nil
		})
		fmt.Fprintf(e.stderr, "Revoked EdgeWire token %s.\n", pos[0])
		return nil
	}
	fs := e.flags("edgewire token", &df)
	fs.DurationVar(&ttl, "ttl", time.Hour, "token lifetime (default 1h, maximum 24h)")
	fs.Var(&devices, "device", "limit the token to this device id or name (repeatable)")
	fs.Var(&targets, "target", "limit the token to this target id (repeatable)")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageErr("%s", usage)
	}
	if ttl <= 0 || ttl > 24*time.Hour {
		return usageErr("--ttl must be between 1s and 24h")
	}
	c, err := e.docClient(&df)
	if err != nil {
		return err
	}
	ids := make([]string, 0, len(devices))
	for _, d := range devices {
		id, err := resolve(ctx, c, "devices", d)
		if err != nil {
			return err
		}
		ids = append(ids, id)
	}
	tok, id, exp, err := c.ExchangeEdgeWireToken(ctx, api.EdgeWireScope{Devices: ids, Targets: targets, TTLSeconds: int(ttl.Seconds())})
	if err != nil {
		return e.ewAPIError(err)
	}
	fmt.Fprintf(e.stderr, "EdgeWire token %s (expires %s). It is shown once: store it now.\nRevoke with: admrl edgewire token revoke %s\n",
		id, exp.Local().Format("Mon 2 Jan 15:04"), id)
	fmt.Fprintln(e.stdout, tok)
	return nil
}

// ewAPIError reports an API refusal by its message; a 401 means the login.
func (e *env) ewAPIError(err error) error {
	var apiErr *api.Error
	if errors.As(err, &apiErr) && apiErr.Status != 401 {
		return errors.New(apiErr.Message)
	}
	return e.signedOut(err)
}
