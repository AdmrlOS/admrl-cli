package cli

import (
	"context"
	"errors"
	"fmt"
	"github.com/AdmrlOS/admiral-edgewire-platform/rescue"
	"github.com/AdmrlOS/admiral-edgewire-platform/trust"
	"os"
	"time"

	"github.com/qdynamicsco/admrl-cli/pkg/api"
	"github.com/qdynamicsco/admrl-cli/pkg/credentials"
	"github.com/spf13/pflag"
)

// ewSource serves the private rescue lifecycle with the existing CLI credential.
type ewSource struct{ c *api.Client }

// orgID resolves the organisation: explicit, $ADMRL_ORG, then the saved one.
func (e *Env) orgID(explicit string) string {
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

func (e *Env) ewSource(c *api.Client) *ewSource { return &ewSource{c: c} }

// Renew, RenewCert and End serve the platform rescue lifecycle only.
func (s *ewSource) Renew(ctx context.Context, sid string, cur rescue.SignedGrant, natsPub string) (out rescue.SignedGrant, jwt string, err error) {
	out, jwt, err = s.c.RenewEdgeWireWithJWT(ctx, sid, cur, natsPub)
	return
}

func (s *ewSource) RenewCert(ctx context.Context, sid string, cur rescue.SignedGrant, natsPub string) (rescue.SignedGrant, *trust.SignedObject, string, error) {
	return s.c.RenewEdgeWireWithCert(ctx, sid, cur, natsPub)
}

func (s *ewSource) End(ctx context.Context, sid string) error {
	return s.c.EndEdgeWire(ctx, sid)
}

// tokenFlags are the flags of `edgewire token`.
type tokenFlags struct {
	df               docFlags
	ttl              time.Duration
	devices, targets stringList
}

func (f *tokenFlags) bind(fs *pflag.FlagSet) {
	f.df.bind(fs, flagsDoc)
	fs.DurationVar(&f.ttl, "ttl", time.Hour, "token lifetime (default 1h, maximum 24h)")
	fs.Var(&f.devices, "device", "limit the token to this device id or name (repeatable)")
	fs.Var(&f.targets, "target", "limit the token to this target id (repeatable)")
}

// edgewireToken implements `admrl edgewire token [flags]`.
func (e *Env) edgewireToken(ctx context.Context, f *tokenFlags) error {
	df, ttl, devices, targets := &f.df, f.ttl, f.devices, f.targets
	if ttl <= 0 || ttl > 24*time.Hour {
		return usageErr("--ttl must be between 1s and 24h")
	}
	c, err := e.docClient(df)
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

// edgewireRevoke implements `admrl edgewire token revoke <id>`.
func (e *Env) edgewireRevoke(ctx context.Context, df *docFlags, id string) error {
	c, err := e.docClient(df)
	if err != nil {
		return err
	}
	if err := c.RevokeEdgeWireToken(ctx, id); err != nil {
		return e.ewAPIError(err)
	}
	// Forget a cached copy of the revoked token.
	_ = e.store.Update(func(saved *credentials.Credentials) error {
		keep := saved.EdgeWire[:0:0]
		for _, t := range saved.EdgeWire {
			if t.ID != id {
				keep = append(keep, t)
			}
		}
		saved.EdgeWire = keep
		return nil
	})
	fmt.Fprintf(e.stderr, "Revoked EdgeWire token %s.\n", id)
	return nil
}

// ewAPIError reports an API refusal by its message; a 401 means the login.
func (e *Env) ewAPIError(err error) error {
	var apiErr *api.Error
	if errors.As(err, &apiErr) && apiErr.Status != 401 {
		return errors.New(apiErr.Message)
	}
	return e.signedOut(err)
}
