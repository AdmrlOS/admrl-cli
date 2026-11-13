package edgewire

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"
)

// exchangeTTL keeps minted EdgeWire tokens short-lived; Close revokes them early.
const exchangeTTL = 900

// minted records an exchanged token for best-effort revocation on Close.
type minted struct {
	api, org string
	cred     *credential
	expires  time.Time
}

func tokenKey(o Options) string {
	return o.APIURL + "|" + o.OrgID + "|" + o.DeviceID + "|" + o.cred.id()
}

// token serializes exchange so concurrent opens never mint duplicate tokens.
func (c *Client) token(ctx context.Context, o Options, force bool) (tokenInfo, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if o.cred.passthrough() {
		id := o.cred.id()
		t := tokenInfo{Token: o.cred.bearer, ID: id}
		t.Subject.ID = id
		return t, nil
	}
	key := tokenKey(o)
	if t, ok := c.tokens[key]; !force && ok && time.Until(t.ExpiresAt) >= 5*time.Minute {
		return t, nil
	}
	if c.revoking {
		return tokenInfo{}, ErrClosed // a token minted now could never be revoked
	}
	var t tokenInfo
	body := map[string]any{"devices": []string{o.DeviceID}, "ttl_seconds": exchangeTTL}
	for attempt := 0; ; attempt++ {
		bearer, fresh, err := c.parent(ctx, o.APIURL, o.cred, attempt == 1)
		if err != nil {
			return t, err
		}
		err = c.api.call(ctx, http.MethodPost, o.APIURL+"/v1/edgewire/token", bearer, o.OrgID, body, &t)
		// A rejected service-account JWT is re-minted once (it may have been revoked early).
		if errors.Is(err, ErrNotAuthenticated) && o.cred.sa != nil && !fresh && attempt == 0 {
			continue
		}
		if err != nil {
			return t, err
		}
		break
	}
	if !strings.HasPrefix(t.Token, "admrl_ew_") || t.Subject.ID == "" || t.ID == "" || !t.ExpiresAt.After(time.Now()) {
		return t, ErrNotAuthenticated
	}
	now := time.Now()
	for id, m := range c.minted {
		if !m.expires.After(now) {
			delete(c.minted, id)
		}
	}
	c.minted[t.ID] = minted{api: o.APIURL, org: o.OrgID, cred: o.cred, expires: t.ExpiresAt}
	c.tokens[key] = t
	return t, nil
}
func (c *Client) call(ctx context.Context, o Options, method, path string, body, out any) error {
	for attempt := 0; attempt < 2; attempt++ {
		t, err := c.token(ctx, o, attempt == 1)
		if err != nil {
			return err
		}
		err = c.api.call(ctx, method, o.APIURL+"/v1/edgewire/sessions"+path, t.Token, o.OrgID, body, out)
		if !errors.Is(err, ErrNotAuthenticated) || attempt == 1 {
			return err
		}
	}
	return ErrNotAuthenticated
}
