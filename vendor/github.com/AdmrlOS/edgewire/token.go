package edgewire

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"time"
)

func tokenKey(o Options) string {
	sum := sha256.Sum256([]byte(o.Credential))
	return o.APIURL + "|" + o.OrgID + "|" + o.DeviceID + "|" + hex.EncodeToString(sum[:])
}

// token serializes exchange so concurrent opens never mint duplicate tokens.
func (c *Client) token(ctx context.Context, o Options, force bool) (tokenInfo, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if strings.HasPrefix(o.Credential, "admrl_ew_") {
		sum := sha256.Sum256([]byte(o.Credential))
		t := tokenInfo{Token: o.Credential, ID: hex.EncodeToString(sum[:])}
		t.Subject.ID = t.ID
		return t, nil
	}
	key := tokenKey(o)
	if t, ok := c.tokens[key]; !force && ok && time.Until(t.ExpiresAt) >= 5*time.Minute {
		return t, nil
	}
	var t tokenInfo
	err := c.api.call(ctx, http.MethodPost, o.APIURL+"/v1/edgewire/token", o.Credential, o.OrgID, map[string]any{"devices": []string{o.DeviceID}}, &t)
	if err != nil {
		return t, err
	}
	if !strings.HasPrefix(t.Token, "admrl_ew_") || t.Subject.ID == "" || t.ID == "" || !t.ExpiresAt.After(time.Now()) {
		return t, ErrNotAuthenticated
	}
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
