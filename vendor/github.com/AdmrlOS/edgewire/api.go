package edgewire

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/AdmrlOS/edgewire/internal/grant"
	"github.com/AdmrlOS/edgewire/internal/signal"
	"github.com/AdmrlOS/edgewire/internal/trustchain"
)

type apiClient struct{ http *http.Client }

func (a apiClient) call(ctx context.Context, method, url, token, org string, body, out any) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return ErrInvalidArgument
	}
	req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(raw))
	if err != nil {
		return ErrInvalidArgument
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-Organization-ID", org)
	req.Header.Set("Content-Type", "application/json")
	rctx, got, cancel := budgeted(ctx)
	defer cancel()
	res, err := a.http.Do(req.WithContext(rctx))
	got()
	if err != nil {
		return &Error{Kind: "unavailable", Op: "control-plane", unreach: cloudUnreachable}
	}
	defer res.Body.Close()
	var env struct {
		Code int             `json:"code"`
		Data json.RawMessage `json:"data"`
	}
	raw, rerr := io.ReadAll(io.LimitReader(res.Body, 256<<10))
	err = json.NewDecoder(bytes.NewReader(raw)).Decode(&env)
	if rerr != nil && err == nil {
		err = rerr
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		var data struct {
			ErrorCode        string `json:"error_code"`
			RelayNotEntitled bool   `json:"relay_not_entitled"`
		}
		_ = json.Unmarshal(env.Data, &data)
		kind := "internal"
		switch res.StatusCode {
		case 400, 413:
			kind = "invalid_argument"
		case 401:
			kind = "not_authenticated"
		case 402:
			kind = "account_locked"
		case 403:
			kind = "not_authorised"
		case 404:
			kind = "device_not_found"
		case 429:
			kind = "limit_exceeded"
		case 503:
			kind = "unavailable"
		case 504:
			kind = "device_unreachable"
		}
		switch data.ErrorCode {
		case "edgewire_not_entitled":
			kind = "not_entitled"
		case "target_not_configured":
			kind = "service_not_configured"
		case "device_unsupported":
			kind = "device_unsupported"
		case "device_busy":
			kind = "busy"
		case "client_upgrade_required":
			kind = "client_upgrade_required"
		}
		e := &Error{Kind: kind, Code: res.StatusCode, Op: "control-plane", RelayNotEntitled: data.RelayNotEntitled}
		// spec/lan.md 6.1 rule 3: an edge/proxy 502/503/504 page means the
		// cloud is unreachable; device_unreachable means it cannot reach the
		// device. Every other failure is a cloud verdict.
		switch {
		case res.StatusCode >= 502 && res.StatusCode <= 504 && !envelope(raw):
			e.unreach = cloudUnreachable
		case data.ErrorCode == "device_unreachable" && (res.StatusCode == 504 || res.StatusCode == 409):
			e.unreach = deviceUnreachable
		}
		return e
	}
	if err != nil {
		return &Error{Kind: "internal", Op: "decode response"}
	}
	if out != nil {
		if err = json.Unmarshal(env.Data, out); err != nil {
			return &Error{Kind: "internal", Op: "decode payload"}
		}
	}
	return nil
}

type tokenInfo struct {
	Token     string                    `json:"token"`
	ID        string                    `json:"id"`
	ExpiresAt time.Time                 `json:"expires_at"`
	Subject   struct{ Kind, ID string } `json:"subject"`
}
type offer struct {
	SID      string                   `json:"session_id"`
	Signed   grant.SignedGrant        `json:"signed_grant"`
	Cert     *trustchain.SignedObject `json:"issuer_cert"`
	ICE      signal.ICEInfo           `json:"device_ice"`
	Services []signal.Service         `json:"services"`
	URLs     []string                 `json:"nats_urls"`
	JWT      string                   `json:"nats_jwt"`
	Inbox    string                   `json:"inbox_prefix"`
	// LAN reports that this (device, service) is reachable over LAN for the
	// caller (spec/lan.md 3.2.1): the SDK then keeps a LAN credential for it.
	LAN bool `json:"lan_available"`
}
type successor struct {
	Signed   grant.SignedGrant        `json:"signed_grant"`
	Cert     *trustchain.SignedObject `json:"issuer_cert"`
	JWT      string                   `json:"nats_jwt"`
	Services []signal.Service         `json:"services"`
}
