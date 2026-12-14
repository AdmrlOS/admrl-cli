// Package api is the admrl-cli client for the Admiral backend's /v1/cli
// endpoints.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/AdmrlOS/admiral-edgewire-platform/rescue"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/identity"
	"github.com/AdmrlOS/admiral-edgewire-platform/trust"
)

// DefaultBaseURL is the production API.
const DefaultBaseURL = "https://api.admrl.co"

// Client talks to one Admiral API.
type Client struct {
	BaseURL   string
	Token     string // CLI token, for authenticated calls
	OrgID     string // organisation for org-scoped routes (Raw/Stream, EdgeWire token exchange)
	UserAgent string
	HTTP      *http.Client
}

// New returns a client for baseURL (scheme and host, optionally a path).
func New(baseURL, userAgent string) (*Client, error) {
	u, err := url.Parse(strings.TrimRight(baseURL, "/"))
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, fmt.Errorf("invalid API URL %q", baseURL)
	}
	if u.Scheme == "http" && !isLoopbackHost(u.Hostname()) {
		return nil, fmt.Errorf("refusing plain http for %s: tokens would travel unencrypted", u.Host)
	}
	return &Client{
		BaseURL:   u.String(),
		UserAgent: userAgent,
		HTTP:      &http.Client{Timeout: 30 * time.Second},
	}, nil
}

// isLoopbackHost reports whether host is this machine (localhost or a
// loopback IP such as 127.0.0.1 or ::1), where plain http cannot leak a
// token off-host.
func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// envelope is the backend's standard response wrapper.
type envelope struct {
	Success bool   `json:"success"`
	Msg     string `json:"msg"`
	Code    int    `json:"code"`
	// ErrorCode is the machine-readable refusal reason (error_code); older
	// backends put it in data.error instead.
	ErrorCode string          `json:"error_code"`
	Data      json.RawMessage `json:"data"`
}

// Error is a non-2xx API answer.
type Error struct {
	Status  int
	Message string
	// Code is the envelope's error_code, else data.error_code, else
	// data.error (RFC 8628 polling states).
	Code string
	// Detail and Fields are set by ParseError (device_error detail,
	// document validation errors).
	Detail string
	Fields []string
	// Data is the envelope's data object when the answer carried one (the
	// 409 bodies of the compose update: base_version_conflict, host
	// access); nil otherwise. Set by ParseError.
	Data map[string]any
	// RetryAfter is the Retry-After header of the answer (delay-seconds or
	// an HTTP date), zero when absent or unparseable. Set by Raw.
	RetryAfter time.Duration
	// NoEnvelope is set when the body was not JSON (an edge, proxy or CDN
	// page rather than the backend's answer).
	NoEnvelope bool
}

func (e *Error) Error() string {
	if e.Message != "" {
		return e.Message
	}
	return fmt.Sprintf("API error %d", e.Status)
}

// IsStatus reports whether err is an API error with the given status.
func IsStatus(err error, status int) bool {
	var e *Error
	return errors.As(err, &e) && e.Status == status
}

func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	return c.doAs(ctx, c.Token, nil, method, path, in, out)
}

// Do sends in (nil for no body) as JSON with the CLI token and decodes the
// response envelope's data into out (nil to ignore it): the call shape of
// the /v1/cli routes. A non-2xx answer is an *Error carrying the envelope's
// message and error code; a 2xx that holds the device message for an
// organisation approval is *HeldError.
func (c *Client) Do(ctx context.Context, method, path string, in, out any) error {
	return c.do(ctx, method, path, in, out)
}

func (c *Client) doAs(ctx context.Context, bearer string, hdr map[string]string, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	if c.UserAgent != "" {
		req.Header.Set("User-Agent", c.UserAgent)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	var env envelope
	if jerr := json.Unmarshal(raw, &env); jerr != nil {
		if resp.StatusCode >= 300 {
			// A non-JSON error body comes from something in front of the
			// API (ingress, CDN) or a crash page; the status text alone
			// hides which, so show the body when asked.
			if d := os.Getenv("ADMRL_DEBUG"); d == "1" || d == "true" {
				fmt.Fprintf(os.Stderr, "admrl: %s %s: HTTP %d, non-JSON body (%d bytes):\n%s\n", method, path, resp.StatusCode, len(raw), strings.TrimSpace(string(raw[:min(len(raw), 2048)])))
			}
			return &Error{Status: resp.StatusCode, Message: strings.TrimSpace(http.StatusText(resp.StatusCode)), NoEnvelope: true}
		}
		return fmt.Errorf("unexpected response from %s: %w", path, jerr)
	}
	if resp.StatusCode >= 300 {
		e := &Error{Status: resp.StatusCode, Message: env.Msg}
		e.Code = env.ErrorCode
		var d struct {
			ErrorCode string `json:"error_code"`
			Error     string `json:"error"`
		}
		if len(env.Data) > 0 && json.Unmarshal(env.Data, &d) == nil && e.Code == "" {
			e.Code = d.ErrorCode
			if e.Code == "" {
				e.Code = d.Error
			}
		}
		// The refusal's details (a held session's state, a device's reason).
		_ = json.Unmarshal(env.Data, &e.Data)
		return e
	}
	if h := heldAnswer(method, resp.StatusCode, resp.Header, raw); h != nil {
		return h
	}
	if out != nil && len(env.Data) > 0 {
		if err := json.Unmarshal(env.Data, out); err != nil {
			return fmt.Errorf("decode %s: %w", path, err)
		}
	}
	return nil
}

// DeviceAuth is the start of a login (RFC 8628 section 3.2).
type DeviceAuth struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
}

// StartLogin begins a device authorization.
func (c *Client) StartLogin(ctx context.Context, clientName, clientHost, clientVersion string) (*DeviceAuth, error) {
	var out DeviceAuth
	err := c.do(ctx, http.MethodPost, "/v1/cli/auth/device", map[string]string{
		"client_name": clientName, "client_host": clientHost, "client_version": clientVersion,
	}, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// TokenResponse is an issued CLI token.
type TokenResponse struct {
	AccessToken string    `json:"access_token"`
	ExpiresAt   time.Time `json:"expires_at"`
	UserID      string    `json:"user_id"`
}

// PollToken polls once. Pending states come back as *Error with Code set.
func (c *Client) PollToken(ctx context.Context, deviceCode string) (*TokenResponse, error) {
	var out TokenResponse
	if err := c.do(ctx, http.MethodPost, "/v1/cli/auth/token", map[string]string{"device_code": deviceCode}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Whoami describes the CLI token.
type Whoami struct {
	UserID     string    `json:"user_id"`
	ClientName string    `json:"client_name"`
	ExpiresAt  time.Time `json:"expires_at"`
}

// Whoami checks the token with the server.
func (c *Client) Whoami(ctx context.Context) (*Whoami, error) {
	var out Whoami
	if err := c.do(ctx, http.MethodGet, "/v1/cli/whoami", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Logout revokes the CLI token server-side.
func (c *Client) Logout(ctx context.Context) error {
	return c.do(ctx, http.MethodPost, "/v1/cli/auth/logout", nil, nil)
}

// SessionKeys are the ephemeral public keys a session is bound to. NATS is
// the nkey for the mesh credential. Client is the EdgeWire identity: sent
// always: the backend answers with a signed rescue.
type SessionKeys struct {
	NATS   string
	Client identity.PublicKey
	// PendingID resumes a session the organisation's key set held for
	// approval (the id of the 202 answer's pending item): the request is
	// sent again with the same keys and pending_id. Empty for a new session.
	PendingID string
}

// SSHSession is the credential of one remote session (the common shape of
// every /v1/cli/*/session answer).
type SSHSession struct {
	SessionID   string    `json:"session_id"`
	InboxPrefix string    `json:"inbox_prefix"`
	DeviceID    string    `json:"device_id"`
	DeviceName  string    `json:"device_name"`
	NATSURLs    []string  `json:"nats_urls"`
	ExpiresAt   time.Time `json:"expires_at"`

	// Org is the organisation the session belongs to, when the backend says.
	Org string `json:"org_id,omitempty"`

	// NATSJWT is the NATS credential for the mesh.
	NATSJWT     string              `json:"nats_jwt"`
	SignedGrant *rescue.SignedGrant `json:"signed_grant,omitempty"`
	// IssuerCert is the certificate of the key that signed SignedGrant;
	// absent while that key is a legacy entry (spec/trust.md section 7).
	IssuerCert *trust.SignedObject `json:"issuer_cert,omitempty"`
	DeviceICE  *rescue.ICEInfo     `json:"device_ice,omitempty"`

	// RescueLANAvailable: the device holds a current LAN device certificate
	// and the caller may get a rescue LAN credential for this application on
	// it (POST /v1/cli/rescue/lan/credentials).
	RescueLANAvailable bool `json:"rescue_lan_available,omitempty"`
}

// EdgeWire reports whether the session carries a signed rescue.
func (s *SSHSession) EdgeWire() bool { return s.SignedGrant != nil && s.DeviceICE != nil }

// OrgID is the organisation the session was issued for: the response's
// org_id, else the org inside the signed grant, else "". Renewal and end
// calls must use it, not whatever default org the CLI has saved.
func (s *SSHSession) OrgID() string {
	if s.Org != "" {
		return s.Org
	}
	if s.SignedGrant != nil {
		// Tenancy hint only; runEdgeWire replaces this with the verified grant org.
		var g rescue.Grant
		if err := rescue.UnmarshalStrict(s.SignedGrant.Grant, &g); err == nil {
			return g.Org
		}
	}
	return ""
}

type orgKey struct{}

// WithOrg returns ctx carrying the organisation an EdgeWire call must use.
func WithOrg(ctx context.Context, org string) context.Context {
	if org == "" {
		return ctx
	}
	return context.WithValue(ctx, orgKey{}, org)
}

// OrgFrom returns the organisation set by WithOrg, or "".
func OrgFrom(ctx context.Context) string {
	o, _ := ctx.Value(orgKey{}).(string)
	return o
}

// clientPub is the wire form of the EdgeWire public key: padded base64url.
type clientPub struct {
	Ed25519 string `json:"ed25519"`
	MLDSA65 string `json:"mldsa65"`
}

func newClientPub(p identity.PublicKey) *clientPub {
	ed, ml := p.B64()
	return &clientPub{Ed25519: ed, MLDSA65: ml}
}

// SessionRequest is the body of the /v1/cli/*/session routes. The
// backend decodes it with unknown fields disallowed, so it carries exactly
// device_id, pub_key (the session's NATS user key), client_pub (the
// EdgeWire key, required) and versions. There is no targets or preset: the
// route fixes the target. The routes are EdgeWire-only. Exported so a
// program built on this tree sends the same body from its own session hook
// (Config.ExecSession, OpenRescue's Issue) and never a copy of it.
type SessionRequest struct {
	DeviceID  string     `json:"device_id"`
	PubKey    string     `json:"pub_key"`
	ClientPub *clientPub `json:"client_pub"`
	// Service picks the service of a multi-service set (exec only). Omitted
	// when empty so a body for a single-service workload is unchanged.
	Service string `json:"service,omitempty"`
	// Versions are the rescue grant versions this build verifies; the backend
	// answers 409 client_upgrade_required, before it signs anything, when the
	// device's key needs a version not listed.
	Versions []int `json:"versions"`
	// PendingID resumes a held session (SessionKeys.PendingID); omitted for
	// a new one, so the body an older backend reads is unchanged.
	PendingID string `json:"pending_id,omitempty"`
}

// rescueGrantVersions are the rescue grant versions the vendored platform reads.
var rescueGrantVersions = []int{rescue.GrantVersion, rescue.GrantVersionTagged}

// NewSessionRequest is the request for a session on deviceID with the keys
// k: a new one, or the resume of a held one when k.PendingID is set.
func NewSessionRequest(deviceID string, k SessionKeys) SessionRequest {
	return SessionRequest{DeviceID: deviceID, PubKey: k.NATS, ClientPub: newClientPub(k.Client), Versions: rescueGrantVersions, PendingID: k.PendingID}
}

// RenewEdgeWire returns a fresh platform rescue grant using the CLI token.
// natsPub is the session's mesh nkey, so the backend can re-bind the mesh
// credential it renews with the rescue.
func (c *Client) RenewEdgeWire(ctx context.Context, sid string, cur rescue.SignedGrant, natsPub string) (rescue.SignedGrant, error) {
	out, _, err := c.RenewEdgeWireWithJWT(ctx, sid, cur, natsPub)
	return out, err
}

// RenewEdgeWireWithJWT retains the rotated signalling credential.
func (c *Client) RenewEdgeWireWithJWT(ctx context.Context, sid string, cur rescue.SignedGrant, natsPub string) (rescue.SignedGrant, string, error) {
	sg, _, jwt, err := c.RenewEdgeWireWithCert(ctx, sid, cur, natsPub)
	return sg, jwt, err
}

// RenewEdgeWireWithCert also returns the issuer certificate of the renewed
// grant's key (nil while that key is a legacy entry); verify it first.
func (c *Client) RenewEdgeWireWithCert(ctx context.Context, sid string, cur rescue.SignedGrant, natsPub string) (rescue.SignedGrant, *trust.SignedObject, string, error) {
	var out struct {
		SignedGrant rescue.SignedGrant  `json:"signed_grant"`
		IssuerCert  *trust.SignedObject `json:"issuer_cert"`
		NATSJWT     string              `json:"nats_jwt"`
	}
	body := struct {
		SignedGrant *rescue.SignedGrant `json:"signed_grant"`
		NATSPub     string              `json:"nats_pub,omitempty"`
	}{&cur, natsPub}
	err := c.doAs(ctx, c.Token, map[string]string{OrgHeader: OrgFrom(ctx)}, http.MethodPost, "/v1/cli/rescue/sessions/"+url.PathEscape(sid)+"/renew", body, &out)
	return out.SignedGrant, out.IssuerCert, out.NATSJWT, err
}

// EndEdgeWire ends a session server-side (best effort at exit).
func (c *Client) EndEdgeWire(ctx context.Context, sid string) error {
	return c.doAs(ctx, c.Token, map[string]string{OrgHeader: OrgFrom(ctx)}, http.MethodDelete, "/v1/cli/rescue/sessions/"+url.PathEscape(sid), nil, nil)
}

// EdgeWireScope narrows an EdgeWire token. Empty lists mean no narrowing;
// TTLSeconds 0 uses the server default (1h, capped at 24h).
type EdgeWireScope struct {
	Devices    []string `json:"devices,omitempty"`
	Targets    []string `json:"targets,omitempty"`
	TTLSeconds int      `json:"ttl_seconds,omitempty"`
}

// ExchangeEdgeWireToken trades the CLI token (and OrgID) for an EdgeWire
// token. The token is returned only here: keep it or lose it.
func (c *Client) ExchangeEdgeWireToken(ctx context.Context, scope EdgeWireScope) (token, id string, expiresAt time.Time, err error) {
	if c.OrgID == "" {
		return "", "", time.Time{}, errors.New("no organisation selected: pass --org <id>, set ADMRL_ORG, or run `admrl use-org <id>`")
	}
	var out struct {
		Token     string    `json:"token"`
		ID        string    `json:"id"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	hdr := map[string]string{OrgHeader: c.OrgID}
	if err = c.doAs(ctx, c.Token, hdr, http.MethodPost, "/v1/edgewire/token", scope, &out); err != nil {
		return "", "", time.Time{}, err
	}
	if out.Token == "" {
		return "", "", time.Time{}, errors.New("the API returned no EdgeWire token")
	}
	return out.Token, out.ID, out.ExpiresAt, nil
}

// RevokeEdgeWireToken revokes an EdgeWire token by id.
func (c *Client) RevokeEdgeWireToken(ctx context.Context, id string) error {
	var hdr map[string]string
	if c.OrgID != "" {
		hdr = map[string]string{OrgHeader: c.OrgID}
	}
	return c.doAs(ctx, c.Token, hdr, http.MethodDelete, "/v1/edgewire/token/"+url.PathEscape(id), nil, nil)
}

// ExecSession is a credential for one workload exec session. The backend
// answers with the common session shape plus the session's Mode; the
// embedded SSHSession keeps the field names isolated in one place.
type ExecSession struct {
	SSHSession
	Mode string `json:"mode"`
	// Service is the service of the device's set the backend resolved (the
	// only one when none was named); the START request carries it. Absent
	// from an older backend and when the device has no rendered workload.
	Service string `json:"service,omitempty"`
}

// DevSession is a credential for one developer session (workload-dev). The
// response is the exec session shape plus the fleet's maximum session life.
type DevSession struct {
	SSHSession
	MaxLifeS int `json:"max_life_s,omitempty"`
}

// DevSession exchanges the CLI token for a developer-session credential on
// deviceID (POST /v1/cli/dev/session, same request as the exec route).
func (c *Client) DevSession(ctx context.Context, deviceID string, k SessionKeys) (*DevSession, error) {
	var out DevSession
	body := NewSessionRequest(deviceID, k)
	if err := c.do(ctx, http.MethodPost, "/v1/cli/dev/session", body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// FilesSession exchanges the CLI token for a file-upload credential
// (workload-files; POST /v1/cli/files/session).
func (c *Client) FilesSession(ctx context.Context, deviceID string, k SessionKeys) (*SSHSession, error) {
	var out SSHSession
	body := NewSessionRequest(deviceID, k)
	if err := c.do(ctx, http.MethodPost, "/v1/cli/files/session", body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ExecSession exchanges the CLI token for one workload exec session on
// deviceID, bound to the caller's ephemeral NATS public key. service names
// the service of a multi-service set ("" for none); the backend refuses
// with service_required or unknown_service (400).
func (c *Client) ExecSession(ctx context.Context, deviceID string, k SessionKeys, service string) (*ExecSession, error) {
	var out ExecSession
	body := NewSessionRequest(deviceID, k)
	body.Service = service
	if err := c.do(ctx, http.MethodPost, "/v1/cli/workload/exec/session", body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
