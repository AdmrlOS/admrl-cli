// Package api is the admrl-cli client for the Admiral backend's /v1/cli
// endpoints.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// DefaultBaseURL is the production API.
const DefaultBaseURL = "https://api.admrl.co"

// Client talks to one Admiral API.
type Client struct {
	BaseURL   string
	Token     string // CLI token, for authenticated calls
	OrgID     string // organisation for org-scoped routes (Raw/Stream only)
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
	Success bool            `json:"success"`
	Msg     string          `json:"msg"`
	Code    int             `json:"code"`
	Data    json.RawMessage `json:"data"`
}

// Error is a non-2xx API answer.
type Error struct {
	Status  int
	Message string
	// Code is data.error when present (RFC 8628 polling states).
	Code string
	// Detail and Fields are set by ParseError (device_error detail,
	// document validation errors).
	Detail string
	Fields []string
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
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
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
			return &Error{Status: resp.StatusCode, Message: strings.TrimSpace(http.StatusText(resp.StatusCode))}
		}
		return fmt.Errorf("unexpected response from %s: %w", path, jerr)
	}
	if resp.StatusCode >= 300 {
		e := &Error{Status: resp.StatusCode, Message: env.Msg}
		var d struct {
			Error string `json:"error"`
		}
		if len(env.Data) > 0 && json.Unmarshal(env.Data, &d) == nil {
			e.Code = d.Error
		}
		return e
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

// SSHSession is a credential for one SSH session.
type SSHSession struct {
	JWT         string    `json:"jwt"`
	SessionID   string    `json:"session_id"`
	InboxPrefix string    `json:"inbox_prefix"`
	DeviceID    string    `json:"device_id"`
	DeviceName  string    `json:"device_name"`
	NATSURLs    []string  `json:"nats_urls"`
	ExpiresAt   time.Time `json:"expires_at"`
}

// SSHSession exchanges the CLI token for one session on deviceID, bound to
// the caller's ephemeral NATS public key.
func (c *Client) SSHSession(ctx context.Context, deviceID, pubKey string) (*SSHSession, error) {
	var out SSHSession
	if err := c.do(ctx, http.MethodPost, "/v1/cli/ssh/session", map[string]string{"device_id": deviceID, "pub_key": pubKey}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ExecSession is a credential for one workload exec session. The backend
// answers with the ssh session shape plus Mode ("workload" or "debug"); the
// embedded SSHSession keeps the field names isolated in one place.
type ExecSession struct {
	SSHSession
	Mode string `json:"mode"`
}

// ExecSession exchanges the CLI token for one exec session on deviceID,
// bound to the caller's ephemeral NATS public key. debug requests the host
// busybox shell entered into the container's namespaces (needs `shell`).
func (c *Client) ExecSession(ctx context.Context, deviceID, pubKey string, debug bool) (*ExecSession, error) {
	var out ExecSession
	body := map[string]any{"device_id": deviceID, "pub_key": pubKey, "debug": debug}
	if err := c.do(ctx, http.MethodPost, "/v1/cli/workload/exec/session", body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
