package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// OrgHeader carries the organisation context on org-scoped /v1 routes
// (/v1/devices, /v1/fleets, /v1/configurations). The backend's
// OrganizationContextMiddleware reads exactly this name.
const OrgHeader = "X-Organization-ID"

// maxRawBody bounds document and list responses (state documents with boot
// reasons and storage can be a few hundred KiB; lists of a large fleet more).
const maxRawBody = 16 << 20

// Request is one call to an org-scoped endpoint whose body is not the CLI
// envelope (documents, merge patches, SSE).
type Request struct {
	Method      string
	Path        string // starts with /v1/
	Query       url.Values
	Header      http.Header // extra headers (If-Match, Accept)
	Body        []byte
	ContentType string // default application/json when Body is set
	// Timeout replaces the client-wide HTTP timeout for this request when
	// positive (calls the backend legitimately holds open, e.g. rollback).
	Timeout time.Duration
}

// Response is a 2xx answer.
type Response struct {
	Status int
	Header http.Header
	Body   []byte
}

func (c *Client) newRequest(ctx context.Context, r *Request) (*http.Request, error) {
	u := c.BaseURL + r.Path
	if len(r.Query) > 0 {
		u += "?" + r.Query.Encode()
	}
	var body io.Reader
	if r.Body != nil {
		body = bytes.NewReader(r.Body)
	}
	req, err := http.NewRequestWithContext(ctx, r.Method, u, body)
	if err != nil {
		return nil, err
	}
	if r.Body != nil {
		ct := r.ContentType
		if ct == "" {
			ct = "application/json"
		}
		req.Header.Set("Content-Type", ct)
	}
	req.Header.Set("Accept", "application/json")
	if c.UserAgent != "" {
		req.Header.Set("User-Agent", c.UserAgent)
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	if c.OrgID != "" {
		req.Header.Set(OrgHeader, c.OrgID)
	}
	for k, vs := range r.Header {
		req.Header.Del(k)
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	return req, nil
}

// Raw performs r and returns the 2xx response, or *Error for anything else.
// A 2xx that says the device message was held for an organisation approval
// is *HeldError (its Response is the answer).
func (c *Client) Raw(ctx context.Context, r *Request) (*Response, error) {
	req, err := c.newRequest(ctx, r)
	if err != nil {
		return nil, err
	}
	hc := c.HTTP
	if r.Timeout > 0 {
		// http.Client.Timeout caps the whole exchange and a context cannot
		// extend it, so the long request runs on a copy with its own limit.
		cp := *hc
		cp.Timeout = r.Timeout
		hc = &cp
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxRawBody))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		e := ParseError(resp.StatusCode, raw)
		e.RetryAfter = parseRetryAfter(resp.Header.Get("Retry-After"), time.Now())
		return nil, e
	}
	if h := heldAnswer(r.Method, resp.StatusCode, resp.Header, raw); h != nil {
		return nil, h
	}
	return &Response{Status: resp.StatusCode, Header: resp.Header, Body: raw}, nil
}

// parseRetryAfter reads a Retry-After value: whole seconds or an HTTP date.
// Zero means absent, unparseable, or already due.
func parseRetryAfter(v string, now time.Time) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	if n, err := strconv.Atoi(v); err == nil {
		if n < 0 {
			return 0
		}
		return time.Duration(n) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil && t.After(now) {
		return t.Sub(now)
	}
	return 0
}

// Stream opens a long-lived response (SSE). The client's overall timeout
// does not apply; ctx ends the stream. The caller closes the body.
func (c *Client) Stream(ctx context.Context, r *Request) (io.ReadCloser, http.Header, error) {
	req, err := c.newRequest(ctx, r)
	if err != nil {
		return nil, nil, err
	}
	hc := &http.Client{}
	if c.HTTP != nil {
		hc.Transport = c.HTTP.Transport
		hc.CheckRedirect = c.HTTP.CheckRedirect
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, nil, err
	}
	if resp.StatusCode >= 300 {
		defer resp.Body.Close()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return nil, nil, ParseError(resp.StatusCode, raw)
	}
	return resp.Body, resp.Header, nil
}

// ParseError builds an *Error from a non-2xx body. It understands the
// backend's envelopes ({message|msg, data}) and the device-comms error
// shape ({"error":"device_offline","detail":...}).
func ParseError(status int, raw []byte) *Error {
	e := &Error{Status: status}
	var m map[string]any
	if json.Unmarshal(raw, &m) == nil {
		e.Message = firstString(m, "message", "msg")
		if s, ok := m["error"].(string); ok {
			e.Code = s
		}
		e.Detail = firstString(m, "detail")
		if e.Code == "" {
			// Refusals ({"status":"refused","reason":...}) carry a reason code.
			e.Code = firstString(m, "reason")
		}
		if d, ok := m["data"].(map[string]any); ok {
			e.Data = d
			if e.Code == "" {
				e.Code = firstString(d, "error", "code", "reason") // reason: the board routes
			}
			if e.Detail == "" {
				e.Detail = firstString(d, "detail")
			}
			e.Fields = validationFields(d)
		}
		if e.Fields == nil {
			e.Fields = validationFields(m)
		}
	} else {
		e.NoEnvelope = true
		if s := strings.TrimSpace(string(raw)); s != "" && len(s) < 512 && !strings.HasPrefix(s, "<") {
			e.Message = s
		}
	}
	if e.Message == "" && e.Code != "" {
		e.Message = e.Code
	}
	if e.Message == "" {
		e.Message = strings.TrimSpace(fmt.Sprintf("%d %s", status, http.StatusText(status)))
	}
	return e
}

func firstString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if s, ok := m[k].(string); ok && s != "" {
			return s
		}
	}
	return ""
}

// validationFields flattens "errors"/"details"/"violations" (list of
// strings or of {path|field, message}) into printable lines.
func validationFields(m map[string]any) []string {
	var out []string
	for _, k := range []string{"errors", "details", "violations"} {
		list, ok := m[k].([]any)
		if !ok {
			continue
		}
		for _, it := range list {
			switch v := it.(type) {
			case string:
				out = append(out, v)
			case map[string]any:
				p := firstString(v, "path", "field")
				msg := firstString(v, "message", "msg", "error", "reason")
				if p != "" {
					out = append(out, p+": "+msg)
				} else if msg != "" {
					out = append(out, msg)
				}
			}
		}
	}
	return out
}

// Unwrap returns the payload of a backend envelope ({"data": ...} next to
// message/msg/success/code), or raw itself when the body is not enveloped
// (document endpoints may answer with the bare document).
func Unwrap(raw []byte) []byte {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return raw
	}
	data, ok := m["data"]
	if !ok {
		return raw
	}
	if _, isDoc := m["apiVersion"]; isDoc {
		return raw
	}
	for _, k := range []string{"message", "msg", "success", "code", "pagination"} {
		if _, ok := m[k]; ok {
			return data
		}
	}
	return raw
}
