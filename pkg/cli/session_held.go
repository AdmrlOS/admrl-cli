package cli

// Held sessions (customer-held control, specs/customer-held-control.md C-D9):
// a device whose fleet enforces the organisation's key set opens a session
// only with an organisation approval of its grant. The API answers the open
// 202 pending_approval and keeps the grant; this process sends the same
// request again with pending_id and the same client key (held in memory
// only) until the item is approved and the session opens, the item closes,
// the grant's lifetime ends or Ctrl-C. The waiting line goes to stderr.

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/grant"
	"github.com/AdmrlOS/admiral-edgewire-platform/rescue"
	"github.com/qdynamicsco/admrl-cli/pkg/api"
	"github.com/qdynamicsco/admrl-cli/pkg/rescuelan"
	"github.com/qdynamicsco/admrl-cli/pkg/sshproxy"
)

// exitHeldSession: --no-wait and the session was held for organisation
// approval; nothing was opened.
const exitHeldSession = 8

// The resume requests go every heldSessionPoll for the first
// heldSessionFastFor of the wait (an approver at hand), then every
// heldSessionSlowPoll; heldSessionMax is the longest wait, the longest a
// session grant lives (tests lower them).
var (
	heldSessionPoll     = 3 * time.Second
	heldSessionFastFor  = time.Minute
	heldSessionSlowPoll = 15 * time.Second
	heldSessionMax      = grant.MaxLifetime
)

const noWaitHelp = "when the organisation's approval holds the session: exit 8 at once instead of waiting"

// heldFinal marks the outcome of a held session: final, since another
// attempt would open a new session and hold a new item.
type heldFinal struct{ error }

func (h *heldFinal) Unwrap() error { return h.error }

func heldEnd(code int, err error) error { return &exitErr{code: code, err: &heldFinal{err}} }

// isHeldEnd reports whether err ends a held session.
func isHeldEnd(err error) bool { var h *heldFinal; return errors.As(err, &h) }

// heldSessionIssue wraps issue: a held answer is waited for in this process
// (resent with pending_id and the same keys), and every refusal of the
// approval gate is explained.
func (e *Env) heldSessionIssue(c *api.Client, issue sshproxy.SessionFunc, noWait bool) sshproxy.SessionFunc {
	return func(ctx context.Context, device string, k api.SessionKeys) (*api.SSHSession, error) {
		var out *api.SSHSession
		err := e.heldOpen(ctx, c, noWait, func(ctx context.Context, pendingID string) error {
			k.PendingID = pendingID
			s, err := issue(ctx, device, k)
			out = s
			return err
		})
		return out, err
	}
}

// heldOpen runs open (pendingID "" for the first request) and, while the
// answer is held, waits and sends it again with the item's id. c withdraws
// the item when this process gives up on it (nil: never).
func (e *Env) heldOpen(ctx context.Context, c *api.Client, noWait bool, open func(ctx context.Context, pendingID string) error) error {
	err := open(ctx, "")
	h, held := api.AsHeld(err)
	if !held || len(h.Items) == 0 {
		if gerr := gateRefusal(err, "the session"); gerr != nil {
			return heldEnd(exitCode(gerr), gerr)
		}
		return err
	}
	ref := h.Items[0]
	_, name := splitControl(ref.Control)
	item := "session item " + inert(ref.ID)
	// gaveUp withdraws the item this process can no longer resume (only it
	// holds the session's client key) and says what became of it.
	gaveUp := func() string {
		if withdrawHeld(ctx, c, ref) {
			return item + " withdrawn"
		}
		return fmt.Sprintf("%s stays pending until its grant ends; withdraw it with '%s approve withdraw %s --name %s'", item, e.name(), inert(ref.ID), inert(name))
	}
	if noWait {
		return heldEnd(exitHeldSession, fmt.Errorf("held for the organisation's approval; --no-wait: not waiting, so the session cannot open (only this run holds its client key): %s", gaveUp()))
	}
	fmt.Fprintf(e.stderr, "%s: held for the organisation's approval: %s; approve it with '%s approve sign %s --name %s'; waiting (Ctrl-C stops)\n",
		e.name(), item, e.name(), inert(ref.ID), inert(name))
	stopped := func() error {
		fmt.Fprintf(e.stderr, "%s: stopped waiting: %s\n", e.name(), gaveUp())
		return heldEnd(130, errSilent{code: 130})
	}
	start := time.Now()
	deadline := start.Add(heldSessionMax)
	unreachable := false // said once
	for {
		if !sleepCtx(ctx, heldPollAfter(time.Since(start))) {
			return stopped()
		}
		err := open(ctx, ref.ID)
		_, still := api.AsHeld(err)
		if !still && err != nil && ctx.Err() == nil && noAnswer(err) {
			// The item may still be pending: keep the same schedule and
			// deadline; only Ctrl-C, the deadline or an answer end the wait.
			if !unreachable {
				unreachable = true
				fmt.Fprintf(e.stderr, "%s: the API gave no answer about %s (%s); still waiting, trying again\n", e.name(), item, inert(err.Error()))
			}
			still = true
		}
		if !still {
			if err == nil {
				return nil
			}
			if ctx.Err() != nil {
				return stopped()
			}
			if closedAnswer(err) {
				return heldSessionErr(err, ref.ID) // the API says the item is gone or closed: nothing to withdraw
			}
			fmt.Fprintf(e.stderr, "%s: gave up waiting: %s\n", e.name(), gaveUp())
			return err
		}
		if !time.Now().Before(deadline) {
			return heldEnd(exitError, fmt.Errorf("%s was not approved within %s, the longest a session grant lives: it can no longer open (%s); run the command again",
				item, heldSessionMax, gaveUp()))
		}
	}
}

// heldPollAfter is the resume interval after waiting d: heldSessionPoll for
// the first heldSessionFastFor, then heldSessionSlowPoll.
func heldPollAfter(d time.Duration) time.Duration {
	if d < heldSessionFastFor {
		return heldSessionPoll
	}
	return heldSessionSlowPoll
}

// closedAnswer: a 404, 409 or 503 answer, which ends the wait with nothing
// left open to withdraw.
func closedAnswer(err error) bool {
	return api.IsStatus(err, http.StatusNotFound) || api.IsStatus(err, http.StatusConflict) || api.IsStatus(err, http.StatusServiceUnavailable)
}

// noAnswer: a resume the API did not decide: no answer at all (transport
// error, timeout, refused connection), a 502 or 504 from a gateway, or a
// 503 without a gate error code.
func noAnswer(err error) bool {
	var ae *api.Error
	if !errors.As(err, &ae) {
		var ue *url.Error
		var ne net.Error
		return errors.As(err, &ue) || errors.As(err, &ne) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, io.ErrUnexpectedEOF)
	}
	switch ae.Status {
	case http.StatusBadGateway, http.StatusGatewayTimeout:
		return true
	case http.StatusServiceUnavailable:
		return gateRefusal(err, "") == nil
	}
	return false
}

// heldWithdrawTimeout bounds the withdraw of a held session item.
var heldWithdrawTimeout = 3 * time.Second

// withdrawHeld withdraws the held session item ref under its key set with
// c, best effort (heldWithdrawTimeout, also after Ctrl-C), and reports
// whether the API answered withdrawn.
func withdrawHeld(ctx context.Context, c *api.Client, ref api.PendingRef) bool {
	if c == nil || !uuidRe.MatchString(ref.ID) {
		return false
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), heldWithdrawTimeout)
	defer cancel()
	req := &api.Request{Method: http.MethodPost, Path: pendingPath(ref.Control) + "/" + url.PathEscape(ref.ID) + "/withdraw"}
	// The key set's organisation: a session by device UUID may have opened
	// with no organisation on the client.
	if org, _ := splitControl(ref.Control); uuidRe.MatchString(org) {
		req.Header = http.Header{api.OrgHeader: {org}}
	}
	var out pendingView
	resp, err := c.Raw(ctx, req)
	if err == nil {
		err = json.Unmarshal(api.Unwrap(resp.Body), &out)
	}
	return err == nil && out.State == "withdrawn"
}

// heldStates says in words why a held session can no longer open (409
// pending_not_open, data.state).
var heldStates = map[string]string{
	"sent":       "its approval was already used to open a session (one approval opens one session)",
	"failed":     "the device did not take it (see 'admrl approve status ITEM')",
	"expired":    "its grant ended before it was approved",
	"withdrawn":  "it was withdrawn",
	"superseded": "a newer item replaced it",
}

// heldSessionErr explains the answer to a resume.
func heldSessionErr(err error, id string) error {
	if gerr := gateRefusal(err, "session item "+id); gerr != nil {
		return heldEnd(exitCode(gerr), gerr)
	}
	var ae *api.Error
	if !errors.As(err, &ae) {
		return err
	}
	code, _ := ae.Data["error_code"].(string)
	switch cmp.Or(code, ae.Code) {
	case "pending_not_found":
		return heldEnd(exitError, fmt.Errorf("the API holds no session item %s of this device for you (another user's or another device's item, or gone): run the command again", inert(id)))
	case "pending_not_open":
		state, _ := ae.Data["state"].(string)
		why, ok := heldStates[state]
		if !ok {
			why = "its state is " + inert(orDefault(state, "not given"))
		}
		return heldEnd(exitError, fmt.Errorf("session item %s can no longer open: %s. Run the command again for a new session", inert(id), why))
	}
	return err
}

// ---- the EdgeWire SDK ----

// heldSDK is the HTTP transport of the EdgeWire SDK's client: a held answer
// to POST /v1/edgewire/sessions is waited for here, below the SDK, which
// never sees the 202. The request is sent again byte for byte plus
// pending_id (the same client key, kept in the SDK's memory). Every
// response is read whole within reqTimeout, as the API client's own timeout
// did; the wait itself is bounded by heldSessionMax and the command's
// context. err is the outcome the command reports instead of the SDK's.
type heldSDK struct {
	e      *Env
	c      *api.Client     // withdraws an item given up on
	ctx    context.Context // the command's: Ctrl-C ends the wait
	base   http.RoundTripper
	noWait bool
	// token gives a bearer for the resumes once the SDK's own token has
	// expired (it lives 15 minutes, a wait up to an hour), and the call that
	// revokes it after the wait.
	token func(ctx context.Context) (string, func(), error)

	mu  sync.Mutex
	err error
}

// sdkReqTimeout bounds one request of the SDK (the API client's timeout).
var sdkReqTimeout = 30 * time.Second

// take returns and clears the outcome of the last held open.
func (h *heldSDK) take() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	err := h.err
	h.err = nil
	return err
}

func (h *heldSDK) RoundTrip(req *http.Request) (*http.Response, error) {
	var body []byte
	if req.Body != nil {
		b, err := io.ReadAll(io.LimitReader(req.Body, 1<<20))
		_ = req.Body.Close()
		if err != nil {
			return nil, err
		}
		body = b
	}
	resp, raw, err := h.once(req.Context(), req, body)
	if err != nil || req.Method != http.MethodPost || req.URL.Path != "/v1/edgewire/sessions" || resp.StatusCode != http.StatusAccepted {
		return resp, err
	}
	var d struct {
		Pending *api.PendingRef `json:"pending_approval"`
	}
	if json.Unmarshal(api.Unwrap(raw), &d) != nil || d.Pending == nil || d.Pending.ID == "" {
		return resp, nil // not a held answer: the SDK's to read
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(body, &m) != nil {
		return resp, nil
	}
	auth := req.Header.Get("Authorization")
	var revoke []func()
	defer func() {
		for _, f := range revoke {
			f()
		}
	}()
	held := &api.HeldError{Items: []api.PendingRef{*d.Pending}}
	final := resp
	outcome := h.e.heldOpen(h.ctx, h.c, h.noWait, func(ctx context.Context, id string) error {
		if id == "" {
			return held
		}
		m["pending_id"], _ = json.Marshal(id)
		b, _ := json.Marshal(m)
		r := req.Clone(ctx)
		r.Header.Set("Authorization", auth)
		resp, raw, err := h.once(ctx, r, b)
		if err == nil && resp.StatusCode == http.StatusUnauthorized && h.token != nil {
			// The SDK's token expired during the wait: the same user's fresh one.
			if t, done, terr := h.token(ctx); terr == nil {
				revoke = append(revoke, done)
				auth = "Bearer " + t
				r.Header.Set("Authorization", auth)
				resp, raw, err = h.once(ctx, r, b)
			}
		}
		if err != nil {
			return &url.Error{Op: r.Method, URL: r.URL.Redacted(), Err: err} // no answer: as http.Client reports it
		}
		final = resp
		switch {
		case resp.StatusCode == http.StatusAccepted:
			return held
		case resp.StatusCode >= 300:
			return api.ParseError(resp.StatusCode, raw)
		}
		return nil
	})
	h.mu.Lock()
	h.err = outcome
	h.mu.Unlock()
	if outcome != nil && h.ctx.Err() != nil {
		return nil, h.ctx.Err()
	}
	return final, nil
}

// cmpTransport is the transport of c, or the default one.
func cmpTransport(c *http.Client) http.RoundTripper {
	if c != nil && c.Transport != nil {
		return c.Transport
	}
	return http.DefaultTransport
}

// once sends one request with body and returns the response read whole.
func (h *heldSDK) once(ctx context.Context, req *http.Request, body []byte) (*http.Response, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, sdkReqTimeout)
	defer cancel()
	r := req.Clone(ctx)
	if body != nil {
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
		r.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
	}
	resp, err := h.base.RoundTrip(r)
	if err != nil {
		return nil, nil, err
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	_ = resp.Body.Close()
	if err != nil {
		return nil, nil, err
	}
	resp.Body = io.NopCloser(bytes.NewReader(raw))
	resp.ContentLength = int64(len(raw))
	return resp, raw, nil
}

// ---- LAN under customer-held control ----

// errLANEnforced is the answer to a LAN credential the user asked for when
// the device's fleet enforces customer-held control (409 control_enforced).
var errLANEnforced = errors.New("the fleet enforces customer-held control: its devices refuse LAN sessions, so no LAN credential is issued. " +
	"Open the session through the cloud (without --lan only); each session is held for the organisation's approval")

// lanEnforcedAuto: the automatic rescue LAN issue was refused because the
// fleet enforces customer-held control. The stored credentials of the
// device would be refused by it, so they are dropped: '--lan auto' stays on
// the cloud. Said once (the store asks at most hourly).
func (e *Env) lanEnforcedAuto(store *rescuelan.Store, w rescuelan.Want, ch *rescue.Chain) {
	for c := store.Find(w, ch, time.Now()); c != nil && store.Remove(c.Entry.ID); c = store.Find(w, ch, time.Now()) {
	}
	fmt.Fprintf(e.stderr, "%s: device %s: its fleet enforces customer-held control and its devices refuse LAN sessions; "+
		"this machine keeps no LAN credential for it and uses the cloud session (held for the organisation's approval)\r\n", e.name(), w.Device)
}
