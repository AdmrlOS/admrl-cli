package rescuelan

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/identity"
	"github.com/AdmrlOS/admiral-edgewire-platform/rescue"
	"github.com/qdynamicsco/admrl-cli/pkg/api"
)

// Decision and issue constants; variables for tests.
var (
	// FirstResponseBudget is how long the first API request of a session
	// open may take to answer before the API counts as unreachable (only
	// while a stored credential could take over).
	FirstResponseBudget = 5 * time.Second
	// IssueEvery is the minimum time between automatic issues for one
	// (API, organisation, device, application, service).
	IssueEvery = time.Hour
	// IssueTimeout bounds one automatic issue.
	IssueTimeout = 10 * time.Second
)

// DeviceUnreachable reports whether err is the backend's answer that it
// cannot reach the device (409 or 504 with error_code device_unreachable).
// The control plane is up but cannot open a session either, so a stored
// credential may take over (EdgeWire spec lan.md 6.1 rule 3).
func DeviceUnreachable(err error) bool {
	var ae *api.Error
	return errors.As(err, &ae) && ae.Code == "device_unreachable" && (ae.Status == 409 || ae.Status == 504)
}

// ErrNoResponse means the API sent no response within FirstResponseBudget.
var ErrNoResponse = errors.New("no response from the API")

// Unreachable reports whether err means the control plane could not be
// reached: no response within the budget, or a transport failure (DNS,
// refused, reset, unreachable network, timeout, TLS handshake), or an edge
// or proxy 502/503/504 page that is not the backend's JSON envelope. Every
// answer of the backend itself (401, 403, 404, 409, a 5xx with an envelope)
// is a verdict and is not unreachable.
func Unreachable(err error) bool {
	if err == nil {
		return false
	}
	var ae *api.Error
	if errors.As(err, &ae) {
		return ae.NoEnvelope && ae.Status >= 502 && ae.Status <= 504
	}
	if errors.Is(err, ErrNoResponse) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var (
		ue  *url.Error
		oe  *net.OpError
		dns *net.DNSError
		ne  net.Error
		rec tls.RecordHeaderError
	)
	switch {
	case errors.As(err, &dns), errors.As(err, &oe), errors.As(err, &rec):
		return true
	case errors.As(err, &ne) && ne.Timeout():
		return true
	case errors.Is(err, syscall.ECONNREFUSED), errors.Is(err, syscall.ECONNRESET),
		errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH):
		return true
	case errors.As(err, &ue) && (errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)):
		return true
	}
	return false
}

// Probe asks the API whether it is there (GET /v1/ping, no credentials)
// and waits at most FirstResponseBudget for the response headers. It
// returns nil for any answer of the backend (whatever the status) and an
// error Unreachable reports for everything else.
func Probe(ctx context.Context, hc *http.Client, base string) error {
	ctx, cancel := context.WithTimeout(ctx, FirstResponseBudget)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(base, "/")+"/v1/ping", nil)
	if err != nil {
		return err
	}
	c := &http.Client{}
	if hc != nil {
		c.Transport = hc.Transport
	}
	resp, err := c.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("%w within %s", ErrNoResponse, FirstResponseBudget)
		}
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode >= 502 && resp.StatusCode <= 504 && !json.Valid(raw) {
		return &api.Error{Status: resp.StatusCode, Message: http.StatusText(resp.StatusCode), NoEnvelope: true}
	}
	return nil
}

// ---- automatic issue ----

// Pending is a background issue; the zero value and nil are done.
type Pending struct{ done chan struct{} }

// Wait waits for the issue, at most max.
func (p *Pending) Wait(max time.Duration) {
	if p == nil || p.done == nil {
		return
	}
	t := time.NewTimer(max)
	defer t.Stop()
	select {
	case <-p.done:
	case <-t.C:
	}
}

// AutoIssue is one automatic issue after an online rescue session open.
type AutoIssue struct {
	Client *api.Client
	// Org is the session's organisation ("" for an unpaired device).
	Org     string
	Device  string
	App     string
	Service string
	// TTL asks for this lifetime (0 = the API's default).
	TTL time.Duration
	// Chain verifies the issued credential before it is stored.
	Chain *rescue.Chain
	// Debugf logs at debug level; nil discards.
	Debugf func(format string, args ...any)
	// Enforced, when set, is called when the API refuses the credential
	// because the device's fleet enforces customer-held control (409
	// control_enforced): its devices refuse LAN sessions.
	Enforced func()
}

// issueMark is one automatic issue attempt in issued.json.
type issueMark struct {
	At   int64 `json:"at"`
	Done bool  `json:"done"`
}

// due records an attempt for key and reports whether one is allowed: none
// finished in the last IssueEvery and none still running. An attempt that
// never finished (the process exited first) is retried after IssueTimeout.
func (s *Store) due(org, key string, now time.Time) bool {
	return s.mark(org, key, func(m map[string]issueMark) bool {
		if last, ok := m[key]; ok && now.Unix() >= last.At {
			age := now.Sub(time.Unix(last.At, 0))
			if (last.Done && age < IssueEvery) || (!last.Done && age < IssueTimeout+5*time.Second) {
				return false
			}
		}
		for k, v := range m { // forget old entries
			if now.Sub(time.Unix(v.At, 0)) > 2*IssueEvery {
				delete(m, k)
			}
		}
		m[key] = issueMark{At: now.Unix()}
		return true
	})
}

// finish marks the attempt for key as done (success or failure), so a
// failing API is asked at most every IssueEvery.
func (s *Store) finish(org, key string) {
	s.mark(org, key, func(m map[string]issueMark) bool {
		v := m[key]
		if v.At == 0 {
			v.At = time.Now().Unix()
		}
		v.Done = true
		m[key] = v
		return true
	})
}

func (s *Store) mark(org, key string, f func(map[string]issueMark) bool) bool {
	dir, err := s.orgDir(org)
	if err != nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	m := map[string]issueMark{}
	if b, err := readFile(filepath.Join(dir, issuedFile)); err == nil {
		_ = json.Unmarshal(b, &m)
	}
	if !f(m) {
		return false
	}
	return writeJSON(dir, issuedFile, m) == nil
}

// Start issues a credential for exactly (device, app[, service]) in the
// background unless one was asked for in the last hour or a stored one has
// more than half its life left. It never blocks; errors go to Debugf.
func (s *Store) Start(a AutoIssue) *Pending {
	debugf := a.Debugf
	if debugf == nil {
		debugf = func(string, ...any) {}
	}
	now := time.Now()
	if !IsUUID(a.Device) || a.App == "" || a.Client == nil {
		return nil
	}
	if c := s.Find(Want{Org: a.Org, Device: a.Device, App: a.App, Service: a.Service}, a.Chain, now); c != nil &&
		time.Until(time.Unix(c.Cred.EXP, 0)) >= time.Duration(c.Cred.EXP-c.Cred.NBF)*time.Second/2 {
		return nil
	}
	key := strings.ToLower(a.Device) + "|" + a.App + "|" + a.Service
	if !s.due(a.Org, key, now) {
		return nil
	}
	p := &Pending{done: make(chan struct{})}
	go func() {
		defer close(p.done)
		defer s.finish(a.Org, key)
		ctx, cancel := context.WithTimeout(context.Background(), IssueTimeout)
		defer cancel()
		if id, err := s.Issue(ctx, a.Client, a.Org, api.RescueLANRequest{Devices: []string{strings.ToLower(a.Device)}, Apps: []string{a.App},
			Services: nonEmpty(a.Service), TTLSeconds: int(a.TTL / time.Second)}, a.Chain); err != nil {
			debugf("rescue lan: automatic issue for %s %s: %v", a.Device, a.App, err)
			var ae *api.Error
			if a.Enforced != nil && errors.As(err, &ae) && ae.Code == "control_enforced" {
				a.Enforced()
			}
		} else {
			debugf("rescue lan: stored credential %s for %s %s", id, a.Device, a.App)
		}
	}()
	return p
}

func nonEmpty(s string) []string {
	if s == "" {
		return nil
	}
	return []string{s}
}

// Issue asks the API for a credential with the holder key, verifies it and
// stores it. The holder key is saved only once a credential was issued for
// it; if another process saved a different key meanwhile, the credential is
// dropped.
func (s *Store) Issue(ctx context.Context, c *api.Client, org string, r api.RescueLANRequest, ch *rescue.Chain) (string, error) {
	holder, err := s.Holder()
	fresh := false
	if errors.Is(err, os.ErrNotExist) {
		holder, err = identity.Generate()
		fresh = true
	}
	if err != nil {
		return "", err
	}
	r.HolderPub = holder.Public()
	out, err := c.IssueRescueLAN(ctx, org, r)
	if err != nil {
		return "", err
	}
	cred, err := rescue.VerifyLANCredential(ch, out.Credential, out.IssuerCert, time.Now())
	if err != nil {
		return "", fmt.Errorf("issued credential does not verify: %w", err)
	}
	if cred.ID != out.ID || !cred.HolderPub.Equal(holder.Public()) {
		return "", errors.New("issued credential does not match the request")
	}
	if fresh {
		s.mu.Lock()
		cur, err := identity.Load(s.Dir, holderKeyName)
		switch {
		case errors.Is(err, os.ErrNotExist):
			err = holder.Save(s.Dir, holderKeyName)
		case err == nil && !cur.Public().Equal(holder.Public()):
			err = errors.New("another holder key was saved meanwhile")
		}
		s.mu.Unlock()
		if err != nil {
			return "", err
		}
	}
	e := &Entry{API: s.API, Org: cred.Org, ID: out.ID, Credential: out.Credential, IssuerCert: out.IssuerCert, DeviceCerts: out.DeviceCerts,
		IssuerCerts: out.IssuerCerts, ExpiresAt: time.Unix(cred.EXP, 0).UTC(), Scope: out.Scope, Addrs: map[string]string{}, FetchedAt: time.Now().UTC()}
	return out.ID, s.Save(e)
}
