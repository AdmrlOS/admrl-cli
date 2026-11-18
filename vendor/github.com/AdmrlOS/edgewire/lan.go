package edgewire

// LAN sessions (spec/lan.md): credential store (6.3), decision rule (6.1),
// UUID-addressed resolution (5.3) and the SA-key refresh. Without a stored
// credential covering (device, service) LANAuto changes nothing.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/AdmrlOS/edgewire/internal/discovery"
	"github.com/AdmrlOS/edgewire/internal/grant"
	"github.com/AdmrlOS/edgewire/internal/identity"
	"github.com/AdmrlOS/edgewire/internal/lanauth"
	"github.com/AdmrlOS/edgewire/internal/lancred"
	"github.com/AdmrlOS/edgewire/internal/lanpolicy"
	"github.com/AdmrlOS/edgewire/internal/path"
	"github.com/AdmrlOS/edgewire/internal/session"
	"github.com/AdmrlOS/edgewire/internal/trustchain"
)

// LANMode selects when LAN sessions are used (spec/lan.md section 6.1).
type LANMode string

const (
	// LANAuto (the zero value) uses LAN only with a stored credential
	// covering the device and service, and only when the cloud is
	// unreachable.
	LANAuto LANMode = "auto"
	// LANNever never uses LAN.
	LANNever LANMode = "never"
	// LANOnly goes to LAN directly without any control-plane call.
	LANOnly LANMode = "only"
)

// Decision rule constants (spec/lan.md section 6.1); variables for tests.
var (
	firstResponseBudget = 5 * time.Second
	cloudDownFor        = 30 * time.Second
	lanRefreshEvery     = time.Hour
	lanStagger          = 250 * time.Millisecond
)

const (
	holderKeyName   = "holder.key"
	maxLANFileBytes = 8 << 20
)

var credIDRE = regexp.MustCompile(`^lc_[0-9a-f]{20}$`)

// Unreachability classes carried by control-plane errors (spec/lan.md 6.1
// rule 3).
const (
	reachable uint8 = iota
	cloudUnreachable
	deviceUnreachable
)

func unreachableOf(err error) uint8 {
	var e *Error
	if errors.As(err, &e) {
		return e.unreach
	}
	return reachable
}

// firstResponse is the 5 s budget for the first control-plane response of
// an Open that may fall back to LAN. It applies to one request only.
type firstResponse struct{ used atomic.Bool }

type budgetKey struct{}

func withBudget(ctx context.Context, b *firstResponse) context.Context {
	if b == nil {
		return ctx
	}
	return context.WithValue(ctx, budgetKey{}, b)
}

// budgeted bounds a request by the first-response budget if ctx carries an
// unused one. done must be called once the response headers arrived;
// cancel releases the derived context after the body was read.
func budgeted(ctx context.Context) (rctx context.Context, done func(), cancel context.CancelFunc) {
	b, _ := ctx.Value(budgetKey{}).(*firstResponse)
	if b == nil || !b.used.CompareAndSwap(false, true) {
		return ctx, func() {}, func() {}
	}
	rctx, cancel = context.WithCancel(ctx)
	t := time.AfterFunc(firstResponseBudget, cancel)
	return rctx, func() { t.Stop() }, cancel
}

// envelope reports whether a body is the backend envelope {code,msg,data}.
func envelope(raw []byte) bool {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return false
	}
	_, ok := m["code"]
	return ok
}

// ---- store (spec/lan.md section 6.3) ----

type lanFile struct {
	API         string                    `json:"api"`
	Org         string                    `json:"org"`
	ID          string                    `json:"id"`
	Credential  lancred.Signed            `json:"credential"`
	DeviceCerts []lancred.Signed          `json:"device_certs"`
	IssuerCerts []trustchain.SignedObject `json:"issuer_certs"`
	Addrs       map[string]string         `json:"addrs"`
	FetchedAt   time.Time                 `json:"fetched_at"`
}

type lanTrustFile struct {
	Bundle  trustchain.TrustBundle `json:"bundle"`
	Seq     map[string]uint64      `json:"seq"`
	Revoked []lanRevoked           `json:"revoked"`
}

type lanRevoked struct {
	KID   string `json:"kid"`
	Until int64  `json:"until"`
}

func (c *Client) lanDir() (string, error) {
	if c.opts.LANDir != "" {
		return c.opts.LANDir, nil
	}
	if d := os.Getenv("ADMRL_LAN_DIR"); d != "" {
		return d, nil
	}
	if d := os.Getenv("ADMRL_CONFIG_DIR"); d != "" {
		return filepath.Join(d, "lan"), nil
	}
	d, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, "admrl", "lan"), nil
}

// apiHost is the store directory name of an API URL.
func apiHost(api string) (string, error) {
	u, err := url.Parse(api)
	if err != nil || u.Host == "" || strings.ContainsAny(u.Host, `/\`) || strings.HasPrefix(u.Host, ".") {
		return "", ErrInvalidArgument
	}
	return strings.ReplaceAll(strings.ToLower(u.Host), ":", "_"), nil
}

// readStoreFile reads a store file without following a final symlink and
// refuses anything but a regular file no larger than maxLANFileBytes.
func readStoreFile(p string) ([]byte, error) {
	f, err := identity.OpenNoFollow(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", p)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("%s is group or world writable", p)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxLANFileBytes+1))
	if err != nil || len(b) > maxLANFileBytes {
		return nil, fmt.Errorf("%s unreadable or too large", p)
	}
	return b, nil
}

func writeJSON(dir, name string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return identity.WriteFileAtomic(dir, name, b)
}

func (c *Client) credDir(api, org string) (string, error) {
	dir, err := c.lanDir()
	if err != nil {
		return "", err
	}
	host, err := apiHost(api)
	if err != nil || !grant.ValidUUID(org) {
		return "", ErrInvalidArgument
	}
	return filepath.Join(dir, "creds", host, org), nil
}

func (c *Client) loadLANFiles(api, org string) []*lanFile {
	dir, err := c.credDir(api, org)
	if err != nil {
		return nil
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []*lanFile
	for _, e := range ents {
		id, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok || !credIDRE.MatchString(id) {
			continue
		}
		b, err := readStoreFile(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		var f lanFile
		if json.Unmarshal(b, &f) != nil || f.ID != id || f.Org != org {
			continue
		}
		out = append(out, &f)
	}
	return out
}

func (c *Client) saveLANFile(f *lanFile) error {
	if !credIDRE.MatchString(f.ID) {
		return ErrInvalidArgument
	}
	dir, err := c.credDir(f.API, f.Org)
	if err != nil {
		return err
	}
	c.lanMu.Lock()
	defer c.lanMu.Unlock()
	return writeJSON(dir, f.ID+".json", f)
}

func (c *Client) trustPath(api string) (string, string, error) {
	dir, err := c.lanDir()
	if err != nil {
		return "", "", err
	}
	host, err := apiHost(api)
	if err != nil {
		return "", "", err
	}
	return filepath.Join(dir, "trust"), host + ".json", nil
}

// lanChain is the customer chain plus the stored trust state of api.
func (c *Client) lanChain(api string) (*trustchain.Chain, error) {
	ch, err := c.trustChain()
	if err != nil {
		return nil, err
	}
	dir, name, err := c.trustPath(api)
	if err != nil {
		return ch, nil
	}
	b, err := readStoreFile(filepath.Join(dir, name))
	if err != nil {
		return ch, nil
	}
	var t lanTrustFile
	if json.Unmarshal(b, &t) != nil {
		return ch, nil
	}
	// spec/trust.md 4.2: restore the persisted state before installing
	// anything, so an older list or a revoked kid in the bundle cannot win.
	s := trustchain.State{Seq: t.Seq, Revoked: map[string]int64{}}
	for _, r := range t.Revoked {
		s.Revoked[r.KID] = r.Until
	}
	ch.Restore(s)
	_ = ch.InstallBundle(t.Bundle, time.Now()) // partial installs are fine; failures add no trust
	return ch, nil
}

func (c *Client) saveTrust(api string, ch *trustchain.Chain, b trustchain.TrustBundle) error {
	dir, name, err := c.trustPath(api)
	if err != nil {
		return err
	}
	s := ch.State()
	t := lanTrustFile{Bundle: b, Seq: s.Seq}
	for kid, until := range s.Revoked {
		t.Revoked = append(t.Revoked, lanRevoked{kid, until})
	}
	c.lanMu.Lock()
	defer c.lanMu.Unlock()
	return writeJSON(dir, name, t)
}

func (c *Client) holderKey(create bool) (*identity.Keypair, error) {
	dir, err := c.lanDir()
	if err != nil {
		return nil, err
	}
	k, err := identity.Load(dir, holderKeyName)
	if err == nil || !create || !errors.Is(err, os.ErrNotExist) {
		return k, err
	}
	return identity.Generate() // saved only once a credential was issued for it
}

// ---- candidate selection (spec/lan.md 5.3 step 1) ----

type lanCand struct {
	file   *lanFile
	cred   *lancred.Credential
	pub    identity.PublicKey // issuer key of the credential
	ic     *trustchain.SignedObject
	cert   *lancred.DeviceCert
	holder *identity.Keypair
	chain  *trustchain.Chain
}

func icFor(f *lanFile, kid string) *trustchain.SignedObject {
	for i := range f.IssuerCerts {
		if c, err := trustchain.DecodeCert(f.IssuerCerts[i].Body); err == nil && c.KID == kid {
			return &f.IssuerCerts[i]
		}
	}
	return nil
}

// lanCandidate returns the stored, valid credential covering (device,
// service) with the latest exp, or nil. It performs no network I/O.
func (c *Client) lanCandidate(o Options) *lanCand {
	files := c.loadLANFiles(o.APIURL, o.OrgID)
	if len(files) == 0 {
		return nil
	}
	holder, err := c.holderKey(false)
	if err != nil {
		return nil
	}
	ch, err := c.lanChain(o.APIURL)
	if err != nil {
		return nil
	}
	now := time.Now()
	var best *lanCand
	for _, f := range files {
		ic := icFor(f, f.Credential.KID)
		cred, pub, err := lancred.VerifyCredential(ch, f.Credential, ic, now)
		if err != nil || cred.ID != f.ID || cred.Org != o.OrgID || !cred.HasTarget(o.Service) || !cred.HolderPub.Equal(holder.Public()) {
			continue
		}
		for _, so := range f.DeviceCerts {
			cert, err := lancred.VerifyDeviceCert(ch, so, icFor(f, so.KID), now)
			if err != nil || cert.Dev != o.DeviceID || !cred.Covers(cert) {
				continue
			}
			if best == nil || cred.EXP > best.cred.EXP {
				best = &lanCand{file: f, cred: cred, pub: pub, ic: ic, cert: cert, holder: holder, chain: ch}
			}
			break
		}
	}
	return best
}

// ---- decision rule (spec/lan.md section 6.1) ----

func (c *Client) cloudDown(api string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	t, ok := c.downAt[api]
	return ok && time.Since(t) < cloudDownFor
}

func (c *Client) markCloudDown(api string) {
	c.mu.Lock()
	c.downAt[api] = time.Now()
	c.mu.Unlock()
}

// lanEligible reports whether this Open may use LAN at all.
func lanEligible(o Options) bool { return o.LAN != LANNever && o.PathPolicy != RelayOnly }

// openAuto is the auto rule with a covering credential lc.
func (c *Client) openAuto(ctx context.Context, o Options, lc *lanCand) (*Conn, error) {
	if c.cloudDown(o.APIURL) {
		return c.openLAN(ctx, o, lc, nil)
	}
	conn, err := c.openCloud(ctx, o, &firstResponse{})
	if err == nil || ctx.Err() != nil {
		return conn, err
	}
	switch unreachableOf(err) {
	case cloudUnreachable:
		c.markCloudDown(o.APIURL)
	case deviceUnreachable:
	default:
		return nil, err
	}
	return c.openLAN(ctx, o, lc, err)
}

// lanFailure attaches the LAN reason to the cloud error (spec/lan.md 6.1).
func lanFailure(cloud, lan error) error {
	if cloud == nil {
		return typed(lan)
	}
	var e *Error
	if !errors.As(cloud, &e) {
		return typed(cloud)
	}
	out := *e
	reason := "LAN: " + typed(lan).Error()
	if out.Reason != "" {
		reason = out.Reason + "; " + reason
	}
	out.Reason, out.Err = reason, cloud
	return &out
}

func (c *Client) openLAN(ctx context.Context, o Options, lc *lanCand, cloudErr error) (*Conn, error) {
	if lc == nil {
		return nil, lanFailure(cloudErr, credError("not_authenticated", "no stored LAN credential covers device "+o.DeviceID+" and service "+o.Service))
	}
	key := fmt.Sprintf("%s|%s|%s|%s|workload-forward|lan:%s", o.APIURL, lc.cred.Principal, o.OrgID, o.DeviceID, lc.cred.ID)
	conn, err := c.attach(ctx, o, key, nil, func(p *pooled) { p.lan = lc })
	if err != nil {
		return nil, lanFailure(cloudErr, err)
	}
	return conn, nil
}

// ---- resolution and dial (spec/lan.md 5.3, 6.2) ----

type lanTarget struct {
	addr      netip.AddrPort
	discovery bool
}

func (c *Client) lanTargets(ctx context.Context, o Options, lc *lanCand) ([]lanTarget, error) {
	port := uint16(lc.cert.LANPort) // #nosec G115 -- 1..65535 checked by lancred
	resolve := c.resolveLAN
	if resolve == nil {
		resolve = func(ctx context.Context, cert *lancred.DeviceCert) ([]netip.Addr, error) {
			return discovery.Resolve(ctx, cert, discovery.ResolveOptions{IncludeLoopback: c.opts.IncludeLoopback})
		}
	}
	if addrs, err := resolve(ctx, lc.cert); err == nil && len(addrs) > 0 {
		out := make([]lanTarget, 0, len(addrs))
		for _, a := range addrs {
			out = append(out, lanTarget{netip.AddrPortFrom(a, port), true})
		}
		return out, nil
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if o.LANAddr != "" {
		host, p, err := net.SplitHostPort(o.LANAddr)
		if err != nil {
			host, p = strings.Trim(o.LANAddr, "[]"), ""
		}
		if p != "" {
			n, err := strconv.ParseUint(p, 10, 16)
			if err != nil || n == 0 {
				return nil, ErrInvalidArgument
			}
			port = uint16(n)
		}
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil || len(ips) == 0 {
			return nil, &Error{Kind: "no_path", Op: "lan", Reason: "cannot resolve lan address"}
		}
		var out []lanTarget
		for _, ip := range sortV6First(ips) {
			out = append(out, lanTarget{netip.AddrPortFrom(ip.Unmap(), port), false})
		}
		return out, nil
	}
	if a, err := netip.ParseAddrPort(lc.file.Addrs[o.DeviceID]); err == nil {
		return []lanTarget{{a, false}}, nil
	}
	return nil, &Error{Kind: "no_path", Op: "lan", Reason: "device not found on the LAN"}
}

func sortV6First(ips []netip.Addr) []netip.Addr {
	var v6, v4 []netip.Addr
	for _, ip := range ips {
		if ip.Unmap().Is4() {
			v4 = append(v4, ip)
		} else {
			v6 = append(v6, ip)
		}
	}
	return append(v6, v4...)
}

// dialLAN is the pooled dial of a LAN session.
func (p *pooled) dialLAN() error {
	lc := p.lan
	ctx, cancel := context.WithTimeout(p.ctx, 30*time.Second)
	defer cancel()
	targets, err := p.client.lanTargets(ctx, p.o, lc)
	if err != nil {
		return err
	}
	type res struct {
		s   *session.Conn
		t   lanTarget
		err error
	}
	out := make(chan res, len(targets))
	dctx, stop := context.WithCancel(ctx)
	defer stop()
	for i, t := range targets {
		go func() {
			select {
			case <-time.After(time.Duration(i) * lanStagger):
			case <-dctx.Done():
				out <- res{err: dctx.Err()}
				return
			}
			s, err := p.lanSession(dctx, lc, t)
			out <- res{s, t, err}
		}()
	}
	var first error
	var won *res
	for range targets {
		r := <-out
		if r.err == nil && won == nil {
			won = &r
			stop()
			continue
		}
		if r.err == nil {
			_ = r.s.Close(session.OK, "")
		} else if first == nil || errors.Is(first, context.Canceled) {
			first = r.err
		}
	}
	if won == nil {
		if first == nil {
			first = ErrNoPath
		}
		return typed(first)
	}
	p.mu.Lock()
	p.s = won.s
	stopped := p.stopped
	p.mu.Unlock()
	if stopped {
		_ = won.s.Close(session.OK, "")
		return ErrClosed
	}
	p.client.rememberLAN(lc, p.o.DeviceID, won.t.addr)
	p.log("path-changed")
	return nil
}

func (p *pooled) lanSession(ctx context.Context, lc *lanCand, t lanTarget) (*session.Conn, error) {
	up, err := path.DialUDP(ctx, net.UDPAddrFromAddrPort(t.addr))
	if err != nil {
		return nil, err
	}
	icObj := lanauth.Object{}
	if lc.ic != nil {
		icObj = lanauth.Object(*lc.ic)
	}
	dev := p.o.DeviceID
	verify := func(_ string, a *lanauth.LANAuth) (identity.PublicKey, error) {
		if a.Cert == nil {
			return identity.PublicKey{}, errors.New("no device certificate")
		}
		var ic *trustchain.SignedObject
		if len(a.IC.Body) > 0 {
			o := trustchain.SignedObject(a.IC)
			ic = &o
		}
		cert, err := lancred.VerifyDeviceCert(lc.chain, trustchain.SignedObject(*a.Cert), ic, time.Now())
		if err != nil {
			return identity.PublicKey{}, err
		}
		// spec/lan.md 4.2 rules 4 and 5.
		if cert.Dev != dev || cert.Org != lc.cred.Org || (t.discovery && !bytes.Equal(cert.Disc, lc.cert.Disc)) {
			return identity.PublicKey{}, errors.New("device certificate is not the requested device's")
		}
		p.lanCert.Store(&inbandCert{obj: trustchain.SignedObject(*a.Cert), ic: ic, exp: cert.EXP})
		return cert.DevicePub, nil
	}
	pol := lanpolicy.New("", lc.cred, lc.file.Credential.Body, lc.file.Credential.KID, lc.pub, identity.PublicKey{})
	return session.Dial(ctx, session.Config{Key: lc.holder, Policy: pol, ALPN: session.ALPNLAN, AuthMode: session.AuthLAN, Path: up,
		LAN:               &session.LANClient{Cred: lanauth.Object(lc.file.Credential), IC: icObj, VerifyDevice: verify},
		CongestionControl: p.o.CongestionControl, BulkPolicy: p.o.BulkPolicy, BulkShare: p.o.BulkShare, LocalRateMbps: p.o.LocalRateMbps,
		FixedFEC: p.o.FixedFEC, WindowCeiling: p.o.WindowCeiling, Logger: p.o.Logger})
}

type inbandCert struct {
	obj trustchain.SignedObject
	ic  *trustchain.SignedObject
	exp int64
}

// rememberLAN caches the address that completed 4.2 and the device's
// in-band certificate (authoritative over the bundle copy, spec/lan.md 2.2).
func (c *Client) rememberLAN(lc *lanCand, dev string, a netip.AddrPort) {
	f := *lc.file
	f.Addrs = map[string]string{}
	for k, v := range lc.file.Addrs {
		f.Addrs[k] = v
	}
	f.Addrs[dev] = a.String()
	f.DeviceCerts = append([]lancred.Signed(nil), lc.file.DeviceCerts...)
	f.IssuerCerts = append([]trustchain.SignedObject(nil), lc.file.IssuerCerts...)
	_ = c.saveLANFile(&f)
}

// ---- SA-key refresh (spec/lan.md section 6.3) ----

type lanIssued struct {
	ID          string                    `json:"id"`
	Credential  lancred.Signed            `json:"credential"`
	DeviceCerts []lancred.Signed          `json:"device_certs"`
	IssuerCerts []trustchain.SignedObject `json:"issuer_certs"`
	Trust       *trustchain.TrustBundle   `json:"trust"`
}

// maybeRefreshLAN runs, at most hourly per (api, org, device, service), the
// background ensure of a client that just reached the cloud (spec/lan.md
// 6.3). It never affects the Open that triggered it.
//
// Any parent credential works (CLI login, service-account key, bearer):
// the issue endpoint authorises it like the session it just opened. It runs
// only when the open response said lan_available, or a credential for the
// organisation is already stored (so stored ones keep being refreshed), so
// a client whose device or organisation has no LAN makes no LAN call.
func (c *Client) maybeRefreshLAN(o Options, available bool) {
	if o.cred == nil || (o.cred.passthrough() && o.cred.cli == "") || !lanEligible(o) {
		return
	}
	if !available && len(c.loadLANFiles(o.APIURL, o.OrgID)) == 0 {
		return
	}
	key := o.APIURL + "|" + o.OrgID + "|" + o.DeviceID + "|" + o.Service
	c.mu.Lock()
	if c.closed || time.Since(c.refreshed[key]) < lanRefreshEvery {
		c.mu.Unlock()
		return
	}
	c.refreshed[key] = time.Now()
	c.bg.Add(1)
	c.mu.Unlock()
	go func() {
		defer c.bg.Done()
		ctx, cancel := context.WithTimeout(c.ctx, 30*time.Second)
		defer cancel()
		_ = c.ensureLAN(ctx, o)
	}()
}

// ensureLAN keeps a credential for (org, device, service) with at least half
// its life left, and refreshes its device certificates otherwise.
func (c *Client) ensureLAN(ctx context.Context, o Options) error {
	if lc := c.lanCandidate(o); lc != nil && time.Until(time.Unix(lc.cred.EXP, 0)) >= time.Duration(lc.cred.EXP-lc.cred.NBF)*time.Second/2 {
		var r lanIssued
		if err := c.lanCall(ctx, o, http.MethodGet, "/"+url.PathEscape(lc.cred.ID)+"/device-certs", nil, &r); err != nil {
			return err
		}
		f := *lc.file
		f.DeviceCerts, f.IssuerCerts, f.FetchedAt = r.DeviceCerts, r.IssuerCerts, time.Now().UTC()
		return c.storeIssued(o, &f, r.Trust)
	}
	holder, err := c.holderKey(true)
	if err != nil {
		return err
	}
	ed, ml := holder.Public().B64()
	body := map[string]any{"holder_pub": map[string]string{"ed25519": ed, "mldsa65": ml}, "devices": []string{o.DeviceID}, "targets": []string{o.Service}}
	var r lanIssued
	if err := c.lanCall(ctx, o, http.MethodPost, "", body, &r); err != nil {
		return err
	}
	dir, err := c.lanDir()
	if err != nil {
		return err
	}
	if _, err := identity.Load(dir, holderKeyName); errors.Is(err, os.ErrNotExist) {
		if err := holder.Save(dir, holderKeyName); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	f := &lanFile{API: o.APIURL, Org: o.OrgID, ID: r.ID, Credential: r.Credential, DeviceCerts: r.DeviceCerts, IssuerCerts: r.IssuerCerts, Addrs: map[string]string{}, FetchedAt: time.Now().UTC()}
	return c.storeIssued(o, f, r.Trust)
}

func (c *Client) storeIssued(o Options, f *lanFile, b *trustchain.TrustBundle) error {
	if b != nil {
		if ch, err := c.lanChain(o.APIURL); err == nil {
			_ = ch.InstallBundle(*b, time.Now())
			_ = c.saveTrust(o.APIURL, ch, *b)
		}
	}
	return c.saveLANFile(f)
}

func (c *Client) lanCall(ctx context.Context, o Options, method, route string, body, out any) error {
	c.mu.Lock()
	bearer, _, err := c.parent(ctx, o.APIURL, o.cred, false)
	c.mu.Unlock()
	if err != nil {
		return err
	}
	return c.api.call(ctx, method, o.APIURL+"/v1/edgewire/lan/credentials"+route, bearer, o.OrgID, body, out)
}
