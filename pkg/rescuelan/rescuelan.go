// Package rescuelan keeps rescue LAN credentials on the CLI machine and
// opens rescue sessions to a device over the local network when the Admiral
// API cannot be reached.
//
// A rescue LAN credential is issued by the API for a holder key, devices (or
// fleets) and rescue applications; the device verifies it offline. The CLI
// stores it automatically after an online rescue session whose open response
// said rescue_lan_available, and uses it only when the API is unreachable
// (Unreachable) or when asked to (--lan only).
//
// Store layout, under the LAN directory shared with EdgeWire customer LAN
// ($ADMRL_LAN_DIR, else $ADMRL_CONFIG_DIR/lan, else <config dir>/lan):
//
//	holder.key                                  holder key (0600), shared with customer LAN
//	rescue/<api host>/<org>/rl_<id>.json        one credential with its device and issuer certificates
//	rescue/<api host>/<org>/names.json          device names seen online (name -> id)
//	rescue/<api host>/<org>/issued.json         last automatic issue per (device, app, service)
//
// <org> is "unpaired" for a credential without organisation. Directories are
// 0700, files 0600, every write is atomic.
package rescuelan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/identity"
	"github.com/AdmrlOS/admiral-edgewire-platform/rescue"
	"github.com/AdmrlOS/admiral-edgewire-platform/trust"
	"github.com/fxamacker/cbor/v2"
	"github.com/qdynamicsco/admrl-cli/pkg/api"
)

// Mode is the --lan setting.
type Mode string

const (
	// Auto uses the LAN only with a stored credential covering the device
	// and application, and only when the API is unreachable.
	Auto Mode = "auto"
	// Never never uses the LAN.
	Never Mode = "never"
	// Only goes to the LAN without any API call.
	Only Mode = "only"
)

// ParseMode parses --lan ("" is Auto).
func ParseMode(s string) (Mode, error) {
	switch Mode(s) {
	case "", Auto:
		return Auto, nil
	case Never, Only:
		return Mode(s), nil
	}
	return "", fmt.Errorf("--lan %q: use auto, never or only", s)
}

const (
	holderKeyName = "holder.key"
	unpairedDir   = "unpaired"
	namesFile     = "names.json"
	issuedFile    = "issued.json"
	maxFileBytes  = 4 << 20
)

var (
	idRe   = regexp.MustCompile(`^rl_[0-9a-f]{20}$`)
	uuidRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
)

// IsUUID reports whether s is a device UUID.
func IsUUID(s string) bool { return uuidRe.MatchString(s) }

// DefaultDir is the LAN directory: $ADMRL_LAN_DIR, else $ADMRL_CONFIG_DIR/lan,
// else configDir/lan when configDir is set, else <user config dir>/admrl/lan.
func DefaultDir(configDir string) (string, error) {
	if d := os.Getenv("ADMRL_LAN_DIR"); d != "" {
		return d, nil
	}
	if d := os.Getenv("ADMRL_CONFIG_DIR"); d != "" {
		return filepath.Join(d, "lan"), nil
	}
	if configDir != "" {
		return filepath.Join(configDir, "lan"), nil
	}
	d, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, "admrl", "lan"), nil
}

// Entry is one stored credential.
type Entry struct {
	API         string               `json:"api"`
	Org         string               `json:"org"`
	ID          string               `json:"id"`
	Credential  trust.SignedObject   `json:"credential"`
	IssuerCert  *trust.SignedObject  `json:"issuer_cert,omitempty"`
	DeviceCerts []trust.SignedObject `json:"device_certs"`
	IssuerCerts []trust.SignedObject `json:"issuer_certs"`
	ExpiresAt   time.Time            `json:"expires_at"`
	Scope       api.RescueLANScope   `json:"scope"`
	// Addrs is the last working address per device (ip:port).
	Addrs     map[string]string `json:"addrs"`
	FetchedAt time.Time         `json:"fetched_at"`
}

// Store is the rescue part of a LAN directory for one API.
type Store struct {
	Dir string // the LAN directory
	API string // API base URL
	mu  sync.Mutex
}

// apiHost is the directory name of an API URL.
func apiHost(base string) (string, error) {
	u, err := url.Parse(base)
	if err != nil || u.Host == "" || strings.ContainsAny(u.Host, `/\`) || strings.HasPrefix(u.Host, ".") {
		return "", fmt.Errorf("invalid API URL %q", base)
	}
	return strings.ReplaceAll(strings.ToLower(u.Host), ":", "_"), nil
}

func orgDirName(org string) (string, error) {
	if org == "" {
		return unpairedDir, nil
	}
	if !IsUUID(org) {
		return "", fmt.Errorf("invalid organisation id %q", org)
	}
	return strings.ToLower(org), nil
}

func (s *Store) hostDir() (string, error) {
	h, err := apiHost(s.API)
	if err != nil {
		return "", err
	}
	return filepath.Join(s.Dir, "rescue", h), nil
}

func (s *Store) orgDir(org string) (string, error) {
	h, err := s.hostDir()
	if err != nil {
		return "", err
	}
	o, err := orgDirName(org)
	if err != nil {
		return "", err
	}
	return filepath.Join(h, o), nil
}

// readFile reads a store file: no final symlink, a regular file, not group
// or world writable, bounded.
func readFile(p string) ([]byte, error) {
	f, err := openNoFollow(p)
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
	b, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil || len(b) > maxFileBytes {
		return nil, fmt.Errorf("%s unreadable or too large", p)
	}
	return b, nil
}

func writeJSON(dir, name string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return writeFileAtomic(dir, name, b)
}

// Holder loads the holder key (os.ErrNotExist when there is none yet).
func (s *Store) Holder() (*identity.Keypair, error) {
	return identity.Load(s.Dir, holderKeyName)
}

// Save writes e (atomic, 0600 in a 0700 directory).
func (s *Store) Save(e *Entry) error {
	if !idRe.MatchString(e.ID) {
		return fmt.Errorf("invalid credential id %q", e.ID)
	}
	dir, err := s.orgDir(e.Org)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return writeJSON(dir, e.ID+".json", e)
}

// orgs lists the organisation directories of this API ("" = unpaired).
func (s *Store) orgs() []string {
	h, err := s.hostDir()
	if err != nil {
		return nil
	}
	ents, err := os.ReadDir(h)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range ents {
		switch {
		case !e.IsDir():
		case e.Name() == unpairedDir:
			out = append(out, "")
		case IsUUID(e.Name()):
			out = append(out, e.Name())
		}
	}
	return out
}

// Load returns the stored entries of org, or of every organisation when
// anyOrg is set. Unreadable or inconsistent files are skipped.
func (s *Store) Load(org string, anyOrg bool) []*Entry {
	orgs := []string{org}
	if anyOrg {
		orgs = s.orgs()
	}
	var out []*Entry
	for _, o := range orgs {
		dir, err := s.orgDir(o)
		if err != nil {
			continue
		}
		ents, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, de := range ents {
			id, ok := strings.CutSuffix(de.Name(), ".json")
			if !ok || !idRe.MatchString(id) {
				continue
			}
			b, err := readFile(filepath.Join(dir, de.Name()))
			if err != nil {
				continue
			}
			var e Entry
			if json.Unmarshal(b, &e) != nil || e.ID != id || !strings.EqualFold(e.Org, o) {
				continue
			}
			out = append(out, &e)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Remove deletes the stored credential id in any organisation; it reports
// whether one was found.
func (s *Store) Remove(id string) bool {
	if !idRe.MatchString(id) {
		return false
	}
	found := false
	for _, o := range s.orgs() {
		dir, err := s.orgDir(o)
		if err != nil {
			continue
		}
		if os.Remove(filepath.Join(dir, id+".json")) == nil {
			found = true
		}
	}
	return found
}

// ---- device names seen online ----

func (s *Store) loadMap(dir, name string) map[string]string {
	m := map[string]string{}
	if b, err := readFile(filepath.Join(dir, name)); err == nil {
		_ = json.Unmarshal(b, &m)
	}
	return m
}

// RememberName records that name is device id in org (seen online).
func (s *Store) RememberName(org, name, id string) error {
	if name == "" || !IsUUID(id) || IsUUID(name) {
		return nil
	}
	dir, err := s.orgDir(org)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.loadMap(dir, namesFile)
	if m[name] == strings.ToLower(id) {
		return nil
	}
	m[name] = strings.ToLower(id)
	return writeJSON(dir, namesFile, m)
}

// LookupName finds a device id for name in org (or every organisation when
// anyOrg). An ambiguous name is not found.
func (s *Store) LookupName(org string, anyOrg bool, name string) (string, bool) {
	orgs := []string{org}
	if anyOrg {
		orgs = s.orgs()
	}
	found := ""
	for _, o := range orgs {
		dir, err := s.orgDir(o)
		if err != nil {
			continue
		}
		if id, ok := s.loadMap(dir, namesFile)[name]; ok && IsUUID(id) {
			if found != "" && found != id {
				return "", false
			}
			found = id
		}
	}
	return found, found != ""
}

// ---- selection ----

// Want is what a session needs a credential for.
type Want struct {
	// Org restricts the search to one organisation unless AnyOrg.
	Org     string
	AnyOrg  bool
	Device  string
	App     string
	Service string
}

// Candidate is a stored credential that covers a Want.
type Candidate struct {
	Entry  *Entry
	Cred   *rescue.LANCredential
	Holder *identity.Keypair
}

// certHint is the part of a device certificate body selection needs. It is
// a hint only: rescue.DialLAN verifies the certificate before it is used.
type certHint struct {
	Dev   string `cbor:"dev"`
	Org   string `cbor:"org"`
	Fleet string `cbor:"fleet"`
	EXP   int64  `cbor:"exp"`
}

func decodeCert(o trust.SignedObject) (certHint, bool) {
	var c certHint
	if len(o.Body) == 0 || cbor.Unmarshal(o.Body, &c) != nil || c.Dev == "" {
		return certHint{}, false
	}
	return c, true
}

func issuerCertFor(e *Entry, kid string) *trust.SignedObject {
	if e.IssuerCert != nil {
		if c, err := trust.DecodeCert(e.IssuerCert.Body); err == nil && c.KID == kid {
			return e.IssuerCert
		}
	}
	for i := range e.IssuerCerts {
		if c, err := trust.DecodeCert(e.IssuerCerts[i].Body); err == nil && c.KID == kid {
			return &e.IssuerCerts[i]
		}
	}
	return nil
}

func contains(v []string, s string) bool {
	for _, x := range v {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}

// covers applies the credential's own scope rules to w (the device repeats
// them with its own state): the device by id, or by the fleet of a stored
// certificate of that device in the credential's organisation; the
// application; the service list (empty = any; a restricted credential needs
// a named service).
func covers(e *Entry, c *rescue.LANCredential, w Want, now time.Time) bool {
	if !c.HasApp(w.App) {
		return false
	}
	if w.Service != "" && len(c.Services) > 0 && !contains(c.Services, w.Service) {
		return false
	}
	if w.Service == "" && len(c.Services) > 0 {
		return false
	}
	for _, o := range e.DeviceCerts {
		h, ok := decodeCert(o)
		if !ok || !strings.EqualFold(h.Dev, w.Device) || h.EXP <= now.Unix() {
			continue
		}
		if h.Org != c.Org {
			return false // the device is in another organisation now
		}
		if contains(c.Fleets, h.Fleet) {
			return true
		}
	}
	return contains(c.Devs, w.Device)
}

// Find returns the stored, verified, unexpired credential covering w with
// the latest expiry, or nil. It makes no network call. ch is the rescue
// issuer chain (ewtrust.LoadTrust).
func (s *Store) Find(w Want, ch *rescue.Chain, now time.Time) *Candidate {
	if ch == nil || !IsUUID(w.Device) || w.App == "" {
		return nil
	}
	entries := s.Load(w.Org, w.AnyOrg)
	if len(entries) == 0 {
		return nil
	}
	holder, err := s.Holder()
	if err != nil {
		return nil
	}
	var best *Candidate
	for _, e := range entries {
		c, err := rescue.VerifyLANCredential(ch, e.Credential, issuerCertFor(e, e.Credential.KID), now)
		if err != nil || c.ID != e.ID || c.Org != e.Org || !c.HolderPub.Equal(holder.Public()) || !covers(e, c, w, now) {
			continue
		}
		if best == nil || c.EXP > best.Cred.EXP {
			best = &Candidate{Entry: e, Cred: c, Holder: holder}
		}
	}
	return best
}

// ---- dial ----

// DialOptions are the transport settings of Dial.
type DialOptions struct {
	// Addr is --lan-addr (host[:port]); tried after the keyed mDNS name.
	Addr string
	// DeviceTrust is the standard issuer chain (ewtrust.StandardChain);
	// device certificates are standard-scope objects.
	DeviceTrust *trust.Chain
	// Timeout bounds each address attempt (default 10 s).
	Timeout         time.Duration
	IncludeLoopback bool
}

// Dial opens a rescue LAN session with candidate c for w and records the
// working address and the device's in-band certificate in the store.
func (s *Store) Dial(ctx context.Context, c *Candidate, w Want, o DialOptions) (*rescue.Session, error) {
	e := c.Entry
	ics := append([]trust.SignedObject(nil), e.IssuerCerts...)
	if e.IssuerCert != nil {
		ics = append(ics, *e.IssuerCert)
	}
	timeout := o.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return rescue.DialLAN(ctx, rescue.LANDialOptions{
		Key: c.Holder, Credential: e.Credential, DeviceCerts: e.DeviceCerts, IssuerCerts: ics, DeviceTrust: o.DeviceTrust,
		Device: strings.ToLower(w.Device), App: w.App, Service: w.Service, Addr: o.Addr, LastAddr: e.Addrs[strings.ToLower(w.Device)],
		Timeout: timeout, IncludeLoopback: o.IncludeLoopback,
		OnConnected: func(addr netip.AddrPort, cert, ic trust.SignedObject) {
			s.remember(e, strings.ToLower(w.Device), addr, cert, ic)
		},
	})
}

// remember stores the working address and the device's in-band
// certificate (authoritative over the issue-time copy).
func (s *Store) remember(e *Entry, dev string, addr netip.AddrPort, cert, ic trust.SignedObject) {
	n := *e
	n.Addrs = map[string]string{}
	for k, v := range e.Addrs {
		n.Addrs[k] = v
	}
	n.Addrs[dev] = addr.String()
	if h, ok := decodeCert(cert); ok && strings.EqualFold(h.Dev, dev) {
		n.DeviceCerts = []trust.SignedObject{cert}
		for _, o := range e.DeviceCerts {
			if oh, ok := decodeCert(o); !ok || !strings.EqualFold(oh.Dev, dev) {
				n.DeviceCerts = append(n.DeviceCerts, o)
			}
		}
		if len(ic.Body) > 0 && issuerCertFor(e, cert.KID) == nil {
			n.IssuerCerts = append(append([]trust.SignedObject(nil), e.IssuerCerts...), ic)
		}
	}
	_ = s.Save(&n)
}

// DialError explains a rescue LAN failure in one line.
func DialError(err error) string {
	code, ok := rescue.LANErrorCode(err)
	if !ok {
		var reason string
		switch {
		case errors.Is(err, rescue.ErrLANExpired):
			reason = "the stored rescue LAN credential has expired"
		case errors.Is(err, rescue.ErrLANDenied):
			reason = "the stored rescue LAN credential does not allow this"
		case errors.Is(err, context.DeadlineExceeded):
			reason = "the device did not answer on the LAN"
		default:
			reason = err.Error()
		}
		return reason
	}
	switch code {
	case 1:
		return "the device refused the rescue LAN credential (invalid)"
	case 2:
		return "the device refused the rescue LAN credential (expired)"
	case 3:
		return "the rescue LAN credential has been revoked"
	case 4:
		return "the device refused this application or service"
	case 7:
		return "the device was not found on the LAN (try --lan-addr <ip>)"
	case 8:
		return "authentication with the device failed"
	case 10:
		return "the device is busy (too many rescue sessions)"
	case 11:
		return "rescue LAN is not available on the device (disabled, or its device certificate or policy is missing or stale)"
	}
	return err.Error()
}
