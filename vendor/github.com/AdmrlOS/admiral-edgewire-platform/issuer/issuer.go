// Package issuer holds what the Admiral backend needs from EdgeWire: customer
// grant v3 and v5 minting and re-issue (the facade proper is phase 3), TURN REST credentials and the NATS session-role shape. It imports
// no Admiral code; the NATS JWT minter is an interface the backend satisfies.
package issuer

import (
	"crypto/hmac"
	"crypto/sha1" // #nosec G505 -- coturn's TURN REST scheme mandates HMAC-SHA1
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/internal/customer/grant"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/identity"
	"github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/signal"
)

// DefaultTTL is the grant lifetime (RFC 4.4).
const DefaultTTL = 15 * time.Minute

// TURNExtra is the minimum amount by which the TURN credential outlives the
// grant (RFC section 6).
const TURNExtra = 5 * time.Minute

// DefaultTURNTTL is the TURN credential lifetime when MintParams.TURNTTL is
// zero. A successor may not change ice_servers, so the relay
// credential must outlive every renewal; the grant and revocation bound the
// session, the credential only bounds relay allocation.
const DefaultTURNTTL = 24 * time.Hour

// MintParams is everything the backend decided after FGA, entitlement and
// billing checks. The caller passes the exact target set it authorised; the
// issuer sorts it (spec/grant.md section 1.1).
type MintParams struct {
	Org, Dev  string
	Principal string
	ClientPub identity.PublicKey
	DevicePub identity.PublicKey
	Targets   []string

	// Relay: the organisation has relay; false strips TURN servers.
	Relay bool
	// STUNURLs are always included. TURNURLs are only used when Relay is true
	// and TURNSecret is set.
	STUNURLs   []string
	TURNURLs   []string
	TURNSecret []byte

	Preset    string // default "default"
	Overrides grant.TransportParams
	Limits    grant.Limits
	// Liveness is the resolved ICE liveness profile; the zero value means
	// grant.LivenessFast (the default). The issuer may clamp it by policy
	// before passing it in (spec/paths.md section 7.1).
	Liveness grant.Liveness
	TTL      time.Duration
	// TURNTTL is the TURN credential lifetime (default DefaultTURNTTL, never
	// less than TTL + TURNExtra).
	TURNTTL time.Duration
	Now     time.Time
	// SID, if empty, is generated; set it only in tests.
	SID string
}

// MintGrant builds, validates (spec/grant.md section 3 rules 3, 4, 5, 7) and
// signs a first customer grant: rev 1, sorted exact targets, paths.relay
// only. The grant version is the one the keys call for (grant.VersionFor:
// 5 when either key is not ML-DSA-65, else 3).
func MintGrant(iss *grant.Issuer, p MintParams) (grant.SignedGrant, *grant.Grant, error) {
	if iss == nil {
		return grant.SignedGrant{}, nil, errors.New("issuer: no signing key")
	}
	if p.Preset == "" {
		p.Preset = grant.PresetDefault
	}
	if p.TTL == 0 {
		p.TTL = DefaultTTL
	}
	if p.Now.IsZero() {
		p.Now = time.Now()
	}
	if p.Liveness == (grant.Liveness{}) {
		p.Liveness = grant.LivenessFast
	}
	// Preserve explicit idle overrides; resolve the default upward when signed
	// liveness headroom needs more time than the preset permits.
	if p.Overrides.MaxIdleTimeoutMs == 0 {
		idle := 2 * (p.Liveness.ICEDisconnectedMaxMs + p.Liveness.RestartGraceMs)
		resolved, err := grant.Resolve(p.Preset, p.Overrides, p.Limits)
		if err != nil {
			return grant.SignedGrant{}, nil, err
		}
		if time.Duration(idle)*time.Millisecond > resolved.MaxIdleTimeout {
			p.Overrides.MaxIdleTimeoutMs = idle
		}
	}
	sid := p.SID
	if sid == "" {
		var err error
		if sid, err = grant.NewSID(); err != nil {
			return grant.SignedGrant{}, nil, err
		}
	}
	exp := p.Now.Add(p.TTL)
	servers := []grant.ICEServer{}
	if len(p.STUNURLs) > 0 {
		servers = append(servers, grant.ICEServer{URLs: p.STUNURLs})
	}
	relay := p.Relay && len(p.TURNURLs) > 0
	if relay {
		if len(p.TURNSecret) == 0 {
			return grant.SignedGrant{}, nil, errors.New("issuer: relay requested without TURN secret")
		}
		turnTTL := p.TURNTTL
		if turnTTL == 0 {
			turnTTL = DefaultTURNTTL
		}
		if min := p.TTL + TURNExtra; turnTTL < min {
			turnTTL = min
		}
		user, cred := TURNCredentials(p.TURNSecret, sid, p.Now.Add(turnTTL))
		servers = append(servers, grant.ICEServer{URLs: p.TURNURLs, Username: user, Credential: cred})
	}
	g := &grant.Grant{
		V: grant.VersionFor(p.ClientPub, p.DevicePub), Rev: 1, Application: grant.ApplicationWorkloadForward, SID: sid, Org: p.Org, Dev: p.Dev,
		Principal: p.Principal, Scope: grant.ScopeStandard, ClientPub: p.ClientPub, DevicePub: p.DevicePub,
		Targets: grant.SortTargets(p.Targets), Paths: grant.Paths{Relay: relay}, ICEServers: servers,
		Preset: p.Preset, Overrides: p.Overrides, Limits: p.Limits, Liveness: p.Liveness,
		NBF: p.Now.Unix(), EXP: exp.Unix(),
	}
	sg, err := iss.Sign(g)
	if err != nil {
		return grant.SignedGrant{}, nil, err
	}
	return sg, g, nil
}

// Errors a service maps to HTTP statuses (control-plane.md sections 4.3, 4.5).
var (
	// ErrStaleGrant: the presented grant claims a revision above the highest
	// recorded for the session, so it was not issued by this session record
	// (400 invalid_grant). Older revisions are accepted; see Reissue.
	ErrStaleGrant = errors.New("issuer: presented grant revision is above the recorded highest")
	// ErrWrongSession: the presented grant is for another sid or principal
	// (400 invalid_grant).
	ErrWrongSession = errors.New("issuer: presented grant is not for this session")
	// ErrUpgradeLimit: 16 upgrades already or more than 32 services (429
	// upgrade_limit).
	ErrUpgradeLimit = errors.New("issuer: upgrade limit")
	// ErrBadTargets: an upgrade or shrink asks for an impossible target set.
	ErrBadTargets = errors.New("issuer: bad target set")
)

// MaxUpgradeTargets is the most services one upgrade request may add.
const MaxUpgradeTargets = 8

// Reissue is the common input of Renew, Upgrade and Shrink. Old is the grant
// the client presents (the last one its device accepted), already verified
// against the issuer's own trust set. It is the base for the immutable fields
// and the targets, and may be any revision up to HighestRev: a device that
// rejected an upgrade, or never received a successor, keeps an older grant.
// HighestRev is the highest revision ever minted for the session, from the
// session record; the new grant is HighestRev + 1, never Old.Rev + 1, so the
// device sees a strictly increasing rev. SID and Principal are the session
// record's; Old must match both. The caller re-authorises every target of Old
// before calling (control-plane.md 4.3) and records the new HighestRev and
// target set from the returned grant.
type Reissue struct {
	Old        *grant.Grant
	HighestRev uint64
	SID        string
	Principal  string
	TTL        time.Duration
	Now        time.Time
}

// Renew re-issues Old with the same targets (grant.md section 5 renewal).
func Renew(iss *grant.Issuer, r Reissue) (grant.SignedGrant, *grant.Grant, error) {
	return r.mint(iss, nil)
}

// Upgrade re-issues Old with the sorted union of its targets and add
// (control-plane.md section 4.5 MUST 4 and 5). add holds 1..8 services not in
// Old; the caller has already authorised them. upgradesSoFar is the count on
// the session record.
func Upgrade(iss *grant.Issuer, r Reissue, add []string, upgradesSoFar int) (grant.SignedGrant, *grant.Grant, error) {
	if r.Old == nil {
		return grant.SignedGrant{}, nil, errors.New("issuer: reissue needs the previous grant")
	}
	if len(add) < 1 || len(add) > MaxUpgradeTargets {
		return grant.SignedGrant{}, nil, fmt.Errorf("%w: add 1..%d services", ErrBadTargets, MaxUpgradeTargets)
	}
	have := map[string]bool{}
	for _, t := range r.Old.Targets {
		have[t] = true
	}
	union := append([]string(nil), r.Old.Targets...)
	for _, t := range add {
		if have[t] {
			return grant.SignedGrant{}, nil, fmt.Errorf("%w: %q is already granted or repeated", ErrBadTargets, t)
		}
		have[t] = true
		union = append(union, t)
	}
	if upgradesSoFar >= grant.MaxUpgrades || len(union) > grant.MaxTargets {
		return grant.SignedGrant{}, nil, ErrUpgradeLimit
	}
	return r.mint(iss, union)
}

// Shrink re-issues Old with keep, which must be a non-empty strict subset of
// its targets.
func Shrink(iss *grant.Issuer, r Reissue, keep []string) (grant.SignedGrant, *grant.Grant, error) {
	if r.Old == nil {
		return grant.SignedGrant{}, nil, errors.New("issuer: reissue needs the previous grant")
	}
	have := map[string]bool{}
	for _, t := range r.Old.Targets {
		have[t] = true
	}
	seen := map[string]bool{}
	for _, t := range keep {
		if !have[t] || seen[t] {
			return grant.SignedGrant{}, nil, fmt.Errorf("%w: %q is not a distinct current target", ErrBadTargets, t)
		}
		seen[t] = true
	}
	if len(keep) == 0 || len(keep) >= len(r.Old.Targets) {
		return grant.SignedGrant{}, nil, fmt.Errorf("%w: shrink keeps a non-empty strict subset", ErrBadTargets)
	}
	return r.mint(iss, keep)
}

// mint builds the successor (rev = HighestRev + 1): every field but rev, nbf, exp and targets is
// copied byte for byte from Old, so the immutability rule holds by
// construction.
func (r Reissue) mint(iss *grant.Issuer, targets []string) (grant.SignedGrant, *grant.Grant, error) {
	if iss == nil || r.Old == nil {
		return grant.SignedGrant{}, nil, errors.New("issuer: reissue needs a signing key and the previous grant")
	}
	if r.SID == "" || r.Old.SID != r.SID || r.Principal == "" || r.Old.Principal != r.Principal {
		return grant.SignedGrant{}, nil, ErrWrongSession
	}
	if r.Old.Rev > r.HighestRev {
		return grant.SignedGrant{}, nil, ErrStaleGrant
	}
	ttl, now := r.TTL, r.Now
	if ttl == 0 {
		ttl = DefaultTTL
	}
	if now.IsZero() {
		now = time.Now()
	}
	nu := *r.Old
	nu.Rev = r.HighestRev + 1
	if targets != nil {
		nu.Targets = grant.SortTargets(targets)
	}
	nu.NBF = now.Unix()
	nu.EXP = now.Add(ttl).Unix()
	if nu.EXP < r.Old.EXP {
		nu.EXP = r.Old.EXP
	}
	if nu.NBF >= nu.EXP || nu.EXP-nu.NBF > int64(grant.MaxLifetime/time.Second) {
		return grant.SignedGrant{}, nil, errors.New("issuer: reissue lifetime out of bounds")
	}
	sg, err := iss.Sign(&nu)
	if err != nil {
		return grant.SignedGrant{}, nil, err
	}
	return sg, &nu, nil
}

// TURNCredentials implements the TURN REST scheme coturn's use-auth-secret
// expects: username "<exp>:<sid>", credential base64(HMAC-SHA1(secret, username)).
func TURNCredentials(secret []byte, sid string, exp time.Time) (username, credential string) {
	username = strconv.FormatInt(exp.Unix(), 10) + ":" + sid
	m := hmac.New(sha1.New, secret)
	m.Write([]byte(username))
	return username, base64.StdEncoding.EncodeToString(m.Sum(nil))
}

// RoleEdgeWireSession is the natsauth role name for client signalling.
const RoleEdgeWireSession = "edgewire-session"

// SessionPermissions mirrors RFC section 5 for a given device and session.
type SessionPermissions struct {
	PubAllow []string
	SubAllow []string
	PubDeny  []string
	MaxSubs  int
}

// SessionPerms returns the permissions the edgewire-session JWT must carry.
func SessionPerms(dev, sid string) (SessionPermissions, error) {
	pub, sub, err := signal.Subjects(signal.SideClient, dev, sid)
	if err != nil {
		return SessionPermissions{}, err
	}
	return SessionPermissions{
		PubAllow: []string{pub},
		SubAllow: []string{sub, InboxPrefix(sid) + ".>"},
		PubDeny:  []string{"edge.>", "backend.>", "$JS.>"},
		MaxSubs:  16,
	}, nil
}

// InboxPrefix is the per-session inbox prefix the JWT allows.
func InboxPrefix(sid string) string { return "_INBOX." + sid }

// JWTMinter is satisfied by an adapter over the backend's natsauth.Minter.
type JWTMinter interface {
	CanMint(role string) bool
	// MintSession returns a user JWT for userPub carrying SessionPerms(dev, sid).
	MintSession(role, dev, sid, userPub string, ttl time.Duration) (string, error)
}

// ErrCannotMint maps to HTTP 503: no signing key for the role (fail closed).
var ErrCannotMint = errors.New("backend: edgewire-session role cannot be minted")

// SessionResponse is the body of the session-open endpoint.
type SessionResponse struct {
	SignedGrant grant.SignedGrant `json:"signed_grant"`
	DeviceICE   signal.ICEInfo    `json:"device_ice"`
	NATSURLs    []string          `json:"nats_urls"`
	NATSJWT     string            `json:"nats_jwt"`
	InboxPrefix string            `json:"inbox_prefix"`
}

// NewSessionResponse assembles the response once the device has answered.
func NewSessionResponse(m JWTMinter, g *grant.Grant, sg grant.SignedGrant, dev signal.ICEInfo, natsURLs []string, userPub string) (SessionResponse, error) {
	if m == nil || !m.CanMint(RoleEdgeWireSession) {
		return SessionResponse{}, ErrCannotMint
	}
	ttl := time.Until(time.Unix(g.EXP, 0))
	jwt, err := m.MintSession(RoleEdgeWireSession, g.Dev, g.SID, userPub, ttl)
	if err != nil {
		return SessionResponse{}, fmt.Errorf("backend: mint session jwt: %w", err)
	}
	return SessionResponse{SignedGrant: sg, DeviceICE: dev, NATSURLs: natsURLs, NATSJWT: jwt, InboxPrefix: InboxPrefix(g.SID)}, nil
}
