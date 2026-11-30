package onboard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/qdynamicsco/admrl-cli/pkg/api"
)

// Machine routes of the backend (contract 5). The onboard token (aot_) is
// only used for start; everything after uses the session secret (aos_).
// Neither ever appears in a URL.
const (
	pathStart = "/v1/onboard/start"
)

// Build statuses (provisioning builds).
const (
	BuildQueued    = "queued"
	BuildBuilding  = "building"
	BuildUploading = "uploading"
	BuildReady     = "ready"
	BuildFailed    = "failed"
	BuildCancelled = "cancelled"
	BuildRevoked   = "revoked"
	BuildExpired   = "expired"
)

// Session event statuses the CLI reports.
const (
	EventBuilding = "building"
	EventStaged   = "staged"
	EventHandoff  = "handoff"
	EventFailed   = "failed"
)

// Boards the build route accepts.
const (
	BoardX86       = "x86"
	BoardX86Nvidia = "x86-nvidia"
)

// ErrUnauthorized is the uniform 401 of the machine routes.
var ErrUnauthorized = errors.New("onboard_unauthorized")

var tokenRe = regexp.MustCompile(`^aot_[a-z2-7]{20,128}$`)

// ValidToken reports whether s looks like an onboard token.
func ValidToken(s string) bool { return tokenRe.MatchString(s) }

// HostInfo is the start body: what the backend records about the machine.
type HostInfo struct {
	Hostname  string `json:"hostname"`
	MachineID string `json:"machine_id"`
	OSRelease string `json:"os_release"`
	Arch      string `json:"arch"`
	Board     string `json:"board"`
	Disk      string `json:"disk"`
	Kernel    string `json:"kernel"`
	// BoardID is the Admiral board id of a Jetson (--board); omitted on x86.
	BoardID string `json:"board_id,omitempty"`
}

// Ref is an id and a name.
type Ref struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// StartReply is the data of POST /v1/onboard/start.
type StartReply struct {
	SessionID              string `json:"session_id"`
	SessionSecret          string `json:"session_secret"`
	Profile                Ref    `json:"profile"`
	Fleet                  Ref    `json:"fleet"`
	Capture                bool   `json:"capture"`
	RequiresDiskEncryption bool   `json:"requires_disk_encryption"`
	// RequiresImageSignatures: the fleet's signature policy is Required, so
	// the unsigned captured image cannot run there (addendum B4).
	RequiresImageSignatures bool `json:"requires_image_signatures"`
	// PreAdmiralFleet is the shared fleet a captured device joins (addendum
	// E12); nil with capture off. The requires_* flags are its policies.
	PreAdmiralFleet *Ref `json:"pre_admiral_fleet"`
}

// JoinFleet is the fleet the device will join: the pre-admiral fleet when
// the server returned one, else the profile's fleet.
func (s StartReply) JoinFleet() Ref {
	if s.PreAdmiralFleet != nil && s.PreAdmiralFleet.ID != "" {
		return *s.PreAdmiralFleet
	}
	return s.Fleet
}

// BuildDownload is the presigned installer download.
type BuildDownload struct {
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// BuildStatus is the data of the build routes.
type BuildStatus struct {
	BuildID  string         `json:"build_id"`
	Status   string         `json:"status"`
	Download *BuildDownload `json:"download,omitempty"`
	// L4TRelease is the L4T release of an arm64 (Jetson) build ("39.2.1"),
	// when the server says it; the CLI checks it against the boot firmware
	// before anything is written.
	L4TRelease string `json:"l4t_release,omitempty"`
}

// Session is a started onboard session.
type Session struct {
	c      *api.Client
	ID     string
	secret string
	Start  StartReply
}

// requestTimeout bounds one machine-route call.
const requestTimeout = 30 * time.Second

func call(ctx context.Context, base *api.Client, bearer, method, path string, in, out any) error {
	c := *base
	c.Token = bearer
	c.OrgID = ""
	var body []byte
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = b
	}
	resp, err := c.Raw(ctx, &api.Request{Method: method, Path: path, Body: body, Timeout: requestTimeout})
	if err != nil {
		if api.IsStatus(err, http.StatusUnauthorized) {
			return ErrUnauthorized
		}
		return err
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(api.Unwrap(resp.Body), out); err != nil {
		return fmt.Errorf("decode %s answer: %w", path, err)
	}
	return nil
}

// Start spends the onboard token and opens the session.
func Start(ctx context.Context, c *api.Client, token string, h HostInfo) (*Session, error) {
	var r StartReply
	if err := call(ctx, c, token, http.MethodPost, pathStart, h, &r); err != nil {
		return nil, err
	}
	if r.SessionID == "" || !strings.HasPrefix(r.SessionSecret, "aos_") {
		return nil, errors.New("the server's start answer has no session")
	}
	if !sessionRe.MatchString(r.SessionID) {
		return nil, fmt.Errorf("the server returned an unusable session id %q", r.SessionID)
	}
	return &Session{c: c, ID: r.SessionID, secret: r.SessionSecret, Start: r}, nil
}

func (s *Session) path(suffix string) string {
	return "/v1/onboard/sessions/" + url.PathEscape(s.ID) + suffix
}

// RequestBuild asks for the installer build (idempotent). boardID is sent
// as board_id only when set (Jetson boards).
func (s *Session) RequestBuild(ctx context.Context, board, arch, boardID string) (*BuildStatus, error) {
	var b BuildStatus
	body := map[string]string{"board": board, "arch": arch}
	if boardID != "" {
		body["board_id"] = boardID
	}
	err := call(ctx, s.c, s.secret, http.MethodPost, s.path("/build"), body, &b)
	return &b, err
}

// Build reads the build status; Download is set once it is ready.
func (s *Session) Build(ctx context.Context) (*BuildStatus, error) {
	var b BuildStatus
	err := call(ctx, s.c, s.secret, http.MethodGet, s.path("/build"), nil, &b)
	return &b, err
}

// Event records progress on the session (the dashboard shows it).
func (s *Session) Event(ctx context.Context, status string, percent int, message string) error {
	return s.event(ctx, status, percent, message, false)
}

// Progress posts a repeating progress line (download percent, capture
// heartbeat): the server replaces the previous progress line in the same
// status instead of adding one, so the session's events stay readable.
func (s *Session) Progress(ctx context.Context, status string, percent int, message string) error {
	return s.event(ctx, status, percent, message, true)
}

func (s *Session) event(ctx context.Context, status string, percent int, message string, progress bool) error {
	percent = max(0, min(percent, 100))
	if len(message) > 500 {
		message = message[:500]
	}
	body := map[string]any{"status": status, "percent": percent, "message": message}
	if progress {
		body["progress"] = true
	}
	return call(ctx, s.c, s.secret, http.MethodPost, s.path("/events"), body, nil)
}

// ComposeIssue is one entry of a compose_invalid answer.
type ComposeIssue struct {
	Path    string `json:"path"`
	Message string `json:"message"`
}

// ComposeInvalidError is the configuration route's 400 compose_invalid.
type ComposeInvalidError struct {
	Errors   []ComposeIssue
	Warnings []ComposeIssue
}

func (e *ComposeInvalidError) Error() string {
	var b strings.Builder
	b.WriteString("Admiral refused the generated pre-admiral configuration:")
	for _, i := range e.Errors {
		b.WriteString("\n  " + issueLine(i))
	}
	if len(e.Errors) == 0 {
		b.WriteString(" (no details given)")
	}
	return b.String()
}

func issueLine(i ComposeIssue) string {
	if i.Path == "" {
		return i.Message
	}
	return i.Path + ": " + i.Message
}

// WarningLines are the warnings, one "path: message" line each.
func (e *ComposeInvalidError) WarningLines() []string {
	var out []string
	for _, w := range e.Warnings {
		out = append(out, issueLine(w))
	}
	return out
}

// maxComposeBytes is the route's body limit for the compose (1 MiB).
const maxComposeBytes = 1 << 20

// Configuration creates the pre-admiral configuration from the compose
// (idempotent per session) and returns its id.
// Configuration posts the generated compose. It returns the pre-admiral
// configuration id and the pre-admiral fleet the device will join
// (contract addendum C3: created by the first onboard of a fleet, reused
// by later ones).
func (s *Session) Configuration(ctx context.Context, compose []byte) (configID, fleetID string, err error) {
	if len(compose) == 0 || len(compose) > maxComposeBytes {
		return "", "", fmt.Errorf("the generated compose is %d bytes (1 to %d)", len(compose), maxComposeBytes)
	}
	var out struct {
		ConfigurationID string `json:"configuration_id"`
		FleetID         string `json:"fleet_id"`
	}
	err = call(ctx, s.c, s.secret, http.MethodPost, s.path("/configuration"), map[string]string{"compose": string(compose)}, &out)
	var ae *api.Error
	if errors.As(err, &ae) && ae.Status == http.StatusBadRequest && ae.Code == "compose_invalid" {
		ce := &ComposeInvalidError{}
		if ae.Data != nil {
			ce.Errors = issues(ae.Data["errors"])
			ce.Warnings = issues(ae.Data["warnings"])
		}
		return "", "", ce
	}
	if err != nil {
		return "", "", err
	}
	if out.ConfigurationID == "" || out.FleetID == "" {
		return "", "", errors.New("the server's configuration answer has no configuration or fleet id")
	}
	return out.ConfigurationID, out.FleetID, nil
}

func issues(v any) []ComposeIssue {
	list, _ := v.([]any)
	var out []ComposeIssue
	for _, it := range list {
		switch x := it.(type) {
		case map[string]any:
			p, _ := x["path"].(string)
			m, _ := x["message"].(string)
			out = append(out, ComposeIssue{Path: p, Message: m})
		case string:
			out = append(out, ComposeIssue{Message: x})
		}
	}
	return out
}

// BuildPollEvery is how often WaitBuild polls (contract: 5 s).
var BuildPollEvery = 5 * time.Second

// WaitBuild polls until the build is ready (with a download) or ends
// badly. onStatus sees every status change. Transient failures are retried
// for about two minutes.
func (s *Session) WaitBuild(ctx context.Context, onStatus func(*BuildStatus)) (*BuildStatus, error) {
	last, failures := "", 0
	for {
		b, err := s.Build(ctx)
		switch {
		case err == nil:
			failures = 0
			if b.Status != last {
				last = b.Status
				if onStatus != nil {
					onStatus(b)
				}
			}
			switch b.Status {
			case BuildReady:
				if b.Download != nil && b.Download.URL != "" {
					return b, nil
				}
			case BuildFailed, BuildCancelled, BuildRevoked, BuildExpired:
				return b, fmt.Errorf("the installer build %s", b.Status)
			}
		case ctx.Err() != nil:
			return nil, ctx.Err()
		case errors.Is(err, ErrUnauthorized):
			return nil, err
		default:
			failures++
			if failures > 24 || !transient(err) {
				return nil, err
			}
		}
		t := time.NewTimer(BuildPollEvery)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil, ctx.Err()
		case <-t.C:
		}
	}
}

func transient(err error) bool {
	var ae *api.Error
	if !errors.As(err, &ae) {
		return true
	}
	return ae.Status >= 500 || ae.Status == http.StatusTooManyRequests
}
