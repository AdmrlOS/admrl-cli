// Package mediaindex is the public media index: what `admrl build` asks
// the backend for to build standalone media without signing in.
//
// Route (backend, no auth, rate limited per client IP):
//
//	GET /v1/public/media?board=<board id>&format=<iso|img>
//	200 Index (JSON, not enveloped)
//	400 {"error":"invalid_request","message":...}
//	404 {"error":"no_media","message":...}       no released media for board+format
//	429 {"error":"rate_limited","message":...}   with Retry-After
//
//	GET /v1/public/media/boards
//	200 Boards (JSON, not enveloped)
//
// The base media and agent URLs are presigned and short-lived (Expires).
// Trust does not come from the backend: the index carries the signed
// release manifests of the slot (system component) and the agent (initram
// component) exactly as the release pipeline published them, and the CLI
// verifies each with Ed25519 against release keys compiled into the CLI
// (the same keys the backend's RELEASE_SIGNING_KEYS and the agent's board
// trust use). The media sha256/size must then equal the signed manifest's
// media entry, and the agent sha256 its signed admrl file.
package mediaindex

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/qdynamicsco/admrl-core/sigverify"
)

// Paths of the public routes, relative to the API root (…/v1).
const (
	PathIndex  = "/public/media"
	PathBoards = "/public/media/boards"
)

// Error codes of the public routes ({"error": code, "message": text}).
const (
	ErrInvalidRequest = "invalid_request"
	ErrNoMedia        = "no_media"
	ErrRateLimited    = "rate_limited"
)

// Formats.
const (
	FormatISO = "iso"
	FormatIMG = "img"
)

// Signed is one release manifest as published: the exact bytes and their
// detached raw Ed25519 signature (no kid inside the signature).
type Signed struct {
	KeyID     string `json:"key_id"`
	Manifest  []byte `json:"manifest"`  // base64 in JSON
	Signature []byte `json:"signature"` // base64 in JSON, 64 bytes
	// Signatures is the algorithm-tagged list over Manifest (sigverify).
	Signatures []sigverify.Sig `json:"signatures,omitempty"`
}

// Artifact is a downloadable file.
type Artifact struct {
	URL    string `json:"url"` // presigned https, valid until Index.Expires
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// Index is the answer of PathIndex.
type Index struct {
	Board        string `json:"board"`        // the requested board id
	Target       string `json:"target"`       // release target the media is for (x86, nvidia-tegra234, ...)
	Architecture string `json:"architecture"` // amd64 | arm64
	Format       string `json:"format"`       // iso | img

	// System is the released slot: Version, media, and its signed manifest.
	SystemVersion string   `json:"system_version"`
	Media         Artifact `json:"media"`
	System        Signed   `json:"system"`

	// Agent is the initram (admiral-init) binary the media must carry, and
	// its signed manifest.
	AgentVersion string   `json:"agent_version"`
	Agent        Artifact `json:"agent"`
	AgentRelease Signed   `json:"agent_release"`

	// Features are the agent features (desired.Feature*) the agent version
	// implements; `admrl build` refuses a set that needs one not listed.
	Features []string `json:"features"`

	// Board artifacts (DTB etc.) for boards on a shared family image.
	// Absent for boards whose image needs none (x86). Standalone builds of
	// boards that need one are refused in v1 (BoardRequired).
	BoardRequired bool `json:"board_required,omitempty"`

	// Board is the signed board artifact (updates.BoardArtifact JSON) of an
	// Admiral board on a shared family image, for the release in System
	// (Addendum D2.2). Set for such boards; a build with board.dts fetches
	// its own build board's artifact instead (localmode.Revision).
	BoardArtifact json.RawMessage `json:"board_artifact,omitempty" swaggertype:"object"`
	// BoardSDK is the release-signed DT SDK of the release (family images
	// only), for `admrl board check` and build-board compiles: the same
	// tarball the board-compiler and board-signer run.
	BoardSDK *Artifact `json:"board_sdk,omitempty"`

	Expires time.Time `json:"expires"`
}

// Board is one row of PathBoards.
type Board struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Target       string   `json:"target"`
	Architecture string   `json:"architecture"`
	Formats      []string `json:"formats"` // formats with released media, default first
	// Standalone is false when `admrl build` cannot build it yet (board
	// artifacts required); Note says why.
	Standalone bool   `json:"standalone"`
	Note       string `json:"note,omitempty"`
}

// Boards is the answer of PathBoards.
type Boards struct {
	Boards []Board `json:"boards"`
}

var (
	boardIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	sha256Re  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// ValidBoardID reports whether s may be a board id query value.
func ValidBoardID(s string) bool { return boardIDRe.MatchString(s) }

// ValidFormat reports whether f is iso or img.
func ValidFormat(f string) bool { return f == FormatISO || f == FormatIMG }

// Validate checks an Index's shape (not its signatures).
func (x *Index) Validate() error {
	if x == nil {
		return errors.New("media index: empty")
	}
	if !ValidBoardID(x.Board) || x.Target == "" || !ValidFormat(x.Format) {
		return fmt.Errorf("media index: bad board, target or format")
	}
	if x.Architecture != "amd64" && x.Architecture != "arm64" {
		return fmt.Errorf("media index: architecture %q", x.Architecture)
	}
	for name, a := range map[string]Artifact{"media": x.Media, "agent": x.Agent} {
		if !strings.HasPrefix(a.URL, "https://") || !sha256Re.MatchString(a.SHA256) || a.Size <= 0 {
			return fmt.Errorf("media index: bad %s artifact", name)
		}
	}
	for name, s := range map[string]Signed{"system": x.System, "agent_release": x.AgentRelease} {
		if s.KeyID == "" || len(s.Manifest) == 0 || len(s.Signature) != 64 {
			return fmt.Errorf("media index: bad %s signature", name)
		}
	}
	if x.SystemVersion == "" || x.AgentVersion == "" {
		return errors.New("media index: missing version")
	}
	return nil
}
