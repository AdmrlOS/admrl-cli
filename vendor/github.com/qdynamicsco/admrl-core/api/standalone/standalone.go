// Package standalone is the contract between `admrl build` (the CLI) and
// the media assembler that runs in the tools container
// (`shipwright assemble`, admrl-core/media).
//
// The CLI writes BuildSpec as JSON to IN_DIR/build.json, puts the base
// media and the agent binary next to it, and runs:
//
//	docker run --rm -i --cap-drop ALL --read-only --security-opt no-new-privileges \
//	  --tmpfs /tmp:rw,exec,size=SIZE -v IN_DIR:/in:ro -v OUT_DIR:/out IMAGE \
//	  assemble --spec /in/build.json
//
// Registry credentials arrive on stdin as RegistryAuth JSON (one line,
// then EOF; an empty stdin means anonymous pulls). They are never written
// to disk. Progress goes to stderr as Progress JSON lines; the exit status
// is 0 on success, 2 for a bad spec, 1 otherwise, with one final
// Progress{Stage:"error"} line naming the failure.
package standalone

import (
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/qdynamicsco/admrl-core/api/desired"
	"github.com/qdynamicsco/admrl-core/api/localmode"
)

// SpecVersion is BuildSpec.Version.
const SpecVersion = 1

// BuildSpec is IN_DIR/build.json.
type BuildSpec struct {
	Version int `json:"version"`

	Board        string `json:"board"`
	Target       string `json:"target"`       // release target of the base media
	Architecture string `json:"architecture"` // amd64 | arm64: the platform images are pulled for
	Format       string `json:"format"`       // iso | img

	// BaseMedia and Agent are file names inside /in, verified by sha256
	// before use.
	BaseMedia File `json:"base_media"`
	Agent     File `json:"agent"`
	// AgentVersion is informational (the assembler does not check it
	// against an environment: standalone media is never environment bound).
	AgentVersion string `json:"agent_version"`

	// Seed is written to preload/seed.json. Archives is filled by the
	// assembler (one docker-save archive per distinct image digest); the
	// CLI leaves it empty.
	Seed desired.Seed `json:"seed"`

	// InstallPolicy is install-policy.json (provisioning.InstallPolicy
	// shape, version 1, empty fleet id). Required.
	InstallPolicy map[string]any `json:"install_policy"`

	// Endpoints, when set, are written as config.json on DATA / ISO assets
	// (dev and staging only; production media carries none).
	Endpoints *Endpoints `json:"endpoints,omitempty"`

	// LocalRoot, when set, is written as localmode.RootFileName next to
	// seed.json (local mode, Addendum C/D). Standalone builds always set it
	// unless admiral.yaml says lan: false.
	LocalRoot *localmode.Root `json:"local_root,omitempty"`

	// Board, when set, is the signed board artifact the IMG carries: the
	// assembler writes board.dtb (and board.dtb.sig) into both boot slots
	// and board.json on DATA, exactly as a dashboard build does. Files are
	// in /in, verified by sha256. Never set for an ISO.
	BoardFiles *BoardFiles `json:"board_files,omitempty"`

	// Output is the file name to write in /out.
	Output string `json:"output"`
}

// BoardFiles is the board of an IMG build: updates.BoardArtifact JSON plus
// its DTB and boot signature as files in /in.
type BoardFiles struct {
	Artifact      json.RawMessage `json:"artifact" swaggertype:"object"`
	DTB           File            `json:"dtb"`
	BootSignature *File           `json:"boot_signature,omitempty"`
}

// File names a file in /in and its expected sha256 (lower hex).
type File struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
}

// Endpoints is the device API (…/v1/device-auth/v2) and dashboard pair URL.
type Endpoints struct {
	API  string `json:"api"`
	Pair string `json:"pair"`
}

// RegistryAuth is stdin: credentials per registry host as `docker login`
// stores them (after the CLI resolved credential helpers).
type RegistryAuth struct {
	Auths map[string]AuthEntry `json:"auths"`
}

// AuthEntry is one registry's credentials.
type AuthEntry struct {
	Username      string `json:"username,omitempty"`
	Password      string `json:"password,omitempty"`
	IdentityToken string `json:"identitytoken,omitempty"`
	RegistryToken string `json:"registrytoken,omitempty"`
}

// Progress is one stderr line of the assembler.
type Progress struct {
	Stage   string `json:"stage"` // verify | pull | assemble | write | done | error
	Message string `json:"message,omitempty"`
	Percent int    `json:"percent,omitempty"` // 0-100 within the stage, when known
	Code    string `json:"code,omitempty"`    // on error: spec | pull | media | assemble | output
	Output  string `json:"output,omitempty"`  // on done: the file name in /out
}

var (
	sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)
	fileName  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,200}$`)
)

func (f File) valid() bool {
	return fileName.MatchString(f.Name) && sha256Hex.MatchString(f.SHA256) && path.Base(f.Name) == f.Name
}

// Validate checks a BuildSpec.
func (s *BuildSpec) Validate() error {
	if s == nil {
		return errors.New("build spec: empty")
	}
	if s.Version != SpecVersion {
		return fmt.Errorf("build spec: version %d (want %d)", s.Version, SpecVersion)
	}
	if s.Format != "iso" && s.Format != "img" {
		return fmt.Errorf("build spec: format %q", s.Format)
	}
	if s.Architecture != "amd64" && s.Architecture != "arm64" {
		return fmt.Errorf("build spec: architecture %q", s.Architecture)
	}
	if s.Board == "" || s.Target == "" {
		return errors.New("build spec: board and target are required")
	}
	if !s.BaseMedia.valid() || !s.Agent.valid() {
		return errors.New("build spec: base_media and agent need a plain file name and a sha256")
	}
	if !fileName.MatchString(s.Output) || strings.HasPrefix(s.Output, ".") {
		return fmt.Errorf("build spec: output %q", s.Output)
	}
	if len(s.InstallPolicy) == 0 {
		return errors.New("build spec: install_policy is required")
	}
	if s.LocalRoot != nil {
		if err := s.LocalRoot.Validate(); err != nil {
			return fmt.Errorf("build spec: %w", err)
		}
	}
	if b := s.BoardFiles; b != nil {
		if s.Format != "img" {
			return errors.New("build spec: board files need format img")
		}
		if len(b.Artifact) == 0 || !b.DTB.valid() || (b.BootSignature != nil && !b.BootSignature.valid()) {
			return errors.New("build spec: board needs an artifact, a dtb file and a valid boot signature file")
		}
	}
	if len(s.Seed.Archives) != 0 {
		return errors.New("build spec: seed.archives is filled by the assembler")
	}
	return s.Seed.Validate()
}
