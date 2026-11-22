package desired

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/qdynamicsco/admrl-core/api/container"
	"github.com/qdynamicsco/admrl-core/api/network"
)

// Seed: the desired state baked into standalone media (`admrl build`,
// spec standalone-build.md section 4). It is a Bundle with Source
// SourceSeed carrying the services section and optionally system.policy,
// plus a network configuration applied as a local override.
// The agent primes its reconciler with it on the first boot that has no
// stored desired state; a backend bundle later merges over it section by
// section, so an unclaimed device (no fleet, no workload section from the
// backend) keeps running the seeded set.

// SourceSeed is Bundle.Source for a bundle read from standalone media.
const SourceSeed = "seed"

// SeedFileName is the seed's file name in the preload directory of the
// media (MAIN /preload on an IMG, /assets/preload on an ISO), next to the
// image archives.
const SeedFileName = "seed.json"

// MaxSeedBytes caps seed.json: the set's config files (1 MiB) plus the rest.
const MaxSeedBytes = 2 << 20

// ErrSeed wraps every seed validation failure.
var ErrSeed = errors.New("invalid seed")

// SeedArchive names one image archive on the media and the image
// references (as the set names them) it satisfies.
type SeedArchive struct {
	// File is the archive's base name in the preload directory
	// (<name>-<arch>-sha256-<hex>.tar).
	File string `json:"file"`
	// Digest is the image manifest digest (sha256:<hex>).
	Digest string `json:"digest"`
	// Refs are the image references of the set that resolve to Digest.
	Refs []string `json:"refs"`
}

// Seed is the JSON document in SeedFileName.
type Seed struct {
	// Version is the seed format version (1).
	Version int `json:"version"`
	// Bundle is the desired state: Source must be SourceSeed; only Services
	// and System.Policy may be set.
	Bundle Bundle `json:"bundle"`
	// Archives maps the set's images to the archives on the media.
	Archives []SeedArchive `json:"archives,omitempty"`
	// Compose is the resolved compose file the set was built from (local
	// includes, env and file binds already inlined). The agent keeps it so
	// a claim can adopt the running set as a cloud configuration through
	// the normal compose import (container.RequestSeedCompose).
	Compose string `json:"compose"`
	// Network is the media's network configuration (admiral.yaml network).
	// The agent installs it as a local override with source "seed", so it
	// survives every backend bundle (an unclaimed or fleet-less device gets
	// an empty network section) and the operator can adopt or discard it
	// after a claim like any local edit.
	Network *network.NetworkConfiguration `json:"network,omitempty"`
	// Build describes what produced the media (informational).
	Build *SeedBuild `json:"build,omitempty"`
}

// SeedBuild is informational provenance of the media.
type SeedBuild struct {
	Tool        string `json:"tool,omitempty"`        // "admrl build"
	ToolVersion string `json:"toolVersion,omitempty"` // CLI version
	Board       string `json:"board,omitempty"`
	ComposeName string `json:"composeName,omitempty"`
}

// SeedVersion is the current Seed.Version.
const SeedVersion = 1

// Validate checks the seed's shape. It does not validate the service set
// beyond requiring one (the agent runs ServiceSet.Validate itself).
func (s *Seed) Validate() error {
	if s == nil {
		return fmt.Errorf("%w: empty", ErrSeed)
	}
	if strings.TrimSpace(s.Compose) == "" {
		return fmt.Errorf("%w: compose is required", ErrSeed)
	}
	if s.Version != SeedVersion {
		return fmt.Errorf("%w: version %d (want %d)", ErrSeed, s.Version, SeedVersion)
	}
	b := &s.Bundle
	if b.Source != SourceSeed {
		return fmt.Errorf("%w: bundle.source %q (want %q)", ErrSeed, b.Source, SourceSeed)
	}
	if b.Services == nil || len(b.Services.Services) == 0 {
		return fmt.Errorf("%w: bundle.services is required", ErrSeed)
	}
	if b.Network != nil {
		// The seeded network is applied as a local override (source seed), not
		// as part of the base bundle: see Seed.Network.
		return fmt.Errorf("%w: bundle.network must be empty; use network", ErrSeed)
	}
	if b.Workload != nil || b.Identity != nil || b.Secrets != nil || len(b.SecretRefs) > 0 || b.Generation != 0 {
		return fmt.Errorf("%w: only services and system.policy may be set", ErrSeed)
	}
	if len(b.Services.SecretFiles) > 0 {
		return fmt.Errorf("%w: secret files are not allowed", ErrSeed)
	}
	if sys := b.System; sys != nil {
		rest := *sys
		rest.Policy = nil
		if rest != (SystemSpec{}) {
			return fmt.Errorf("%w: system may only carry policy", ErrSeed)
		}
	}
	seen := map[string]bool{}
	for i, a := range s.Archives {
		if a.File == "" || strings.ContainsAny(a.File, "/\\") || a.File == "." || a.File == ".." ||
			!(strings.HasSuffix(a.File, ".tar") || strings.HasSuffix(a.File, ".tar.gz")) {
			return fmt.Errorf("%w: archives[%d].file %q", ErrSeed, i, a.File)
		}
		if !strings.HasPrefix(a.Digest, "sha256:") || len(a.Digest) != len("sha256:")+64 {
			return fmt.Errorf("%w: archives[%d].digest %q", ErrSeed, i, a.Digest)
		}
		if len(a.Refs) == 0 || seen[a.File] {
			return fmt.Errorf("%w: archives[%d] has no refs or repeats a file", ErrSeed, i)
		}
		seen[a.File] = true
	}
	return nil
}

// ParseSeed decodes and validates a seed document.
func ParseSeed(data []byte) (*Seed, error) {
	if len(data) > MaxSeedBytes {
		return nil, fmt.Errorf("%w: %d bytes (max %d)", ErrSeed, len(data), MaxSeedBytes)
	}
	var s Seed
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSeed, err)
	}
	if err := s.Validate(); err != nil {
		return nil, err
	}
	return &s, nil
}

// ImagesOf lists the distinct image references of a set, in service order.
func ImagesOf(set *container.ServiceSet) []string {
	if set == nil {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, svc := range set.Services {
		if svc.Image != "" && !seen[svc.Image] {
			seen[svc.Image] = true
			out = append(out, svc.Image)
		}
	}
	return out
}
