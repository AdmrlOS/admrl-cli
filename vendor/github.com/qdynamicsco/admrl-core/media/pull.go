package media

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/crane"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/uuid"
	"github.com/qdynamicsco/admrl-core/api/desired"
	"github.com/qdynamicsco/admrl-core/api/standalone"
)

// Registry resolves and fetches images for one platform. Crane is the
// production implementation; tests swap in an in-memory one.
type Registry interface {
	// Digest returns the manifest digest (sha256:<hex>) of ref for linux/arch.
	Digest(ctx context.Context, ref, arch string, auth authn.Authenticator) (string, error)
	// Image fetches ref (repo@digest) for linux/arch.
	Image(ctx context.Context, ref, arch string, auth authn.Authenticator) (v1.Image, error)
}

// Crane is the registry client used in production (go-containerregistry).
// A nil authenticator means crane's default keychain (no docker config or
// credential helper exists in the Shipwright image, so: anonymous).
type Crane struct{}

func craneOptions(ctx context.Context, arch string, auth authn.Authenticator) []crane.Option {
	opts := []crane.Option{crane.WithContext(ctx), crane.WithPlatform(&v1.Platform{OS: "linux", Architecture: arch})}
	if auth != nil {
		opts = append(opts, crane.WithAuth(auth))
	}
	return opts
}

// Digest implements Registry.
func (Crane) Digest(ctx context.Context, ref, arch string, auth authn.Authenticator) (string, error) {
	return crane.Digest(ref, craneOptions(ctx, arch, auth)...)
}

// Image implements Registry.
func (Crane) Image(ctx context.Context, ref, arch string, auth authn.Authenticator) (v1.Image, error) {
	return crane.Pull(ref, craneOptions(ctx, arch, auth)...)
}

// ArchiveName is the preload archive file name of an image: the reference
// with / and : replaced by _, the architecture and the digest
// (<name>-<arch>-sha256-<hex>.tar). The agent and the installer rely on it.
func ArchiveName(ref, arch, digest string) string {
	safeName := strings.ReplaceAll(strings.ReplaceAll(ref, "/", "_"), ":", "_")
	return fmt.Sprintf("%s-%s-%s.tar", safeName, arch, strings.Replace(digest, ":", "-", 1))
}

// saveTag is the tag written into the archive's manifest (RepoTags): the
// reference without its digest, :latest when it names no tag. crane.Save
// would write ":i-was-a-digest" for a digest reference.
func saveTag(ref string) string {
	tag := strings.Split(ref, "@")[0]
	if !strings.Contains(tag, ":") {
		tag += ":latest"
	}
	return tag
}

// PullRequest is one cloud workload image pull.
type PullRequest struct {
	Ref      string
	Auth     authn.Authenticator // nil: anonymous (cloudauth.For resolves a cloud credential)
	Arch     string              // default amd64
	CacheDir string
	Registry Registry // nil: Crane
	// Cached runs on a reused or freshly written archive (cache bookkeeping).
	Cached func(path string) error
	Logf   func(format string, args ...any)
}

// PullTar pulls an image by its resolved digest into
// CacheDir/ArchiveName(ref, arch, digest) as a docker-save archive and
// returns the path; an archive already present for that digest is reused.
func PullTar(ctx context.Context, r PullRequest) (string, error) {
	arch := r.Arch
	if arch == "" {
		arch = "amd64"
	}
	reg := r.Registry
	if reg == nil {
		reg = Crane{}
	}
	if r.Logf != nil {
		r.Logf("Downloading preload image via crane: %s for %s...", r.Ref, arch)
	}
	ref, err := name.ParseReference(r.Ref)
	if err != nil {
		return "", fmt.Errorf("invalid image ref: %w", err)
	}
	auth := r.Auth
	// The true network digest names the archive (the device keys on it).
	digest, err := reg.Digest(ctx, r.Ref, arch, auth)
	if err != nil {
		return "", fmt.Errorf("failed to resolve network digest: %w", err)
	}
	outPath := filepath.Join(r.CacheDir, ArchiveName(r.Ref, arch, digest))
	if _, err := os.Stat(outPath); err == nil {
		if r.Cached != nil {
			if err := r.Cached(outPath); err != nil {
				return "", err
			}
		}
		return outPath, nil
	}
	if err := saveImage(ctx, reg, ref.Context().Digest(digest).Name(), arch, auth, []string{saveTag(r.Ref)}, outPath); err != nil {
		return "", err
	}
	if r.Cached != nil {
		if err := r.Cached(outPath); err != nil {
			return "", err
		}
	}
	return outPath, nil
}

// saveImage fetches ref and writes it to outPath via a unique temp file
// (concurrent pulls of the same image never corrupt each other).
func saveImage(ctx context.Context, reg Registry, ref, arch string, auth authn.Authenticator, tags []string, outPath string) error {
	img, err := reg.Image(ctx, ref, arch, auth)
	if err != nil {
		return err
	}
	tmpPath := fmt.Sprintf("%s.%s.tmp", outPath, uuid.New().String()[:8])
	defer os.Remove(tmpPath)
	m := map[string]v1.Image{}
	for _, t := range tags {
		m[t] = img
	}
	if err := crane.MultiSave(m, tmpPath); err != nil {
		return err
	}
	return os.Rename(tmpPath, outPath)
}

// SeedPull pulls the images of a standalone seed.
type SeedPull struct {
	// Images are the set's references (desired.ImagesOf), in service order.
	Images []string
	Arch   string // amd64 | arm64
	// Dir receives one archive per distinct digest.
	Dir string
	// Auth returns the authenticator for a registry host (as
	// name.Registry.RegistryStr reports it); nil means anonymous.
	Auth     func(registry string) authn.Authenticator
	Registry Registry // nil: Crane
	// Progress, when set, is called after each archive is written.
	Progress func(done, total int, ref string)
}

// PullSeed resolves every image for p.Arch, fetches each DISTINCT digest
// once and writes it to p.Dir as ArchiveName(first ref, arch, digest). It
// returns the seed archive entries (refs in set order) and the archive paths
// in the same order.
func PullSeed(ctx context.Context, p SeedPull) ([]desired.SeedArchive, []string, error) {
	if p.Arch != "amd64" && p.Arch != "arm64" {
		return nil, nil, fmt.Errorf("seed images: architecture %q", p.Arch)
	}
	reg := p.Registry
	if reg == nil {
		reg = Crane{}
	}
	type group struct {
		first name.Reference
		auth  authn.Authenticator
		refs  []string
	}
	var order []string
	groups := map[string]*group{}
	seen := map[string]bool{}
	for _, raw := range p.Images {
		if raw == "" || seen[raw] {
			continue
		}
		seen[raw] = true
		ref, err := name.ParseReference(raw)
		if err != nil {
			return nil, nil, fmt.Errorf("image %q: %w", raw, err)
		}
		var auth authn.Authenticator = authn.Anonymous
		if p.Auth != nil {
			if a := p.Auth(ref.Context().RegistryStr()); a != nil {
				auth = a
			}
		}
		digest, err := reg.Digest(ctx, raw, p.Arch, auth)
		if err != nil {
			return nil, nil, fmt.Errorf("image %s: resolve digest for linux/%s: %w", raw, p.Arch, err)
		}
		if !sha256Digest.MatchString(digest) {
			return nil, nil, fmt.Errorf("image %s: unexpected digest %q", raw, digest)
		}
		g := groups[digest]
		if g == nil {
			g = &group{first: ref, auth: auth}
			groups[digest] = g
			order = append(order, digest)
		}
		g.refs = append(g.refs, raw)
	}
	if len(order) == 0 {
		return nil, nil, fmt.Errorf("seed names no image")
	}
	var archives []desired.SeedArchive
	var paths []string
	for i, digest := range order {
		g := groups[digest]
		file := ArchiveName(g.refs[0], p.Arch, digest)
		out := filepath.Join(p.Dir, file)
		var tags []string
		for _, r := range g.refs {
			tags = append(tags, saveTag(r))
		}
		if err := saveImage(ctx, reg, g.first.Context().Digest(digest).Name(), p.Arch, g.auth, tags, out); err != nil {
			return nil, nil, fmt.Errorf("image %s: %w", g.refs[0], err)
		}
		archives = append(archives, desired.SeedArchive{File: file, Digest: digest, Refs: g.refs})
		paths = append(paths, out)
		if p.Progress != nil {
			p.Progress(i+1, len(order), g.refs[0])
		}
	}
	return archives, paths, nil
}

var sha256Digest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// RegistryKeychain maps standalone RegistryAuth (docker config "auths",
// keyed by host or URL) to a per-host authenticator lookup. Docker Hub
// spellings (docker.io, index.docker.io, registry-1.docker.io,
// https://index.docker.io/v1/) are one host. Unknown hosts get nil
// (anonymous).
func RegistryKeychain(ra standalone.RegistryAuth) func(registry string) authn.Authenticator {
	byHost := map[string]authn.AuthConfig{}
	for key, e := range ra.Auths {
		if e.Username == "" && e.Password == "" && e.IdentityToken == "" && e.RegistryToken == "" {
			continue
		}
		byHost[normalizeRegistry(key)] = authn.AuthConfig{Username: e.Username, Password: e.Password, IdentityToken: e.IdentityToken, RegistryToken: e.RegistryToken}
	}
	return func(registry string) authn.Authenticator {
		if c, ok := byHost[normalizeRegistry(registry)]; ok {
			return authn.FromConfig(c)
		}
		return nil
	}
}

func normalizeRegistry(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimPrefix(strings.TrimPrefix(s, "https://"), "http://")
	if i := strings.IndexByte(s, '/'); i >= 0 {
		s = s[:i]
	}
	switch s {
	case "docker.io", "index.docker.io", "registry-1.docker.io", "registry.hub.docker.com":
		return name.DefaultRegistry
	}
	return s
}
