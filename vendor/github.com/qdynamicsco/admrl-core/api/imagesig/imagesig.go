// Package imagesig verifies container image signatures (cosign keyed and
// Notation / Notary v2) against a container.SignaturePolicy.
//
// It is dependency-free (standard library only) and talks to the registry
// through the small Registry interface, so the device (go-containerregistry
// over the image tunnel) and the backend can share one implementation.
//
// Signatures are always checked against a manifest DIGEST, never a tag, so a
// tag swapped after signing cannot pass.
package imagesig

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/qdynamicsco/admrl-core/api/container"
)

const (
	FormatCosign   = "cosign"
	FormatNotation = "notation"

	maxBlobBytes = 1 << 20 // signature payloads and envelopes are tiny
)

var (
	// ErrNoSignature means no signature artifact was found for the image.
	ErrNoSignature = errors.New("no signature found for image")
	// ErrUntrusted means signatures exist but none chains to a trusted root.
	ErrUntrusted = errors.New("signature not trusted by policy")
	// ErrPolicy means the policy itself is unusable (bad key, no roots).
	ErrPolicy = errors.New("invalid signature policy")
)

// Descriptor is an OCI content descriptor.
type Descriptor struct {
	MediaType    string            `json:"mediaType"`
	Digest       string            `json:"digest"`
	Size         int64             `json:"size"`
	ArtifactType string            `json:"artifactType,omitempty"`
	Annotations  map[string]string `json:"annotations,omitempty"`
}

// Manifest is a fetched manifest with its digest.
type Manifest struct {
	Body      []byte
	MediaType string
	Digest    string
}

// Registry is the read-only registry surface the verifier needs.
type Registry interface {
	// Manifest fetches the manifest at ref (tag or digest) of repo.
	// A missing manifest must return an error satisfying errors.Is(err, ErrNotFound).
	Manifest(ctx context.Context, repo, ref string) (*Manifest, error)
	// Blob fetches a blob, failing if it is larger than max bytes.
	Blob(ctx context.Context, repo, digest string, max int64) ([]byte, error)
	// Referrers lists artifacts whose subject is digest (OCI referrers API,
	// falling back to the referrers tag schema). artifactType may be used
	// as a server-side filter; the verifier re-checks it either way.
	Referrers(ctx context.Context, repo, digest, artifactType string) ([]Descriptor, error)
}

// ErrNotFound is returned by Registry implementations for 404s.
var ErrNotFound = errors.New("not found")

// Result describes a successful verification.
type Result struct {
	Format string
	Signer string
	Digest string
}

// Verify checks that at least one of digests (e.g. the index digest and the
// platform manifest digest) carries a signature trusted by pol. A nil or
// non-Required policy always succeeds with a nil Result.
//
// now is injected for testability; callers pass time.Now().
func Verify(ctx context.Context, reg Registry, repo string, digests []string, pol *container.SignaturePolicy, now time.Time) (*Result, error) {
	if pol == nil || !pol.Required {
		return nil, nil
	}
	if err := ValidatePolicy(pol); err != nil {
		return nil, err
	}
	if len(digests) == 0 {
		return nil, fmt.Errorf("verify: no digest to check")
	}

	var errs []error
	sawSig := false
	for _, d := range digests {
		if !validDigest(d) {
			errs = append(errs, fmt.Errorf("invalid digest %q", d))
			continue
		}
		if len(pol.CosignKeys) > 0 {
			res, err := verifyCosign(ctx, reg, repo, d, pol.CosignKeys)
			if err == nil {
				return res, nil
			}
			if !errors.Is(err, ErrNoSignature) {
				sawSig = true
			}
			errs = append(errs, fmt.Errorf("cosign %s: %w", short(d), err))
		}
		if pol.Notation != nil {
			res, err := verifyNotation(ctx, reg, repo, d, pol.Notation, now)
			if err == nil {
				return res, nil
			}
			if !errors.Is(err, ErrNoSignature) {
				sawSig = true
			}
			errs = append(errs, fmt.Errorf("notation %s: %w", short(d), err))
		}
	}
	base := ErrNoSignature
	if sawSig {
		base = ErrUntrusted
	}
	return nil, fmt.Errorf("%w: %w", base, errors.Join(errs...))
}

func validDigest(d string) bool {
	algo, hex, ok := strings.Cut(d, ":")
	if !ok || algo != "sha256" || len(hex) != 64 {
		return false
	}
	for _, c := range hex {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func short(d string) string {
	if len(d) > 19 {
		return d[:19]
	}
	return d
}
