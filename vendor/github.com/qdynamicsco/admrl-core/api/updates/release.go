package updates

import (
	"encoding/json"
	"fmt"

	"github.com/qdynamicsco/admrl-core/sigverify"
)

// ReleaseManifestSchema is the schema string of a signed release manifest.
const ReleaseManifestSchema = "admiral.system-manifest/v1"

const (
	// MaxSignedReleases bounds UpdateOperation.Releases.
	MaxSignedReleases = 8
	// MaxSignedReleaseSize bounds SignedRelease.Manifest in bytes.
	MaxSignedReleaseSize = 1 << 20
	// MaxSignedReleaseSigs bounds SignedRelease.Signatures.
	MaxSignedReleaseSigs = 16
	// MaxSignedReleaseSigBytes bounds SigBytes() of one release.
	MaxSignedReleaseSigBytes = 64 << 10
)

// SignedRelease is one build-server-signed release manifest, exactly as
// published (admiral.system-manifest/v1 JSON). Signature is Ed25519 over
// Manifest by KeyID, kept for agents that predate Signatures. Signatures is
// the algorithm-tagged list over Manifest (sigverify). LogProof is the
// release log inclusion proof, opaque here.
type SignedRelease struct {
	Manifest   []byte          `json:"manifest" cbor:"1,keyasint"`
	Signature  []byte          `json:"signature" cbor:"2,keyasint"`
	KeyID      string          `json:"key_id" cbor:"3,keyasint"`
	Signatures []sigverify.Sig `json:"signatures,omitempty" cbor:"4,keyasint,omitempty"`
	LogProof   []byte          `json:"log_proof,omitempty" cbor:"5,keyasint,omitempty"`
}

// SigBytes is the size budget MaxSignedReleaseSigBytes applies to: the bytes
// of every entry of Signatures plus LogProof.
func (r *SignedRelease) SigBytes() int {
	n := len(r.LogProof)
	for _, s := range r.Signatures {
		n += len(s.Sig)
	}
	return n
}

func cloneSigs(s []sigverify.Sig) []sigverify.Sig {
	if s == nil {
		return nil
	}
	c := make([]sigverify.Sig, len(s))
	for i, x := range s {
		c[i] = sigverify.Sig{Alg: x.Alg, KeyID: x.KeyID, Sig: append([]byte(nil), x.Sig...)}
	}
	return c
}

// ReleaseManifestView is the part of a signed release manifest a device
// checks content against. Unknown fields are ignored: the manifest grows.
type ReleaseManifestView struct {
	Schema       string `json:"schema"`
	Component    string `json:"component"`
	Target       string `json:"target,omitempty"`
	Architecture string `json:"architecture"`
	Version      string `json:"version"`
	// Sequence orders releases of one train; 0 when absent.
	Sequence uint64 `json:"sequence"`
	Files    []struct {
		Path   string `json:"path"`
		SHA256 string `json:"sha256"`
	} `json:"files"`
}

// ParseReleaseManifest decodes manifest bytes whose signature the caller has
// already verified, and refuses an oversized manifest or an unknown schema.
func ParseReleaseManifest(manifest []byte) (*ReleaseManifestView, error) {
	if len(manifest) > MaxSignedReleaseSize {
		return nil, fmt.Errorf("release manifest too large")
	}
	var m ReleaseManifestView
	if err := json.Unmarshal(manifest, &m); err != nil {
		return nil, fmt.Errorf("release manifest: %w", err)
	}
	if m.Schema != ReleaseManifestSchema {
		return nil, fmt.Errorf("release manifest: unknown schema %q", m.Schema)
	}
	return &m, nil
}

// Covers reports whether the manifest lists the content. component is the
// manifest's component name. With a path (a slot file) the manifest must list
// that path with that sha256; version is not compared, because a composed
// slot carries a version of its own. With path "" (a single-artifact
// operation such as the agent binary) the manifest must be of that version
// and list the sha256 under any path. An empty sha256 is never covered.
func (m *ReleaseManifestView) Covers(component, version, path, sha256 string) bool {
	if m == nil || sha256 == "" || m.Component != component {
		return false
	}
	if path == "" && m.Version != version {
		return false
	}
	for _, f := range m.Files {
		if f.SHA256 == sha256 && (path == "" || f.Path == path) {
			return true
		}
	}
	return false
}
