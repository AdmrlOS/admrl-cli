package build

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/qdynamicsco/admrl-core/api/mediaindex"
	"github.com/qdynamicsco/admrl-core/sigverify"
)

// Release keys (PUBLIC Ed25519 keys) that sign the slot (system) and agent
// (initram) manifests the media index returns. They are the backend's
// RELEASE_SIGNING_KEYS per environment and the agent's board trust
// (admiral-init internal/pkg/truststore). A key rotation needs a CLI
// release. The production list must match production RELEASE_SIGNING_KEYS.
var (
	// ProductionKeys: gh-prod-v1 (admiral-init truststore/board_keys.json).
	ProductionKeys = mustKeys(map[string]string{
		"gh-prod-v1": "6xLjPmxojKIl98JmtvFMmUWNz6jQtY_X7stLRYuQOAM",
	})
	// StagingKeys: admiral-k8s-config staging RELEASE_SIGNING_KEYS and the
	// Ed25519 keys of RELEASE_TRUST_KEYS.
	StagingKeys = mustKeys(map[string]string{
		"gh-staging-v1": "L/nf74ZVxAxQWfikApRNQHCbZR5pAPziOP1hO0mv5eE=",
		// Ed25519 member of the staging triple signer.
		"gh-staging-v2":            "SIHmViNz+tE3RJWAKn38P4wxsjl+XehwQ7tgtNSFnfo=",
		"buildserv-staging-v1":     "D7wnRXB8m/phNuA76woBfiNg3+p+/kb3fenAk2VI1N4=",
		"buildserv-staging-bsp-v1": "tfxnvSoHaRbBKupY0qUECECvkWHt22+QjZflS0iqqDU=",
	})
)

// ProductionAPIHost is the API whose media carry no endpoint config and
// whose releases are signed with ProductionKeys.
const ProductionAPIHost = "api.admrl.co"

// StagingAPIHost and StagingPairURL: the staging API and its dashboard
// pairing page (k8s-config staging SHIPWRIGHT_DEVICE_PAIR_URL).
const (
	StagingAPIHost = "api-stg.admrl.co"
	StagingPairURL = "https://staging.admrl.co/devices/create"
)

// DecodeKey reads a 32-byte Ed25519 public key in standard or URL base64,
// padded or not.
func DecodeKey(s string) (ed25519.PublicKey, error) {
	s = strings.TrimRight(strings.TrimSpace(s), "=")
	s = strings.NewReplacer("+", "-", "/", "_").Replace(s)
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("not a base64 Ed25519 public key")
	}
	return ed25519.PublicKey(b), nil
}

func mustKeys(in map[string]string) map[string]ed25519.PublicKey {
	out := make(map[string]ed25519.PublicKey, len(in))
	for kid, s := range in {
		k, err := DecodeKey(s)
		if err != nil {
			panic("release key " + kid + ": " + err.Error())
		}
		out[kid] = k
	}
	return out
}

// IsProduction reports whether apiBase is the production API.
func IsProduction(apiBase string) bool {
	u, err := url.Parse(apiBase)
	return err == nil && strings.EqualFold(u.Hostname(), ProductionAPIHost)
}

// KeysFor returns the release keys for an API: production for the
// production API, the staging list for every other one.
func KeysFor(apiBase string) map[string]ed25519.PublicKey {
	if IsProduction(apiBase) {
		return ProductionKeys
	}
	return StagingKeys
}

// releaseManifest is the part of a signed release manifest
// (admiral.system-manifest/v1) the CLI checks.
type releaseManifest struct {
	Schema       string `json:"schema"`
	Component    string `json:"component"`
	Target       string `json:"target"`
	Architecture string `json:"architecture"`
	Version      string `json:"version"`
	Media        map[string]struct {
		SHA256 string `json:"sha256"`
		Size   int64  `json:"size"`
	} `json:"media"`
	Files []struct {
		Path   string `json:"path"`
		SHA256 string `json:"sha256"`
		Size   *int64 `json:"size"`
	} `json:"files"`
	BoardFile json.RawMessage `json:"board_file"`
}

const manifestSchema = "admiral.system-manifest/v1"

// TrustError is a media index answer that cannot be trusted.
type TrustError struct{ Msg string }

func (e *TrustError) Error() string { return "media index: " + e.Msg }

func untrusted(format string, a ...any) error { return &TrustError{Msg: fmt.Sprintf(format, a...)} }

// releaseSigs is the common rule of the signature formats contract: the
// tagged list, plus the legacy Ed25519 signature when the list holds none of
// the object's own key.
func releaseSigs(s mediaindex.Signed) []sigverify.Sig {
	for _, g := range s.Signatures {
		if g.Alg == sigverify.AlgEd25519 && g.KeyID == s.KeyID {
			return s.Signatures
		}
	}
	if len(s.Signature) == 0 {
		return s.Signatures
	}
	sigs := append([]sigverify.Sig(nil), s.Signatures...)
	return append(sigs, sigverify.Sig{Alg: sigverify.AlgEd25519, KeyID: s.KeyID, Sig: s.Signature})
}

// verifySigned checks s's signatures against keys (sigverify, purpose
// release) and returns the manifest. The manifest's own key must be among
// the signers that verify.
func verifySigned(what string, s mediaindex.Signed, keys map[string]ed25519.PublicKey) (*releaseManifest, error) {
	if _, ok := keys[s.KeyID]; !ok {
		return nil, untrusted("the %s release is signed with key %q, which this admrl does not trust", what, s.KeyID)
	}
	trust := make([]sigverify.Entry, 0, len(keys))
	for kid, k := range keys {
		trust = append(trust, sigverify.Entry{KeyID: kid, Pub: sigverify.Base64URL(k)})
	}
	res, err := sigverify.Verify(trust, nil, sigverify.PurposeRelease, s.Manifest, releaseSigs(s))
	if err != nil || !slices.ContainsFunc(res.Signers, func(g sigverify.Signer) bool { return g.KeyID == s.KeyID }) {
		return nil, untrusted("the %s release manifest signature does not verify (key %s)", what, s.KeyID)
	}
	var m releaseManifest
	dec := json.NewDecoder(bytes.NewReader(s.Manifest))
	if err := dec.Decode(&m); err != nil {
		return nil, untrusted("the %s release manifest is not readable", what)
	}
	if m.Schema != manifestSchema {
		return nil, untrusted("the %s release manifest has schema %q", what, m.Schema)
	}
	return &m, nil
}

// VerifyIndex checks a media index answer for board and format: its shape,
// both release signatures against keys, and that the media and agent it
// offers are the ones the signed manifests name (sha256 and size). Only a
// verified index may be downloaded.
func VerifyIndex(x *mediaindex.Index, board, format string, keys map[string]ed25519.PublicKey, now time.Time) error {
	if err := x.Validate(); err != nil {
		return untrusted("%s", strings.TrimPrefix(err.Error(), "media index: "))
	}
	if x.Board != board || x.Format != format {
		return untrusted("asked for %s %s, got %s %s", board, format, x.Board, x.Format)
	}
	if x.BoardRequired && len(x.BoardArtifact) == 0 {
		return untrusted("board %s needs a board image; standalone builds cannot include one yet", board)
	}
	sys, err := verifySigned("system", x.System, keys)
	if err != nil {
		return err
	}
	switch {
	case sys.Component != "system":
		return untrusted("the system manifest is for component %q", sys.Component)
	case sys.Architecture != x.Architecture:
		return untrusted("the system release is for %s, the index says %s", sys.Architecture, x.Architecture)
	case sys.Version != x.SystemVersion:
		return untrusted("the system release is version %s, the index says %s", sys.Version, x.SystemVersion)
	case sys.Target != "" && sys.Target != x.Target:
		return untrusted("the system release is for target %s, the index says %s", sys.Target, x.Target)
	case len(sys.BoardFile) > 0 && string(sys.BoardFile) != "null" && len(x.BoardArtifact) == 0:
		return untrusted("the system release needs a board image")
	}
	m, ok := sys.Media[format]
	if !ok {
		return untrusted("the signed system release has no %s media", format)
	}
	if !strings.EqualFold(m.SHA256, x.Media.SHA256) || m.Size != x.Media.Size {
		return untrusted("the %s media offered (sha256 %s, %d bytes) is not the signed one (sha256 %s, %d bytes)", format, x.Media.SHA256, x.Media.Size, m.SHA256, m.Size)
	}
	agent, err := verifySigned("agent", x.AgentRelease, keys)
	if err != nil {
		return err
	}
	switch {
	case agent.Component != "initram":
		return untrusted("the agent manifest is for component %q", agent.Component)
	case agent.Architecture != x.Architecture:
		return untrusted("the agent release is for %s, the media for %s", agent.Architecture, x.Architecture)
	case agent.Version != x.AgentVersion:
		return untrusted("the agent release is version %s, the index says %s", agent.Version, x.AgentVersion)
	}
	found := false
	for _, f := range agent.Files {
		if f.Path != "admrl" {
			continue
		}
		found = true
		if !strings.EqualFold(f.SHA256, x.Agent.SHA256) || f.Size == nil || *f.Size != x.Agent.Size {
			return untrusted("the agent offered (sha256 %s) is not the signed one (sha256 %s)", x.Agent.SHA256, f.SHA256)
		}
	}
	if !found {
		return untrusted("the signed agent release has no admrl binary")
	}
	if !x.Expires.IsZero() && now.After(x.Expires) {
		return untrusted("the download links expired at %s; run the command again", x.Expires.Format(time.RFC3339))
	}
	return nil
}
