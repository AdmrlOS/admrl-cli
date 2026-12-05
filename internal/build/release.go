package build

import (
	_ "embed"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/qdynamicsco/admrl-core/api/mediaindex"
	"github.com/qdynamicsco/admrl-core/api/updates"
	"github.com/qdynamicsco/admrl-core/sigverify"
	"github.com/qdynamicsco/admrl-core/sigverify/translog"
)

// The release trust of the agent (admiral-init internal/pkg/truststore
// board_keys.json and board_keys_staging.json, copied byte for byte; sha256
// pinned in release_test.go). A release approval is signed only for a
// release that verifies the way a device verifies it, so these are the
// agent's sets, not ProductionKeys/StagingKeys of the media index: a staging
// agent trusts staging plus production, a production agent production only,
// and neither trusts a custom-board signer (kid prefix board-custom-).
var (
	//go:embed agent_release_keys.json
	agentProductionKeys []byte
	//go:embed agent_release_keys_staging.json
	agentStagingKeys []byte
)

// Environments of AgentReleaseTrust.
const (
	EnvProduction = "production"
	EnvStaging    = "staging"
)

// AgentReleaseTrust is the release trust set a device on the API apiBase
// verifies releases with: production for the production API, staging plus
// production for the staging API. Any other API is refused: the CLI cannot
// tell which agent the devices behind it run.
func AgentReleaseTrust(apiBase string) (string, []sigverify.Entry, error) {
	u, err := url.Parse(apiBase)
	host := ""
	if err == nil {
		host = strings.ToLower(u.Hostname())
	}
	var env string
	var es []sigverify.Entry
	switch host {
	case ProductionAPIHost:
		env = EnvProduction
		es, err = agentEntries(agentProductionKeys)
	case StagingAPIHost:
		env = EnvStaging
		var prod []sigverify.Entry
		if es, err = agentEntries(agentStagingKeys); err == nil {
			if prod, err = agentEntries(agentProductionKeys); err == nil {
				es = union(es, prod)
			}
		}
	default:
		return "", nil, fmt.Errorf("the API %s is neither the production API (%s) nor the staging API (%s), so this admrl cannot tell which release keys its devices trust", host, ProductionAPIHost, StagingAPIHost)
	}
	if err != nil {
		return "", nil, fmt.Errorf("the compiled %s release keys do not parse: %w", env, err)
	}
	return env, es, nil
}

func agentEntries(b []byte) ([]sigverify.Entry, error) {
	es, err := sigverify.ParseEntries(b)
	if err != nil {
		return nil, err
	}
	out := es[:0]
	for _, e := range es {
		if !strings.HasPrefix(e.KeyID, "board-custom-") {
			out = append(out, e)
		}
	}
	return out, nil
}

// union appends the entries of add whose kid base does not hold (the first
// entry of a kid wins, as on the agent).
func union(base, add []sigverify.Entry) []sigverify.Entry {
	have := map[string]bool{}
	for _, e := range base {
		have[e.KeyID] = true
	}
	for _, e := range add {
		if !have[e.KeyID] {
			base = append(base, e)
		}
	}
	return base
}

// ReleaseCheck is a signed release statement that verified.
type ReleaseCheck struct {
	View    *updates.ReleaseManifestView
	Signers []sigverify.Signer
	// Log is the release log proof when the trust set holds a witness (it
	// was then required and verified); nil otherwise.
	Log *translog.Proof
}

// ErrRelease marks every refusal of VerifyRelease.
var ErrRelease = errors.New("release statement does not verify")

// VerifyRelease checks r in the order the agent's release gate does
// (admiral-init internal/updates/release.go checkReleases): the size caps,
// Admiral's signatures under purpose release against trust (the tagged list
// plus the legacy Ed25519 signature of key_id), the release log proof when
// trust holds a witness, then the manifest's schema. The agent installs a
// release that fails only the ratchet or the log proof in observe; here
// every failure is a refusal.
func VerifyRelease(trust []sigverify.Entry, r *updates.SignedRelease) (*ReleaseCheck, error) {
	fail := func(f string, a ...any) error { return fmt.Errorf("%w: %s", ErrRelease, fmt.Sprintf(f, a...)) }
	if len(r.Manifest) > updates.MaxSignedReleaseSize {
		return nil, fail("statement larger than %d bytes", updates.MaxSignedReleaseSize)
	}
	if len(r.Signatures) > updates.MaxSignedReleaseSigs || r.SigBytes() > updates.MaxSignedReleaseSigBytes {
		return nil, fail("%d signatures of %d bytes, at most %d of %d bytes", len(r.Signatures), r.SigBytes(),
			updates.MaxSignedReleaseSigs, updates.MaxSignedReleaseSigBytes)
	}
	if len(trust) == 0 {
		return nil, fail("no release keys")
	}
	res, err := sigverify.Verify(trust, nil, sigverify.PurposeRelease, r.Manifest,
		releaseSigs(mediaindex.Signed{KeyID: r.KeyID, Manifest: r.Manifest, Signature: r.Signature, Signatures: r.Signatures}))
	if err != nil {
		return nil, fail("Admiral's signatures (key %q) do not satisfy the release keys: %v", r.KeyID, err)
	}
	out := &ReleaseCheck{Signers: res.Signers}
	var witness []sigverify.Entry
	for _, e := range trust {
		if e.Role == sigverify.RoleWitness {
			witness = append(witness, e)
		}
	}
	if len(witness) > 0 {
		if len(r.LogProof) == 0 {
			return nil, fail("the release log proof is missing (the release keys hold a witness)")
		}
		p, err := translog.ParseProof(r.LogProof)
		if err == nil {
			err = translog.Verify(witness, nil, r.Manifest, p)
		}
		if err != nil {
			return nil, fail("the release log proof does not verify: %v", err)
		}
		out.Log = p
	}
	if out.View, err = updates.ParseReleaseManifest(r.Manifest); err != nil {
		return nil, fail("%v", err)
	}
	return out, nil
}
