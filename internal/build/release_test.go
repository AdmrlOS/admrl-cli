package build

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/qdynamicsco/admrl-core/api/updates"
	"github.com/qdynamicsco/admrl-core/sigverify"
	"github.com/qdynamicsco/admrl-core/sigverify/translog"
)

// The embedded release trust is admiral-init's, byte for byte
// (internal/pkg/truststore at 3397f987). A change here must follow a change
// there.
func TestAgentReleaseKeysPinned(t *testing.T) {
	for name, c := range map[string]struct {
		b    []byte
		want string
	}{
		"board_keys.json":         {agentProductionKeys, "3dea8f8867912f3f6e4c37f307471f3b7254c14c47ebddd921759fb1b357c83a"},
		"board_keys_staging.json": {agentStagingKeys, "ee8242288d6cd1b288145d76a20532c01f05d35f2deb4e33679ba274aba01b70"},
	} {
		if s := sha256.Sum256(c.b); hex.EncodeToString(s[:]) != c.want {
			t.Errorf("%s: sha256 %x, want %s (admiral-init truststore)", name, s, c.want)
		}
	}
}

// The API decides the set: production alone for the production API, staging
// plus production for the staging API, never a custom-board signer, and no
// set at all for any other API.
func TestAgentReleaseTrust(t *testing.T) {
	kids := func(es []sigverify.Entry) []string {
		var out []string
		for _, e := range es {
			out = append(out, e.KeyID)
		}
		return out
	}
	env, es, err := AgentReleaseTrust("https://api.admrl.co")
	if err != nil || env != EnvProduction || !slices.Equal(kids(es), []string{"gh-prod-v1"}) {
		t.Fatalf("production: %s %v %v", env, kids(es), err)
	}
	env, es, err = AgentReleaseTrust("https://API-STG.admrl.co/")
	if err != nil || env != EnvStaging || !slices.Equal(kids(es), []string{"gh-staging-v1", "gh-staging-v2", "gh-prod-v1"}) {
		t.Fatalf("staging: %s %v %v", env, kids(es), err)
	}
	if i := slices.IndexFunc(es, func(e sigverify.Entry) bool { return e.KeyID == "gh-staging-v2" }); i < 0 || len(es[i].Keys) != 2 {
		t.Fatal("staging: the gh-staging-v2 ratchet keys are missing")
	}
	for _, api := range []string{"", "http://127.0.0.1:8080", "https://stg.admrl.co", "https://api.admrl.co.example.com", "not a url"} {
		if _, es, err := AgentReleaseTrust(api); err == nil || es != nil || !strings.Contains(err.Error(), "cannot tell which release keys") {
			t.Errorf("%q: %v %v", api, es, err)
		}
	}
}

type relKey struct {
	kid  string
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
}

func newRelKey(t *testing.T, kid string) relKey {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return relKey{kid, priv, pub}
}

func (k relKey) entry(role string) sigverify.Entry {
	return sigverify.Entry{KeyID: k.kid, Role: role, Pub: sigverify.Base64URL(k.pub)}
}

func (k relKey) sig(msg []byte) sigverify.Sig {
	return sigverify.Sig{Alg: sigverify.AlgEd25519, KeyID: k.kid, Sig: ed25519.Sign(k.priv, msg)}
}

func testManifest(t *testing.T, mut func(map[string]any)) []byte {
	m := map[string]any{"schema": updates.ReleaseManifestSchema, "component": "initram", "architecture": "arm64", "version": "v00042.1",
		"sequence": 7, "files": []map[string]any{{"path": "admrl", "sha256": strings.Repeat("ab", 32)}}}
	if mut != nil {
		mut(m)
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// logProof is a release log of three manifests with m at index 1, its head
// signed by w.
func logProof(t *testing.T, w relKey, m []byte) []byte {
	leaves := [][]byte{}
	for _, x := range [][]byte{[]byte("a"), m, []byte("c")} {
		h := sha256.Sum256(x)
		leaves = append(leaves, h[:])
	}
	p := &translog.Proof{LogID: "test-log", TreeSize: 3, LeafIndex: 1, Path: translog.Path(leaves, 1), Root: translog.Root(leaves)}
	p.Signatures = []sigverify.Sig{w.sig(p.Statement())}
	b, err := cbor.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// VerifyRelease refuses every statement the agent's gate would not install
// on an enforcing agent: each case fails without its check.
func TestVerifyRelease(t *testing.T) {
	b, other, wit := newRelKey(t, "gh-test-v1"), newRelKey(t, "gh-other-v1"), newRelKey(t, "witness-v1")
	m := testManifest(t, nil)
	good := func() *updates.SignedRelease {
		return &updates.SignedRelease{Manifest: m, KeyID: b.kid, Signature: ed25519.Sign(b.priv, m)}
	}
	trust := []sigverify.Entry{b.entry("")}

	rc, err := VerifyRelease(trust, good())
	if err != nil || rc.View.Component != "initram" || rc.View.Sequence != 7 || rc.Log != nil || len(rc.Signers) != 1 || rc.Signers[0].KeyID != b.kid {
		t.Fatalf("good: %+v %v", rc, err)
	}
	tagged := good()
	tagged.Signature, tagged.Signatures = nil, []sigverify.Sig{b.sig(m)}
	if _, err := VerifyRelease(trust, tagged); err != nil {
		t.Fatalf("tagged list only: %v", err)
	}

	mlpriv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	ratchet := b.entry("")
	ratchet.Keys = []sigverify.Key{{Alg: sigverify.AlgMLDSA87, Key: mlpriv.PublicKey().Bytes()}}

	withWitness := []sigverify.Entry{b.entry(""), wit.entry(sigverify.RoleWitness)}
	cosigned := func() *updates.SignedRelease {
		r := good()
		r.Signatures = []sigverify.Sig{b.sig(m), wit.sig(m)}
		r.LogProof = logProof(t, wit, m)
		return r
	}
	rc, err = VerifyRelease(withWitness, cosigned())
	if err != nil || rc.Log == nil || rc.Log.LeafIndex != 1 || rc.Log.TreeSize != 3 {
		t.Fatalf("witnessed: %+v %v", rc, err)
	}

	cases := []struct {
		name  string
		trust []sigverify.Entry
		r     func() *updates.SignedRelease
		want  string
	}{
		{"no keys", nil, good, "no release keys"},
		{"tampered statement", trust, func() *updates.SignedRelease {
			r := good()
			r.Manifest = testManifest(t, func(x map[string]any) { x["sequence"] = 9 })
			return r
		}, "do not satisfy"},
		{"unknown key", []sigverify.Entry{other.entry("")}, good, "do not satisfy"},
		{"ratchet: Ed25519 only where the entry holds ML-DSA-87", []sigverify.Entry{ratchet}, good, "do not satisfy"},
		{"too many signatures", trust, func() *updates.SignedRelease {
			r := good()
			for range updates.MaxSignedReleaseSigs + 1 {
				r.Signatures = append(r.Signatures, b.sig(m))
			}
			return r
		}, "signatures of"},
		{"oversized statement", trust, func() *updates.SignedRelease {
			r := good()
			r.Manifest = make([]byte, updates.MaxSignedReleaseSize+1)
			return r
		}, "larger than"},
		{"unknown schema", trust, func() *updates.SignedRelease {
			r := good()
			r.Manifest = testManifest(t, func(x map[string]any) { x["schema"] = "other/v1" })
			r.Signature = ed25519.Sign(b.priv, r.Manifest)
			return r
		}, "unknown schema"},
		{"witness: proof missing", withWitness, func() *updates.SignedRelease { r := cosigned(); r.LogProof = nil; return r }, "log proof is missing"},
		{"witness: proof for another statement", withWitness, func() *updates.SignedRelease {
			r := cosigned()
			r.LogProof = logProof(t, wit, []byte("another statement"))
			return r
		}, "log proof does not verify"},
		{"witness: head signed by the build key", withWitness, func() *updates.SignedRelease {
			r := cosigned()
			r.LogProof = logProof(t, b, m)
			return r
		}, "log proof does not verify"},
		{"witness: no witness cosignature", withWitness, func() *updates.SignedRelease {
			r := cosigned()
			r.Signatures = []sigverify.Sig{b.sig(m)}
			return r
		}, "do not satisfy"},
	}
	for _, c := range cases {
		_, err := VerifyRelease(c.trust, c.r())
		if !errors.Is(err, ErrRelease) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
}
