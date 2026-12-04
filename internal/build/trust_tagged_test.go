package build

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/qdynamicsco/admrl-core/api/mediaindex"
	"github.com/qdynamicsco/admrl-core/sigverify"
)

// The media index releases verify by the contract's common rule: the tagged
// list wins over the legacy signature of the same key, unknown algorithms and
// signers are ignored, and the manifest's own key must verify.
func TestVerifyIndexTaggedSignatures(t *testing.T) {
	good := newFixture(t, "gh-test-v1")
	second := newFixture(t, "gh-test-v2")
	keys := map[string]ed25519.PublicKey{good.KeyID: good.Pub, second.KeyID: second.Pub}
	media, agent := []byte("base media bytes"), []byte("agent binary")
	now := time.Now()
	tag := func(f *Fixture, s mediaindex.Signed) sigverify.Sig {
		return sigverify.Sig{Alg: sigverify.AlgEd25519, KeyID: f.KeyID, Sig: ed25519.Sign(f.Priv, s.Manifest)}
	}
	extra := []sigverify.Sig{
		{Alg: sigverify.AlgMLDSA87, KeyID: good.KeyID, Sig: bytes.Repeat([]byte{1}, 4627)},
		{Alg: "Future-Alg", KeyID: good.KeyID, Sig: []byte{2}},
		{Alg: sigverify.AlgEd25519, KeyID: "unknown-kid", Sig: bytes.Repeat([]byte{3}, 64)},
	}
	cases := []struct {
		name   string
		mutate func(x *mediaindex.Index)
		want   string // "" means it verifies
	}{
		{"tagged triple-style list with legacy", func(x *mediaindex.Index) {
			x.System.Signatures = append([]sigverify.Sig{tag(good, x.System)}, extra...)
			x.AgentRelease.Signatures = append([]sigverify.Sig{tag(good, x.AgentRelease)}, extra...)
		}, ""},
		{"list without own Ed25519 adds the legacy signature", func(x *mediaindex.Index) {
			x.System.Signatures = extra
		}, ""},
		{"bad tagged Ed25519 of own key wins over good legacy", func(x *mediaindex.Index) {
			s := tag(good, x.System)
			s.Sig[0] ^= 1
			x.System.Signatures = []sigverify.Sig{s}
		}, "system release manifest signature does not verify"},
		{"another trusted key cannot stand in for the manifest's own", func(x *mediaindex.Index) {
			x.AgentRelease.Signatures = []sigverify.Sig{tag(second, x.AgentRelease)}
			x.AgentRelease.Signature = append([]byte(nil), x.AgentRelease.Signature...)
			x.AgentRelease.Signature[0] ^= 1
		}, "agent release manifest signature does not verify"},
		{"more signatures than the bound", func(x *mediaindex.Index) {
			for range sigverify.MaxSigs + 1 {
				x.System.Signatures = append(x.System.Signatures, tag(good, x.System))
			}
		}, "system release manifest signature does not verify"},
	}
	for _, c := range cases {
		x := good.index(t, media, agent)
		c.mutate(x)
		// Through JSON, as the index arrives.
		b, err := json.Marshal(x)
		if err != nil {
			t.Fatal(err)
		}
		var y mediaindex.Index
		if err := json.Unmarshal(b, &y); err != nil {
			t.Fatal(err)
		}
		err = VerifyIndex(&y, "x86", "iso", keys, now)
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: %v", c.name, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s: got %v, want %q", c.name, err, c.want)
		}
	}
}
