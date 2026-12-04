package build

import (
	"bytes"
	"testing"

	"github.com/qdynamicsco/admrl-core/api/mediaindex"
	"github.com/qdynamicsco/admrl-core/sigverify"
)

// releaseSigs applies the common rule without writing into the caller's list.
func TestReleaseSigsDoesNotAlias(t *testing.T) {
	in := make([]sigverify.Sig, 1, 4)
	in[0] = sigverify.Sig{Alg: "Future-Alg", KeyID: "k", Sig: []byte{1}}
	s := mediaindex.Signed{KeyID: "k", Signature: bytes.Repeat([]byte{9}, 64), Signatures: in}
	out := releaseSigs(s)
	if len(out) != 2 || out[1].Alg != sigverify.AlgEd25519 || out[1].KeyID != "k" || !bytes.Equal(out[1].Sig, s.Signature) {
		t.Fatalf("legacy not appended: %+v", out)
	}
	if in[:2][1].Alg != "" {
		t.Error("releaseSigs wrote into the caller's backing array")
	}
	s.Signatures = append(in, sigverify.Sig{Alg: sigverify.AlgEd25519, KeyID: "k", Sig: []byte{5}})
	if out := releaseSigs(s); len(out) != 2 || out[1].Sig[0] != 5 {
		t.Fatalf("own tagged Ed25519 present: %+v", out)
	}
}
