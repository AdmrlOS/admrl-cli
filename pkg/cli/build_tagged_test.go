package cli

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/qdynamicsco/admrl-core/api/mediaindex"
)

// taggedBoardArtifact is board artifact JSON whose artifact and dispatch
// tuple carry tagged signature lists, as a backend sends it to a reader that
// asked with tagged_signatures=1.
func taggedBoardArtifact(w *buildWorld) json.RawMessage {
	sig := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 64))
	tags := fmt.Sprintf(`[{"alg":"Ed25519","kid":"board-v2","sig":%q},{"alg":"ML-DSA-87","kid":"board-v2","sig":"AAEC"},{"alg":"SLH-DSA-SHA2-192s","kid":"board-v2","sig":"AwQF"}]`, sig)
	dl, s, n := w.srv.URL+"/dl/agent", sha(w.agent), len(w.agent)
	blob := fmt.Sprintf(`{"url":%q,"sha256":%q,"size":%d}`, dl, s, n)
	tuple := fmt.Sprintf(`{"board_id":"x86-custom","revision":3,"base_target":"x86","base_version":"2026.11.1","base_release":"b1","relative_dtb_path":"board.dtb",`+
		`"dtb_sha256":%q,"dtb_size":%d,"dtb_signature_sha256":%q,"dtb_signature_size":%d,"selector":%s,"selector_signature":%s,"key_id":"board-v2","signature":%q,"signatures":%s}`,
		s, n, s, n, blob, blob, sig, tags)
	return json.RawMessage(fmt.Sprintf(`{"board_id":"x86-custom","revision":3,"base_target":"x86","base_version":"2026.11.1","base_release":"b1","url":%q,"sha256":%q,"size":%d,`+
		`"key_id":"board-v2","signature":%q,"boot_signature":%s,"dispatch":%s,"signatures":%s}`, dl, s, n, sig, blob, tuple, tags))
}

// An IMG build asks the media index for the tagged lists, reads a board
// artifact whose dispatch tuple carries them, and hands the artifact to the
// tools container unchanged (build.json is indented), lists included.
func TestBuildCarriesTaggedBoardSignatures(t *testing.T) {
	w := newBuildWorld(t)
	art := taggedBoardArtifact(w)
	w.tamper = func(x *mediaindex.Index) { x.BoardArtifact = art }
	var mu sync.Mutex
	var tagged []string
	front := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1"+mediaindex.PathIndex {
			mu.Lock()
			tagged = append(tagged, r.URL.Query().Get("tagged_signatures"))
			mu.Unlock()
		}
		w.serve(rw, r)
	}))
	t.Cleanup(front.Close)
	w.writeFile("admiral.yaml", "board: x86\nformat: img\n")
	code, out, errs := w.run("build", "--api", front.URL, "--pair-url", "https://dash.example/devices/create")
	if code != 0 {
		t.Fatalf("exit %d\nstdout %s\nstderr %s", code, out, errs)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(tagged) != 1 || tagged[0] != "1" {
		t.Errorf("media index asked with tagged_signatures %q, want [1]", tagged)
	}
	bf := w.runner.spec.BoardFiles
	if bf == nil {
		t.Fatal("no board files in the spec")
	}
	var gotArt bytes.Buffer
	if err := json.Compact(&gotArt, bf.Artifact); err != nil || !bytes.Equal(gotArt.Bytes(), art) {
		t.Fatalf("board artifact in the spec is not the one served (%v):\n%s", err, bf.Artifact)
	}
}
