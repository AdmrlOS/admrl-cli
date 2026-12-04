package cli

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/grant"
	"github.com/AdmrlOS/admiral-edgewire-platform/identity"
	"github.com/AdmrlOS/admiral-edgewire-platform/local"
	"github.com/AdmrlOS/admiral-edgewire-platform/rescue"
	"github.com/fxamacker/cbor/v2"
	"github.com/qdynamicsco/admrl-cli/internal/devsync"
	"github.com/qdynamicsco/admrl-cli/pkg/rescuelan/rescuelantest"
)

// Devices re-keyed to ML-DSA-87 (identity re-key, step 6): every session
// kind reads the new object versions, and a device whose key needs a
// version this build does not read is refused before anything is signed.

func mldsa87Key(t *testing.T) *identity.Keypair {
	t.Helper()
	k, err := identity.GenerateAlg(identity.AlgMLDSA87)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// sessionVersions is the versions member of the last request to path.
func sessionVersions(t *testing.T, f *ewFixture, path string) []int {
	t.Helper()
	rs := f.api.requests("POST", path)
	if len(rs) == 0 {
		t.Fatalf("no request to %s", path)
	}
	var body struct {
		Versions []int `json:"versions"`
	}
	if err := json.Unmarshal([]byte(rs[len(rs)-1].Body), &body); err != nil {
		t.Fatal(err)
	}
	return body.Versions
}

// Customer sessions (SDK, grant v5) and rescue sessions (rescue grant v3)
// to an ML-DSA-87 device, each verified by this build.
func TestMLDSA87DeviceCloudSessions(t *testing.T) {
	key := mldsa87Key(t)
	f := newEWFixtureKey(t, key)

	var out lockedBuf
	code, errs := runWith(t, io.NopCloser(strings.NewReader("hello")), &out, "edgewire", "stdio", "edge-1", "web", "--public-keys")
	if code != 0 || out.String() != "hello" {
		t.Fatalf("customer: code=%d out=%q err=%q", code, out.String(), errs)
	}
	if v := f.customerV.Load(); v != grant.VersionTagged {
		t.Fatalf("customer grant v%d, want v%d", v, grant.VersionTagged)
	}
	// The SDK lists every grant version it reads; the body is the one it
	// sent before plus versions.
	if got := sessionVersions(t, f, "/v1/edgewire/sessions"); !slices.Equal(got, grant.SupportedVersions()) {
		t.Fatalf("customer versions %v, want %v", got, grant.SupportedVersions())
	}
	var members map[string]json.RawMessage
	_ = json.Unmarshal([]byte(f.api.one("POST", "/v1/edgewire/sessions").Body), &members)
	var names []string
	for k := range members {
		names = append(names, k)
	}
	sort.Strings(names)
	if want := []string{"client_ice", "client_pub", "device_id", "liveness", "nats_pub", "targets", "versions"}; !slices.Equal(names, want) {
		t.Fatalf("customer body members %v, want %v", names, want)
	}
	// --public-keys shows the authenticated device's ML-DSA-87 half.
	if !strings.Contains(errs, "authenticated device hybrid SHA256:") || !strings.Contains(errs, "ML-DSA-87 SHA256:") {
		t.Fatalf("public keys: %q", errs)
	}

	code, outS, errS := runIn(t, "exec", "edge-1", "--relay", "--", "ls")
	if code != 3 || outS != "out\n" {
		t.Fatalf("rescue: code=%d out=%q err=%q", code, outS, errS)
	}
	if v := f.rescueV.Load(); v != rescue.GrantVersionTagged {
		t.Fatalf("rescue grant v%d, want v%d", v, rescue.GrantVersionTagged)
	}
	if got := sessionVersions(t, f, "/v1/cli/workload/exec/session"); !slices.Equal(got, []int{rescue.GrantVersion, rescue.GrantVersionTagged}) {
		t.Fatalf("rescue versions %v", got)
	}
}

// A 409 client_upgrade_required from any session route is one line telling
// the user to update, exit 1 (as any refused session), and never retried.
func TestClientUpgradeRequired(t *testing.T) {
	const line = "admrl: " + "this device needs a newer version of this CLI: update the CLI and try again"
	f := newEWFixture(t)
	f.need.Store(99) // a device key needing a grant version this build does not read

	code, out, errs := runIn(t, "exec", "edge-1", "--relay", "--", "ls")
	if code != 1 || out != "" || errs != line+"\n" {
		t.Fatalf("exec: code=%d out=%q err=%q", code, out, errs)
	}
	if n := len(f.api.requests("POST", "/v1/cli/workload/exec/session")); n != 1 {
		t.Fatalf("exec: %d session requests", n)
	}

	var sout lockedBuf
	code, errs = runWith(t, emptyStdin(), &sout, "edgewire", "stdio", "edge-1", "web")
	if code != 1 || errs != line+": edgewire: client_upgrade_required (control-plane)\n" { // the SDK's typed cause kept, as for other SDK errors
		t.Fatalf("edgewire: code=%d err=%q", code, errs)
	}
	if n := len(f.api.requests("POST", "/v1/edgewire/sessions")); n != 1 {
		t.Fatalf("edgewire: %d session requests", n)
	}

	f.api.on("POST /v1/cli/files/session", func(w http.ResponseWriter, _ *http.Request) { replyUpgrade(w) })
	src := filepath.Join(t.TempDir(), "fix.conf")
	if err := os.WriteFile(src, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errs = runIn(t, "cp", src, testDevice+":data", "--relay")
	if code != 1 || out != "" || errs != line+"\n" {
		t.Fatalf("cp: code=%d out=%q err=%q", code, out, errs)
	}
	if n := len(f.api.requests("POST", "/v1/cli/files/session")); n != 1 {
		t.Fatalf("cp: %d session requests", n)
	}

	// The dev session transport ends its redial loop on it.
	f.api.on("POST /v1/cli/dev/session", func(w http.ResponseWriter, _ *http.Request) { replyUpgrade(w) })
	var errb lockedBuf
	e := &Env{stdin: emptyStdin(), stdout: io.Discard, stderr: &errb, now: time.Now}
	if err := e.needStore(); err != nil {
		t.Fatal(err)
	}
	tr := e.newDevTransport(context.Background(), &devFlags{relay: true}, testDevice, "dev")
	_, err := tr.dial(context.Background())
	var fatal *devsync.FatalError
	if !errors.As(err, &fatal) || !errors.Is(err, errClientUpgrade) {
		t.Fatalf("dev dial: %v", err)
	}
	if n := len(f.api.requests("POST", "/v1/cli/dev/session")); n != 1 {
		t.Fatalf("dev: %d session requests", n)
	}
}

// Rescue over the local network to an ML-DSA-87 device: the backend's LAN
// device certificate is v2 and this build verifies it.
func TestMLDSA87DeviceRescueLAN(t *testing.T) {
	base := downAPI(t)
	w := newLANWorldOf(t, rescuelantest.NewWithKey(t, testOrg, testDevice, testFleet, mldsa87Key(t)), base, nil)
	var cert struct {
		V uint64 `cbor:"v"`
	}
	if err := cbor.Unmarshal(w.Cert.Signed.Body, &cert); err != nil || cert.V != 2 { // LAN device certificate v2: tagged device key
		t.Fatalf("device certificate v%d: %v", cert.V, err)
	}
	w.seed(t, apiClient(t, base), rescue.ApplicationWorkloadExec)
	code, out, errOut := runIn(t, "exec", testDevice, "--lan-addr", w.Addr(), "--", "uname")
	if code != 7 || out != "lan:uname\n" {
		t.Fatalf("exit %d stdout %q stderr %q", code, out, errOut)
	}
}

// Local mode to an ML-DSA-87 device: its self-signed device certificate is
// v2; trust pins the tagged key, and later commands match the pin.
func TestMLDSA87DeviceLocalMode(t *testing.T) {
	key := mldsa87Key(t)
	w := newLocalWorldAs(t, localTestDev, key, 0, false)
	w.trust(t)
	devs, err := w.st.Devices()
	if err != nil || len(devs) != 1 || !devs[0].Pub.Equal(key.Public()) || devs[0].Pub.Alg() != identity.AlgMLDSA87 {
		t.Fatalf("pin: %+v %v", devs, err)
	}
	code, out, errs := cli(t, "local", "ls")
	if code != 0 || !strings.Contains(out, local.Fingerprint(key.Public())) {
		t.Fatalf("ls: %d %q %q", code, out, errs)
	}
	for range 2 {
		code, out, errs = cli(t, "local", "status", "-o", "json")
		if code != 0 || !strings.Contains(out, `"configurationName": "shop"`) {
			t.Fatalf("status: %d %q %q", code, out, errs)
		}
	}
}
