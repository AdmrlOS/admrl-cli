package cli

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/qdynamicsco/admrl-cli/internal/build"
	"github.com/qdynamicsco/admrl-core/api/device"
	core "github.com/qdynamicsco/admrl-core/api/orgcontrol"
	"github.com/qdynamicsco/admrl-core/api/updates"
	"github.com/qdynamicsco/admrl-core/sigverify"
)

// relSigner is Admiral's release key in these tests; useReleaseKeys makes
// it the compiled staging set (the test API is no known host).
type relSigner struct {
	kid  string
	priv ed25519.PrivateKey
}

func useReleaseKeys(t *testing.T) relSigner {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	old := releaseTrustFor
	releaseTrustFor = func(string) (string, []sigverify.Entry, error) {
		return build.EnvStaging, []sigverify.Entry{{KeyID: "gh-test-v1", Pub: sigverify.Base64URL(pub)}}, nil
	}
	t.Cleanup(func() { releaseTrustFor = old })
	return relSigner{"gh-test-v1", priv}
}

func relStatement(t *testing.T, component, target string, seq uint64) []byte {
	m := map[string]any{"schema": updates.ReleaseManifestSchema, "component": component, "architecture": "arm64", "version": "v00042.1",
		"sequence": seq, "files": []map[string]any{{"path": "admrl", "sha256": strings.Repeat("cd", 32)}}}
	if target != "" {
		m["target"] = target
		m["media"] = map[string]any{"img": map[string]any{"sha256": strings.Repeat("ef", 32), "size": 42}}
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (r relSigner) signed(m []byte) *updates.SignedRelease {
	return &updates.SignedRelease{Manifest: m, KeyID: r.kid, Signature: ed25519.Sign(r.priv, m)}
}

// addRelease parks a release item as the backend does: bytes the statement,
// subject class the component, the signed release beside it.
func (af *approveFake) addRelease(sr *updates.SignedRelease, component, dev string) *pendingView {
	v := af.add(core.ClassRelease, component, kindBody, sr.Manifest, dev)
	af.mu.Lock()
	v.Subject, v.Release = "cmd."+dev+".updates", sr
	af.mu.Unlock()
	return v
}

func floorLines(t *testing.T, m machine) string {
	b, _ := os.ReadFile(filepath.Join(m.keys, "journal", testOrg, "default.release-floor"))
	return string(b)
}

// A release that verifies is shown with what it installs and who signed
// it, signed, uploaded, and raises the floor; the private keys never leave
// the key file.
func TestApproveReleaseShowSign(t *testing.T) {
	af := newApproveFake(t)
	rs := useReleaseKeys(t)
	a := newMachine(t)
	files := keySet(t, 1, a)
	v := af.addRelease(rs.signed(relStatement(t, "system", "jetson-orin", 7)), "system", testDevice)
	out := a.ok2("show", v.ID)
	hasAll(t, "show", out, "release / system", "release system version v00042.1, sequence 7, target jetson-orin, architecture arm64",
		"media img sha256 "+strings.Repeat("ef", 32), "file admrl sha256 "+strings.Repeat("cd", 32),
		"verified: Admiral's signatures against the staging release keys compiled into this admrl: gh-test-v1 (build)",
		"release log: no proof required", v.ContentHash+" (computed here)")
	full := a.ok2("show", v.ID, "--full")
	hasAll(t, "full", full, `"component": "system"`)

	code, out, e := a.approve("yes\n", "sign", v.ID)
	if code != 0 || len(af.uploads) != 1 || af.item(v.ID).State != "approved" {
		t.Fatalf("sign: %d %d\n%s\n%s", code, len(af.uploads), out, e)
	}
	st, err := core.ParseStatement(af.uploads[0].Statement)
	if err != nil || st.Class != core.ClassRelease || time.Duration(st.Expires-st.Issued)*time.Second != defaultReleaseTTL {
		t.Fatalf("statement: %+v %v", st, err)
	}
	hasAll(t, "floor", floorLines(t, a), `"fleet":"`+testFleet+`","component":"system","sequence":7`)
	checkNoSeeds(t, af.d, []machine{a}, files)
}

// A statement that does not verify, or that is not what the API says, is
// never signed: not with --yes and a policy that allows releases, not on an
// API whose environment is unknown.
func TestApproveReleaseRefusals(t *testing.T) {
	af := newApproveFake(t)
	rs := useReleaseKeys(t)
	a := newMachine(t)
	keySet(t, 1, a)
	pol := writePolicy(t, `{"schema":"admiral.approve-policy/v1","fleets":["*"],"max_batch":10,"release":{"components":["initram","system"],"targets":["*"]}}`)
	m := relStatement(t, "initram", "", 3)
	other := relSigner{"gh-test-v1", func() ed25519.PrivateKey { _, p, _ := ed25519.GenerateKey(nil); return p }()}
	cases := []struct {
		name string
		mk   func() *pendingView
		want string
	}{
		{"signature by another key", func() *pendingView { return af.addRelease(other.signed(m), "initram", testDevice) },
			"not signed: against the staging release keys compiled into this admrl: release statement does not verify"},
		{"no signed release served", func() *pendingView {
			v := af.addRelease(rs.signed(m), "initram", testDevice)
			af.mu.Lock()
			v.Release = nil
			af.mu.Unlock()
			return v
		}, "the API serves no signatures with this release statement"},
		{"signed release is another statement", func() *pendingView {
			return af.addRelease(rs.signed(relStatement(t, "initram", "", 4)), "initram", testDevice).withBytes(af, m)
		}, "MISMATCH: the signed release the API serves is not the statement in the item's bytes"},
		{"subject class is not the component", func() *pendingView { return af.addRelease(rs.signed(m), "system", testDevice) },
			"the API says subject class system, the statement is for component initram"},
		{"subject of another device", func() *pendingView {
			v := af.addRelease(rs.signed(m), "initram", testDevice)
			af.mu.Lock()
			v.Subject = "cmd." + otherDev + ".updates"
			af.mu.Unlock()
			return v
		}, "which is not the update subject of device"},
	}
	for _, c := range cases {
		v := c.mk()
		code, out, e := a.approve("", "sign", v.ID, "--policy", pol, "--yes")
		if code != 1 || !strings.Contains(out, c.want) || !strings.Contains(e, "nothing to sign") || len(af.uploads) != 0 {
			t.Errorf("%s: %d %d\n%s\n%s", c.name, code, len(af.uploads), out, e)
		}
	}

	// The real trust: the test API is neither production nor staging.
	releaseTrustFor = build.AgentReleaseTrust
	v := af.addRelease(rs.signed(m), "initram", testDevice)
	code, out, _ := a.approve("", "sign", v.ID, "--policy", pol, "--yes")
	if code != 1 || !strings.Contains(out, "cannot tell which release keys its devices trust") || len(af.uploads) != 0 {
		t.Fatalf("unknown environment: %d\n%s", code, out)
	}
}

func (v *pendingView) withBytes(af *approveFake, b []byte) *pendingView {
	af.mu.Lock()
	defer af.mu.Unlock()
	nv := mkView(v.Class, v.SubjectClass, v.Kind, b, v.DeviceID, v.FleetID)
	v.Bytes, v.ContentHash, v.Leaf = b, nv.ContentHash, nv.Leaf
	return v
}

// A release below the newest sequence this machine signed for the
// component and fleet is refused everywhere; the same sequence, another
// component or another fleet is not.
func TestApproveReleaseFloor(t *testing.T) {
	af := newApproveFake(t)
	rs := useReleaseKeys(t)
	a := newMachine(t)
	keySet(t, 1, a)
	sign := func(v *pendingView) (int, string) {
		code, out, e := a.approve("yes\n", "sign", v.ID)
		return code, out + e
	}
	if code, out := sign(af.addRelease(rs.signed(relStatement(t, "initram", "", 7)), "initram", testDevice)); code != 0 {
		t.Fatalf("7: %s", out)
	}
	low := af.addRelease(rs.signed(relStatement(t, "initram", "", 5)), "initram", otherDev)
	code, out := sign(low)
	if code != 1 || !strings.Contains(out, "refused: sequence 5 of initram is below 7, the newest this machine approved for initram in fleet "+testFleet) {
		t.Fatalf("5: %d %s", code, out)
	}
	if code, out := sign(af.addRelease(rs.signed(relStatement(t, "initram", "", 7)), "initram", otherDev)); code != 0 {
		t.Fatalf("7 again: %s", out)
	}
	if code, out := sign(af.addRelease(rs.signed(relStatement(t, "system", "x86-64", 1)), "system", testDevice)); code != 0 {
		t.Fatalf("other component: %s", out)
	}
	af.mu.Lock()
	low.FleetID = testFleet2
	af.mu.Unlock()
	if code, out := sign(low); code != 0 {
		t.Fatalf("other fleet: %s", out)
	}
	// The watcher refuses below the floor too.
	pol := writePolicy(t, `{"schema":"admiral.approve-policy/v1","fleets":["*"],"max_batch":10,"release":{"components":["initram"]}}`)
	low2 := af.addRelease(rs.signed(relStatement(t, "initram", "", 6)), "initram", testDevice)
	watchFor(t, 1)
	_, wout, _ := a.approve("", "watch", "--policy", pol, "--interval", "1ms")
	if !strings.Contains(wout, low2.ID) || !strings.Contains(wout, "below 7") {
		t.Fatalf("watch: %s", wout)
	}
}

// Policy rules of class release: components, targets, and min_age (watch
// signs only after it has seen the release that long; sign --policy never).
func TestApproveReleasePolicy(t *testing.T) {
	af := newApproveFake(t)
	rs := useReleaseKeys(t)
	a := newMachine(t)
	keySet(t, 1, a)
	pol := writePolicy(t, `{"schema":"admiral.approve-policy/v1","fleets":["*"],"max_batch":10,"release":{"components":["system"],"targets":["jetson-orin"],"min_age":"1h","lifetime":"48h"}}`)
	for _, c := range []struct {
		comp, target, want string
	}{
		{"initram", "", `policy rule "release.components": component initram is not allowed`},
		{"system", "x86-64", `policy rule "release.targets": target x86-64 is not allowed`},
		{"system", "jetson-orin", `policy rule "release.min_age": 1h0m0s: a release under this policy is signed by 'approve watch'`},
	} {
		v := af.addRelease(rs.signed(relStatement(t, c.comp, c.target, 1)), c.comp, testDevice)
		_, out, _ := a.approve("", "sign", v.ID, "--policy", pol, "--yes")
		if !strings.Contains(out, c.want) || len(af.uploads) != 0 {
			t.Errorf("%s %s: %s", c.comp, c.target, out)
		}
		af.mu.Lock()
		v.State = "expired" // out of the watcher's way
		af.mu.Unlock()
	}

	v := af.addRelease(rs.signed(relStatement(t, "system", "jetson-orin", 2)), "system", testDevice)
	watchFor(t, 3)
	polls := 0
	old := watchAfterPoll
	watchAfterPoll = func(w *watcher) {
		polls++
		if polls == 2 { // the release has been known for an hour now
			for h := range w.first {
				w.first[h] = w.first[h].Add(-time.Hour)
			}
		}
	}
	t.Cleanup(func() { watchAfterPoll = old })
	code, out, e := a.approve("", "watch", "--policy", pol, "--interval", "1ms")
	if code != 0 || len(af.uploads) != 1 || af.item(v.ID).State != "approved" {
		t.Fatalf("watch: %d %d\n%s\n%s", code, len(af.uploads), out, e)
	}
	if strings.Count(out, `policy rule "release.min_age"`) != 1 || !strings.Contains(out, v.ID+" "+testDevice+" release/system waits until") {
		t.Fatalf("wait logged once:\n%s", out)
	}
	hasAll(t, "watch floor", floorLines(t, a), `"component":"system","sequence":2`)
	st, _ := core.ParseStatement(af.uploads[0].Statement)
	if time.Duration(st.Expires-st.Issued)*time.Second != 48*time.Hour {
		t.Fatalf("lifetime %d", st.Expires-st.Issued)
	}

	for _, bad := range []string{
		`"release":{"components":[]}`, `"release":{"components":["System"]}`, `"release":{"components":["system"],"targets":["*","x"]}`,
		`"release":{"components":["system"],"min_age":"soon"}`, `"release":{"components":["system"],"lifetime":"9000h"}`,
	} {
		if _, err := parsePolicy([]byte(`{"schema":"admiral.approve-policy/v1","fleets":["*"],"max_batch":1,` + bad + `}`)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

// A rollout of an update holds release items: the row's class comes from
// the rollout type (never "none"), the release is checked and signed in the
// same run, and --yes alone does not sign it.
func TestHeldRolloutRelease(t *testing.T) {
	af := newApproveFake(t)
	fastHeld(t)
	rs := useReleaseKeys(t)
	a := newMachine(t)
	keySet(t, 1, a)
	v := af.addRelease(rs.signed(relStatement(t, "initram", "", 4)), "initram", testDevice)
	af.sendOnApprove(v.ID)
	const ro = "5a0e8400-e29b-41d4-a716-446655440078"
	rollout := func(typ string) {
		af.d.json("GET /v1/rollouts/"+ro, 200, map[string]any{"success": true, "data": map[string]any{"id": ro, "name": "up", "type": typ, "status": "in_progress"}})
	}
	af.d.json("GET /v1/rollouts/"+ro+"/devices", 200, map[string]any{"success": true, "data": []map[string]any{
		{"device_id": testDevice, "device_name": "edge-1", "status": "waiting_approval", "pending_approval": map[string]any{"id": v.ID, "control": testOrg}}},
		"pagination": map[string]any{"page": 1, "limit": 100, "total": 1, "totalPages": 1}})

	for typ, class := range map[string]string{"initram_update": "release", "config": "config", "reboot": "release"} {
		rollout(typ)
		_, out, _ := cliIn(t, "", "rollout", "status", ro, "--no-sign")
		if !strings.Contains(out, "class        "+class+"\n") || strings.Contains(out, "class        none") {
			t.Errorf("%s: class\n%s", typ, out)
		}
	}
	rollout("system_update")
	if code, out, e := cliIn(t, "", "rollout", "status", ro, "--yes", "--keys", a.keys); code != exitHeld || len(af.uploads) != 0 {
		t.Fatalf("--yes alone: %d\n%s\n%s", code, out, e)
	}
	rollout("initram_update")
	code, out, e := cliIn(t, "yes\n", "rollout", "status", ro, "--keys", a.keys)
	a.log.WriteString(out + e)
	if code != 0 || len(af.uploads) != 1 {
		t.Fatalf("sign: %d\n%s\n%s", code, out, e)
	}
	hasAll(t, "sign", out, "release initram version v00042.1, sequence 4", "A release is checked against Admiral's signatures", "Item "+v.ID+": sent")
	checkNoSeeds(t, af.d, []machine{a}, nil)
}

// ---- withdraw ----

func (af *approveFake) withdrawRoute(id string) {
	af.d.on("POST /v1/control/sets/default/pending/"+id+"/withdraw", func(w http.ResponseWriter, r *http.Request) {
		af.mu.Lock()
		defer af.mu.Unlock()
		it := af.itemLocked(id)
		if it.State != "pending" && it.State != "approved" {
			reply(w, 409, "Item is "+it.State, nil)
			return
		}
		it.State = "withdrawn"
		reply(w, 200, "Withdrawn", it)
	})
}

// withdraw asks for the item id typed back, withdraws, and is refused for
// a final item; an API without the route changes nothing and says so.
func TestApproveWithdraw(t *testing.T) {
	af := newApproveFake(t)
	a := newMachine(t)
	keySet(t, 1, a)
	s := samples(t)
	v := af.add(s[4].class, s[4].sc, s[4].kind, s[4].b, testDevice)

	code, out, e := a.approve(v.ID+"\n", "withdraw", v.ID)
	if code != 1 || !strings.Contains(e, "not supported by this API") || af.item(v.ID).State != "pending" {
		t.Fatalf("old API: %d\n%s\n%s", code, out, e)
	}
	af.withdrawRoute(v.ID)
	if code, _, e := a.approve("yes\n", "withdraw", v.ID); code != 1 || !strings.Contains(e, "not confirmed: nothing was withdrawn") || af.item(v.ID).State != "pending" {
		t.Fatalf("wrong answer: %d %s", code, e)
	}
	code, out, e = a.approve(v.ID+"\n", "withdraw", v.ID)
	if code != 0 || af.item(v.ID).State != "withdrawn" {
		t.Fatalf("withdraw: %d\n%s\n%s", code, out, e)
	}
	hasAll(t, "withdraw", out+e, "Withdrawing is final", "Type the item id to withdraw it", "Item "+v.ID+" withdrawn: it will never be sent")
	if code, _, e := a.approve(v.ID+"\n", "withdraw", v.ID); code != 1 || !strings.Contains(e, "is withdrawn: there is nothing to withdraw") {
		t.Fatalf("again: %d %s", code, e)
	}
	hasAll(t, "status", a.ok2("status", v.ID), "state        withdrawn", "final: it is never approved or sent")
	hasAll(t, "list", a.ok2("list", "--state", "withdrawn"), v.ID)
	if code, out, _ := a.approve("yes\n", "sign", v.ID); code != 1 || !strings.Contains(out, "state withdrawn: only pending items are approved") {
		t.Fatalf("sign withdrawn: %d %s", code, out)
	}
}

// watch never signs a withdrawn item and does not upload its journaled
// statement for it again.
func TestApproveWatchWithdrawn(t *testing.T) {
	af := newApproveFake(t)
	a := newMachine(t)
	keySet(t, 1, a)
	pol := writePolicy(t, `{"schema":"admiral.approve-policy/v1","fleets":["`+testFleet+`"],"max_batch":10,"command":{"operations":{"device.control":["reboot"]}}}`)
	reboot := mustCBOR(t, &device.Control{Operation: device.OperationReboot})
	v1 := af.add("command", "device.control", kindBody, reboot, testDevice)
	v2 := af.add("command", "device.control", kindBody, reboot, otherDev)
	af.mu.Lock()
	af.putFail = 1 // signed and journaled, not uploaded
	af.mu.Unlock()
	watchFor(t, 1)
	a.approve("", "watch", "--policy", pol, "--interval", "1ms")
	if n := len(af.uploads); n != 0 {
		t.Fatalf("uploaded %d", n)
	}
	af.mu.Lock()
	af.itemLocked(v1.ID).State = "withdrawn"
	af.mu.Unlock()
	v3 := af.add("command", "device.control", kindBody, reboot, testDevice)
	af.withdrawRoute(v3.ID)
	af.mu.Lock()
	af.itemLocked(v3.ID).State = "withdrawn"
	af.mu.Unlock()
	_, out, e := a.approve("", "watch", "--policy", pol, "--interval", "1ms")
	if len(af.uploads) != 1 || len(af.uploads[0].Items) != 1 || af.uploads[0].Items[0].ID != v2.ID {
		t.Fatalf("re-upload: %+v\n%s\n%s", af.uploads, out, e)
	}
	if strings.Contains(out, v1.ID) || strings.Contains(out, v3.ID) {
		t.Fatalf("a withdrawn item was handled:\n%s", out)
	}
}

// ---- refused pushes ----

func pushRefused(d *docAPI, key string, doc map[string]any, reason string) {
	d.on(key, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Admrl-Push", "failed")
		w.Header().Set("X-Admrl-Push-Refused", reason)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(doc)
	})
}

// A document write whose push the device refused is reported stored, the
// refusal explained per reason (an unknown reason as it is), exit 7. A
// command's 409 device_refused_approval is explained the same way.
func TestPushRefused(t *testing.T) {
	af := newApproveFake(t)
	d := af.d
	t.Setenv("ADMRL_CONTROL_KEYS", filepath.Join(t.TempDir(), "keys"))
	devDoc := "/v1/devices/" + testDevice + "/document"
	d.json("GET "+devDoc, 200, deviceDoc("rv-7", 7, testFleet))
	d.json("POST "+devDoc+":render", 200, renderReply(testFleet, testFleet2))
	file := filepath.Join(t.TempDir(), "docs.yaml")
	_ = os.WriteFile(file, []byte("apiVersion: admrl.co/v1\nkind: Device\nmetadata:\n  id: "+testDevice+"\n  resourceVersion: rv-7\nspec:\n  fleet: "+testFleet+"\n"), 0o600)
	fakeEditor(t, "syd", "mel")
	for reason := range deviceRefusals {
		pushRefused(d, "PUT "+devDoc, deviceDoc("rv-8", 8, testFleet), reason)
		pushRefused(d, "PATCH "+devDoc, deviceDoc("rv-8", 8, testFleet), reason)
		for name, args := range map[string][]string{
			"edit":     {"edit", "device", testDevice, "--yes"},
			"apply":    {"apply", "-f", file},
			"move":     {"move", "device", testDevice, "--fleet", testFleet},
			"override": {"override", "device", testDevice, "--set", "env.A=1"},
		} {
			code, out, e := cli(t, args...)
			if code != exitRefused {
				t.Errorf("%s %s: exit %d\n%s\n%s", reason, name, code, out, e)
				continue
			}
			hasAll(t, name+" "+reason, out+e, "was stored, but the device refused the organisation approval its push carried, so the device does not run it",
				reason+": "+deviceRefusals[reason])
		}
	}
	pushRefused(d, "PATCH "+devDoc, deviceDoc("rv-8", 8, testFleet), "new_reason")
	code, out, e := cli(t, "move", "device", testDevice, "--fleet", testFleet)
	if code != exitRefused || !strings.Contains(e, "does not run it: new_reason") {
		t.Fatalf("unknown reason: %d\n%s\n%s", code, out, e)
	}

	// A device call the device refused, outside the held path.
	d.json("POST /v1/devices/"+testDevice+"/diagnostics/probe", 409, map[string]any{"success": false, "msg": "The device refused the organisation approval: replayed",
		"data": map[string]any{"error_code": "device_refused_approval", "reason": "replayed"}})
	code, _, e = cli(t, "probe", "device", testDevice)
	if code != exitRefused || !strings.Contains(e, "the device refused the organisation approval: replayed: "+deviceRefusals["replayed"]) {
		t.Fatalf("409: %d %s", code, e)
	}
}

// ---- outline ----

// Environment values are fingerprinted, never printed: a changed value
// shows in the outline's diff.
func TestEnvFingerprint(t *testing.T) {
	a := envText(map[string]string{"TOKEN": "s3cret-value", "MODE": "a"}, ", ")
	b := envText(map[string]string{"TOKEN": "s3cret-value", "MODE": "b"}, ", ")
	if a == b || strings.Contains(a+b, "s3cret") || !strings.HasPrefix(a, "MODE(") || !strings.Contains(a, ", TOKEN(") {
		t.Fatalf("%s / %s", a, b)
	}
	// name and value are both hashed: swapping them changes the print.
	if envText(map[string]string{"A": "B"}, "") == "A("+strings.TrimPrefix(envText(map[string]string{"B": "A"}, ""), "B(") {
		t.Fatal("name not part of the fingerprint")
	}
}

// Every reason the agent can give for refusing an approval (admiral-init
// internal/orgcontrol Reason and its Reason* names) reads from the device's
// side: never blaming the API, never a bare code. set_version is the one an
// operator meets when a device is behind the key set.
func TestDeviceRefusalTextCoversAgentReasons(t *testing.T) {
	agent := []string{"malformed", "no_key_set", "query", "org", "set_version", "version", "class", "lifetime",
		"not_yet", "expired", "threshold", "previous", "delegate", "revoked", "delegation_class", "scope",
		"delegation_not_yet", "delegation_expired", "delegation_threshold", "proof", "content", "envelope",
		"approval_required", "replayed", "replay_full", "replay_store", "control_action", "superseded",
		"release_required", "below_floor", "floor_store", "seal_missing", "seal_open_failed", "seal_unapproved",
		"seal_key_mismatch", "store"}
	for _, r := range agent {
		got := refusalText(r)
		if !strings.HasPrefix(got, r+": ") || strings.Contains(got, "the API") {
			t.Errorf("%s: %q", r, got)
		}
	}
	if got := refusalText("set_version"); !strings.Contains(got, "behind") {
		t.Errorf("set_version: %q", got)
	}
}
