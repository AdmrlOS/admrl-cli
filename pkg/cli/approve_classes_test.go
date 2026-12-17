package cli

import (
	"bytes"
	"encoding/hex"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/grant"
	"github.com/AdmrlOS/admiral-edgewire-platform/identity"
	"github.com/AdmrlOS/admiral-edgewire-platform/issuer"
	"github.com/AdmrlOS/admiral-edgewire-platform/rescue"
	core "github.com/qdynamicsco/admrl-core/api/orgcontrol"
	"github.com/spf13/cobra"
)

// trustReply is an onboard or renew reply: trust material plus keys the
// trust view removes (the JWT, the device id, the bundle's server time).
func trustReply(t testing.TB, hub string) []byte {
	return mustCBOR(t, map[string]any{
		"device_id": testDevice, "jwt": "eyJ0.e30.c2ln", "pairing_key": "pk",
		"hub_urls":       []string{hub},
		"endpoints":      map[string]any{"tcp": []string{"tls://hub.example.test:4222"}},
		"access_keys":    []map[string]any{{"kid": "ak1", "pub": []byte{1, 2, 3, 4}}},
		"edgewire_trust": []map[string]any{{"kid": "iss1", "scope": "standard", "ed25519": "AQID", "mldsa65": "BAUG"}},
		"edgewire_trust_bundle": map[string]any{"root_kids": []string{"root1"}, "server_time": 1700000000,
			"legacy": []map[string]any{{"kid": "old1", "scope": "standard", "ed25519": "BwgJ", "mldsa65": "CgsM", "not_after": 1900000000}}},
	})
}

// addTrust parks a trust item the way the backend does: the bytes are the
// view, the content sha256(TrustDomain || view).
func (af *approveFake) addTrust(t testing.TB, reply []byte, dev string) *pendingView {
	view, err := core.TrustView(reply)
	if err != nil {
		t.Fatal(err)
	}
	v := af.add(core.ClassTrust, core.SubjectOnboard, kindTrust, view, dev)
	content, _ := core.TrustContent(view)
	leaf, _ := core.Leaf(core.ClassTrust, dev, core.SubjectOnboard, content)
	af.mu.Lock()
	v.ContentHash, v.Leaf, v.Subject = hex.EncodeToString(content[:]), hex.EncodeToString(leaf[:]), "device-auth/v2/renew"
	af.mu.Unlock()
	return v
}

// sessionOpen mints the open request of a session for app (a rescue
// application or workload-forward).
func sessionOpen(t testing.TB, app, dev string, now time.Time, ttl time.Duration) ([]byte, int64) {
	ck, dk := mustv(identity.Generate()), mustv(identity.Generate())
	if app == grant.ApplicationWorkloadForward {
		sg, g, err := issuer.MintGrant(grant.NewIssuer(mustv(identity.Generate())), issuer.MintParams{Now: now, Org: testOrg, Dev: dev, Principal: "user:u1",
			ClientPub: ck.Public(), DevicePub: dk.Public(), Targets: []string{"web"}, TTL: ttl})
		if err != nil {
			t.Fatal(err)
		}
		b, _ := grant.Marshal(sg)
		return b, g.EXP
	}
	sg, g, err := rescue.MintGrant(rescue.NewIssuer(mustv(identity.Generate())), rescue.MintParams{Application: app, Org: testOrg, Dev: dev,
		Principal: "user:u1", ClientPub: ck.Public(), DevicePub: dk.Public(), TTL: ttl, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := rescue.Marshal(sg)
	return b, g.EXP
}

func (af *approveFake) addSession(t testing.TB, app string, open []byte, dev string, exp int64) *pendingView {
	_, _, g, err := core.SplitSessionOpen(open)
	if err != nil {
		t.Fatal(err)
	}
	v := af.add(core.ClassSession, "ew."+app, kindBody, open, dev)
	content := core.SessionContent(g)
	leaf, _ := core.Leaf(core.ClassSession, dev, "ew."+app, content)
	af.mu.Lock()
	v.ContentHash, v.Leaf, v.Subject, v.ExpiresAt = hex.EncodeToString(content[:]), hex.EncodeToString(leaf[:]), "cmd."+dev+".ew.open", time.Unix(exp, 0)
	af.mu.Unlock()
	return v
}

// A trust item is outlined entry by entry, compared with the last trust
// content this machine approved for the device ("first approval" the first
// time), says when the device takes it, and its signing records the new
// baseline; a changed content shows what changed.
func TestApproveTrust(t *testing.T) {
	af := newApproveFake(t)
	a := newMachine(t)
	keySet(t, 1, a)
	v1 := af.addTrust(t, trustReply(t, "https://hub-a.example.test"), testDevice)
	_, out, e := a.approve("", "show", v1.ID)
	hasAll(t, "show trust", out+e, "trust / onboard (trust,", "hub URL https://hub-a.example.test", "hub endpoint tcp tls://hub.example.test:4222",
		"access key (Bluetooth access, WebAssembly module signing) ak1, pub sha256 ", "EdgeWire grant issuer key iss1, scope standard, ed25519 sha256 ",
		"EdgeWire trust root root1", "EdgeWire issuer key, trusted directly old1, scope standard, until 2030-03-17T17:46:40Z",
		"first approval for this device", trustNote)
	if strings.Contains(out, "eyJ0") || strings.Contains(out, "1700000000") {
		t.Error("the outline shows removed keys")
	}
	code, out, e := a.approve("yes\n", "sign", v1.ID)
	if code != 0 || af.item(v1.ID).State != "approved" {
		t.Fatalf("sign: %d %s %s", code, out, e)
	}
	base := trustBaselinePath(a.keys, testOrg, testDevice)
	if b, err := os.ReadFile(base); err != nil || !bytes.Equal(b, v1.Bytes) {
		t.Fatalf("baseline %v", err)
	}
	if fi, _ := os.Stat(base); fi.Mode().Perm() != 0o600 {
		t.Errorf("baseline mode %v", fi.Mode())
	}
	// The same content asked again, then a changed one.
	v2 := af.addTrust(t, trustReply(t, "https://hub-a.example.test"), testDevice)
	_, out, _ = a.approve("", "show", v2.ID)
	hasAll(t, "same", out, "the same content as the last one this machine approved for this device")
	v3 := af.addTrust(t, trustReply(t, "https://hub-b.example.test"), testDevice)
	_, out, _ = a.approve("", "show", v3.ID)
	hasAll(t, "changed", out, "changes since the last one this machine approved", "- hub URL https://hub-a.example.test", "+ hub URL https://hub-b.example.test")
	checkNoSeeds(t, af.d, []machine{a}, []string{base})

	// A damaged baseline refuses rather than compare with garbage.
	_ = os.WriteFile(base, []byte("junk"), 0o600)
	code, out, _ = a.approve("yes\n", "sign", v3.ID)
	if code == 0 || !strings.Contains(out, "the trust baseline") || af.item(v3.ID).State != "pending" {
		t.Fatalf("damaged baseline: %d %s", code, out)
	}
}

// Trust bytes that are not a canonical view, or whose content the API
// misstates, are never signed.
func TestApproveTrustMismatch(t *testing.T) {
	af := newApproveFake(t)
	a := newMachine(t)
	keySet(t, 1, a)
	raw := af.addTrust(t, trustReply(t, "https://hub.example.test"), testDevice)
	af.mu.Lock()
	raw.Bytes = trustReply(t, "https://hub.example.test") // the whole reply: keys the view removes
	af.mu.Unlock()
	wrong := af.addTrust(t, trustReply(t, "https://hub.example.test"), testDevice)
	af.mu.Lock()
	sum := strings.Repeat("ab", 32) // the API's content hash is not sha256(TrustDomain || view)
	wrong.ContentHash = sum
	af.mu.Unlock()
	for _, v := range []*pendingView{raw, wrong} {
		code, out, _ := a.approve("yes\n", "sign", v.ID)
		if code == 0 || !strings.Contains(out, "MISMATCH") || af.item(v.ID).State != "pending" {
			t.Fatalf("%s: %d %s", v.ID, code, out)
		}
	}
	if len(af.uploads) != 0 {
		t.Fatal("uploaded")
	}
}

// A session item shows who opens what, until when; its statement never
// outlives the grant; an expired grant is not signed; a grant that is not
// the one the API describes is a mismatch.
func TestApproveSession(t *testing.T) {
	af := newApproveFake(t)
	a := newMachine(t)
	keySet(t, 1, a)
	now := time.Now()
	open, exp := sessionOpen(t, rescue.ApplicationWorkloadExec, testDevice, now, 10*time.Minute)
	v := af.addSession(t, rescue.ApplicationWorkloadExec, open, testDevice, exp)
	_, out, _ := a.approve("", "show", v.ID)
	hasAll(t, "show session", out, "session workload-exec for user:u1 on device "+testDevice+", targets ", "client key hybrid SHA256:",
		"the approval never outlives it", "one approval opens one session", "grant time left: ")
	code, out, e := a.approve("yes\n", "sign", v.ID, "--ttl", "1h")
	if code != 0 || af.item(v.ID).State != "approved" || !strings.Contains(out, "Approve 1 session (valid 1h0m0s, never past the earliest grant's end)") {
		t.Fatalf("sign: %d %s %s", code, out, e)
	}
	st, err := core.ParseStatement(af.uploads[0].Statement)
	if err != nil || st.Expires > exp {
		t.Fatalf("statement ends %d after the grant %d (%v)", st.Expires, exp, err)
	}

	// A customer grant decodes with the platform's grant decoder.
	fopen, fexp := sessionOpen(t, grant.ApplicationWorkloadForward, testDevice, now, 10*time.Minute)
	fv := af.addSession(t, grant.ApplicationWorkloadForward, fopen, testDevice, fexp)
	_, out, _ = a.approve("", "show", fv.ID)
	hasAll(t, "forward", out, "session workload-forward for user:u1 on device "+testDevice+", targets web")

	// Expired grant: the API still lists the item, this machine refuses it.
	old, oexp := sessionOpen(t, rescue.ApplicationAdminSSH, testDevice, now.Add(-2*time.Hour), 10*time.Minute)
	ov := af.addSession(t, rescue.ApplicationAdminSSH, old, testDevice, oexp)
	af.mu.Lock()
	ov.ExpiresAt = now.Add(time.Hour)
	af.mu.Unlock()
	code, out, _ = a.approve("yes\n", "sign", ov.ID)
	if code == 0 || !strings.Contains(out, "the grant expired at") || af.item(ov.ID).State != "pending" {
		t.Fatalf("expired: %d %s", code, out)
	}

	// The grant names another device than the API says.
	other, xexp := sessionOpen(t, rescue.ApplicationWorkloadExec, "aaaaaaaa-0000-4000-8000-000000000009", now, 10*time.Minute)
	xv := af.addSession(t, rescue.ApplicationWorkloadExec, other, testDevice, xexp)
	// The API names another application than the grant.
	app, aexp := sessionOpen(t, rescue.ApplicationAdminDebug, testDevice, now, 10*time.Minute)
	av := af.addSession(t, rescue.ApplicationWorkloadExec, app, testDevice, aexp)
	// The content hash is not sha256 of the grant.
	cv := af.addSession(t, rescue.ApplicationWorkloadExec, open, testDevice, exp)
	af.mu.Lock()
	cv.ContentHash = hex.EncodeToString(bytes.Repeat([]byte{1}, 32))
	af.mu.Unlock()
	for _, x := range []*pendingView{xv, av, cv} {
		code, out, _ := a.approve("yes\n", "sign", x.ID)
		if code == 0 || !strings.Contains(out, "MISMATCH") || af.item(x.ID).State != "pending" {
			t.Fatalf("%s: %d %s", x.ID, code, out)
		}
	}
	checkNoSeeds(t, af.d, []machine{a}, nil)
}

// Policy: trust and session are never signed without their section; the
// session rules match application, principal and every target; the trust
// rule signs only the content approved last for the device unless changes
// are allowed.
func TestApprovePolicyTrustSession(t *testing.T) {
	now := time.Now()
	open, _ := sessionOpen(t, rescue.ApplicationWorkloadExec, testDevice, now, 10*time.Minute)
	sess := func() *checkedItem {
		v := mkView(core.ClassSession, "ew.workload-exec", kindBody, open, testDevice, testFleet)
		_, _, g, _ := core.SplitSessionOpen(open)
		c := core.SessionContent(g)
		l, _ := core.Leaf(core.ClassSession, testDevice, v.SubjectClass, c)
		v.ContentHash, v.Leaf, v.Subject = hex.EncodeToString(c[:]), hex.EncodeToString(l[:]), "cmd."+testDevice+".ew.open"
		return checkItem(v, testOrg)
	}
	trust := func(base string) *checkedItem {
		view, _ := core.TrustView(trustReply(t, "https://hub.example.test"))
		v := mkView(core.ClassTrust, core.SubjectOnboard, kindTrust, view, testDevice, testFleet)
		c, _ := core.TrustContent(view)
		l, _ := core.Leaf(core.ClassTrust, testDevice, core.SubjectOnboard, c)
		v.ContentHash, v.Leaf, v.Subject = hex.EncodeToString(c[:]), hex.EncodeToString(l[:]), "device-auth/v2/onboard"
		ci := checkItem(v, testOrg)
		if ci.trust != nil {
			ci.trust.base = base
		}
		return ci
	}
	const head = `{"schema":"admiral.approve-policy/v1","fleets":["*"],"max_batch":5,`
	none := testPolicy(t, head+`"command":{"operations":{"device.control":["reboot"]}}}`)
	sp := testPolicy(t, head+`"session":{"applications":["workload-exec"],"principals":["user:u1"],"targets":["*"]}}`)
	other := testPolicy(t, head+`"session":{"applications":["admin-ssh"],"principals":["*"],"targets":["*"]}}`)
	who := testPolicy(t, head+`"session":{"applications":["*"],"principals":["service_account:ci"],"targets":["*"]}}`)
	tgt := testPolicy(t, head+`"session":{"applications":["*"],"principals":["*"],"targets":["web"]}}`)
	same := testPolicy(t, head+`"trust":{}}`)
	changes := testPolicy(t, head+`"trust":{"allow_changes":true,"lifetime":"720h"}}`)
	if changes.ttlFor(core.ClassTrust) != 720*time.Hour || sp.ttlFor(core.ClassSession) != time.Hour {
		t.Errorf("ttl %v", changes.ttl)
	}
	for _, tc := range []struct {
		name string
		p    *approvePolicy
		ci   *checkedItem
		want string
	}{
		{"session by default", none, sess(), `"session"`},
		{"trust by default", none, trust("same"), `"trust"`},
		{"session allowed", sp, sess(), ""},
		{"application", other, sess(), `"session.applications"`},
		{"principal", who, sess(), `"session.principals"`},
		{"target", tgt, sess(), `"session.targets"`},
		{"trust same", same, trust("same"), ""},
		{"trust changed", same, trust("changed"), `"trust.allow_changes"`},
		{"trust first", same, trust("first"), `"trust.allow_changes"`},
		{"trust not compared", changes, trust(""), `"trust"`},
		{"trust changed allowed", changes, trust("changed"), ""},
		{"trust first allowed", changes, trust("first"), ""},
	} {
		if !tc.ci.ok() {
			t.Fatalf("%s: item does not check: %v %s", tc.name, tc.ci.problems, tc.ci.refusal)
		}
		got := tc.p.allow(tc.ci, now)
		if (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
	for name, bad := range map[string]string{
		"empty applications": head + `"session":{"applications":[],"principals":["*"],"targets":["*"]}}`,
		"unknown app":        head + `"session":{"applications":["shell"],"principals":["*"],"targets":["*"]}}`,
		"principal":          head + `"session":{"applications":["*"],"principals":["bob"],"targets":["*"]}}`,
		"wildcard":           head + `"session":{"applications":["*"],"principals":["*","user:x"],"targets":["*"]}}`,
		"session lifetime":   head + `"session":{"applications":["*"],"principals":["*"],"targets":["*"],"lifetime":"2h"}}`,
		"trust unknown":      head + `"trust":{"allow":true}}`,
	} {
		if _, err := parsePolicy([]byte(bad)); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
}

// approve watch signs session and trust items only as the policy allows,
// records the trust baseline, and after a failed upload sends the journaled
// statement again instead of signing a second one.
func TestApproveWatchTrustSession(t *testing.T) {
	af := newApproveFake(t)
	a := newMachine(t)
	keySet(t, 1, a)
	now := time.Now()
	open, exp := sessionOpen(t, rescue.ApplicationWorkloadExec, testDevice, now, 10*time.Minute)
	sv := af.addSession(t, rescue.ApplicationWorkloadExec, open, testDevice, exp)
	tv := af.addTrust(t, trustReply(t, "https://hub.example.test"), testDevice)
	pol := writePolicy(t, `{"schema":"admiral.approve-policy/v1","fleets":["*"],"max_batch":5,
		"session":{"applications":["workload-exec"],"principals":["user:u1"],"targets":["*"]},"trust":{}}`)
	af.mu.Lock()
	af.putFail = 1
	af.mu.Unlock()
	watchFor(t, 2)
	code, out, e := a.approve("", "watch", "--policy", pol, "--interval", "1ms")
	if code != 0 {
		t.Fatalf("watch: %d %s %s", code, out, e)
	}
	hasAll(t, "watch", out, tv.ID+" "+testDevice+` trust/onboard refused by policy rule "trust.allow_changes": this machine approved no trust content for the device yet`,
		sv.ID+" "+testDevice+" session/ew.workload-exec uploaded again (journaled approval, not signed twice)")
	// One statement signed and journaled; the 503 lost the first upload, the
	// second round sent the journaled one.
	jb, _ := os.ReadFile(journalPath(a.keys, testOrg))
	if af.item(sv.ID).State != "approved" || len(af.uploads) != 1 || bytes.Count(jb, []byte("\n")) != 1 {
		t.Fatalf("session: %s, %d uploads, journal %q", af.item(sv.ID).State, len(af.uploads), jb)
	}
	// A person signs the first trust content; the same content asked again
	// is then the watcher's to sign.
	if code, out, e := a.approve("yes\n", "sign", tv.ID); code != 0 {
		t.Fatalf("sign trust: %d %s %s", code, out, e)
	}
	again := af.addTrust(t, trustReply(t, "https://hub.example.test"), testDevice)
	watchFor(t, 1)
	_, out, _ = a.approve("", "watch", "--policy", pol, "--interval", "1ms")
	hasAll(t, "watch again", out, again.ID+" "+testDevice+" trust/onboard signed, approval")
	checkNoSeeds(t, af.d, []machine{a}, []string{journalPath(a.keys, testOrg), trustBaselinePath(a.keys, testOrg, testDevice)})
}

// The list usage line once named three classes while the flag took five.
func TestApproveListUsageNamesEveryClass(t *testing.T) {
	var list *cobra.Command
	for _, c := range (&Env{}).approveGroup().Commands() {
		if c.Name() == "list" {
			list = c
		}
	}
	if list == nil {
		t.Fatal("no approve list command")
	}
	for _, cl := range approveClasses {
		if !strings.Contains(list.Use, cl) || !strings.Contains(list.Flag("class").Usage, cl) {
			t.Errorf("class %q missing from usage %q or flag help %q", cl, list.Use, list.Flag("class").Usage)
		}
	}
}
