package cli

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	core "github.com/qdynamicsco/admrl-core/api/orgcontrol"
	"github.com/spf13/cobra"
)

// ctlFake implements the customer-held control routes as the backend does:
// key sets verified with admrl-core, delegations against the newest set,
// the read-back and the fleet switch.
type ctlFake struct {
	t        *testing.T
	mu       sync.Mutex
	sets     map[string][]core.SignedKeySet
	dels     map[string]map[string][]byte
	policies map[string]*fakePolicy
	devices  []map[string]any
	puts     []string // bodies of every PUT
	// docs, when set, makes the first upload of a name need an
	// acknowledgement of this documentation version (the 2026-12-19 API).
	docs string
}

type fakePolicy struct {
	RequireTPM               bool    `json:"require_tpm"`
	RequireSecureBoot        bool    `json:"require_secure_boot"`
	RequireDiskEncryption    bool    `json:"require_disk_encryption"`
	RequireRecoveryKeyEscrow bool    `json:"require_recovery_key_escrow"`
	Control                  *string `json:"control,omitempty"`
}

func newCtlFake(t *testing.T) (*docAPI, *ctlFake) {
	d := newDocAPI(t)
	d.devicesByName() // fleets "prod" (testFleet2) and "staging" (testFleet)
	none := ""
	f := &ctlFake{t: t, sets: map[string][]core.SignedKeySet{}, dels: map[string]map[string][]byte{},
		policies: map[string]*fakePolicy{testFleet: {RequireTPM: true, RequireDiskEncryption: true, Control: &none}}}
	d.fallback = f.serve
	return d, f
}

var fakeReasons = []struct {
	err  error
	code string
}{
	{core.ErrMalformed, "malformed"}, {core.ErrOrg, "org"}, {core.ErrVersion, "version"}, {core.ErrThreshold, "threshold"},
	{core.ErrPrevious, "previous"}, {core.ErrRevoked, "revoked"}, {core.ErrDelegThreshold, "delegation_threshold"},
	{core.ErrSetVersion, "set_version"},
}

func refuse422(w http.ResponseWriter, err error) {
	code := "other"
	for _, r := range fakeReasons {
		if errors.Is(err, r.err) {
			code = r.code
			break
		}
	}
	reply(w, 422, err.Error(), map[string]string{"error_code": code})
}

func (f *ctlFake) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("X-Organization-ID") != testOrg || r.Header.Get("Authorization") != "Bearer admrl_cli_t" {
		reply(w, 400, "org or token missing", nil)
		return
	}
	body, _ := io.ReadAll(r.Body)
	if r.Method == http.MethodPut {
		f.puts = append(f.puts, string(body))
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1/"), "/")
	if len(parts) == 3 && parts[0] == "fleets" && parts[2] == "security-policy" {
		f.policy(w, r, parts[1], body)
		return
	}
	if len(parts) < 3 || parts[0] != "control" || parts[1] != "sets" {
		reply(w, 404, "no route", nil)
		return
	}
	ctl := testOrg
	if parts[2] != "default" {
		ctl += ":" + parts[2]
	}
	sets := f.sets[ctl]
	switch {
	case len(parts) == 3 && r.Method == http.MethodGet:
		if len(sets) == 0 {
			reply(w, 404, "Not found", nil)
			return
		}
		reply(w, 200, "Success", f.setView(ctl))
	case len(parts) == 3 && r.Method == http.MethodPut:
		f.putSet(w, ctl, body)
	case len(parts) == 4 && parts[3] == "chain":
		from, _ := strconv.Atoi(r.URL.Query().Get("from"))
		if from < 1 || from > len(sets) {
			reply(w, 404, "Not found", nil)
			return
		}
		to := min(len(sets), from+core.MaxChain-1)
		b, err := core.EncodeChain(&core.Chain{Sets: sets[from-1 : to]})
		if err != nil {
			f.t.Fatal(err)
		}
		reply(w, 200, "Success", map[string]any{"control_id": ctl, "from": from, "to": to, "newest": len(sets), "chain": b})
	case len(parts) == 4 && parts[3] == "delegations":
		out := []map[string]any{}
		for id := range f.dels[ctl] {
			out = append(out, f.delegationView(ctl, id, false))
		}
		reply(w, 200, "Success", out)
	case len(parts) == 5 && parts[3] == "delegations" && r.Method == http.MethodGet:
		if f.dels[ctl][parts[4]] == nil {
			reply(w, 404, "Not found", nil)
			return
		}
		reply(w, 200, "Success", f.delegationView(ctl, parts[4], true))
	case len(parts) == 5 && parts[3] == "delegations" && r.Method == http.MethodPut:
		f.putDelegation(w, ctl, parts[4], body)
	case len(parts) == 4 && parts[3] == "devices":
		f.readBack(w, r, ctl)
	default:
		reply(w, 404, "no route", nil)
	}
}

func (f *ctlFake) newest(ctl string) *core.KeySet {
	sets := f.sets[ctl]
	ks, err := core.ParseKeySet(sets[len(sets)-1].Doc)
	if err != nil {
		f.t.Fatal(err)
	}
	return ks
}

func (f *ctlFake) setView(ctl string) map[string]any {
	sets := f.sets[ctl]
	ks := f.newest(ctl)
	var signers []map[string]any
	for _, s := range ks.Signers {
		signers = append(signers, map[string]any{"kid": s.KID, "keys": []map[string]string{
			{"alg": s.Keys[0].Alg, "fingerprint": keyFP(s.Keys[0])}, {"alg": s.Keys[1].Alg, "fingerprint": keyFP(s.Keys[1])}}})
	}
	return map[string]any{"control_id": ctl, "name": "default", "version": ks.Version, "mode": ks.Enforce, "threshold": ks.Threshold,
		"signers": signers, "fingerprint": docFP(sets[len(sets)-1].Doc), "revoked_delegations": ks.RevokedDelegations}
}

func (f *ctlFake) putSet(w http.ResponseWriter, ctl string, body []byte) {
	var req struct {
		Chain           []byte `json:"chain"`
		Acknowledgement *struct {
			DocsVersion string `json:"docs_version"`
		} `json:"acknowledgement"`
	}
	if decodeStrictJSON(body, &req) != nil || (f.docs == "" && req.Acknowledgement != nil) {
		reply(w, 400, "bad body", nil)
		return
	}
	if ack := req.Acknowledgement; f.docs != "" && len(f.sets[ctl]) == 0 && (ack == nil || ack.DocsVersion != f.docs) {
		reply(w, 422, "Read the docs", map[string]string{"error_code": "acknowledgement_required", "docs_url": "https://docs.example/control", "docs_version": f.docs})
		return
	}
	c, err := core.ParseChain(req.Chain)
	if err != nil {
		refuse422(w, err)
		return
	}
	first, _ := core.ParseKeySet(c.Sets[0].Doc)
	if first.Org != ctl {
		reply(w, 422, "control id", map[string]string{"error_code": "control_id"})
		return
	}
	stored := f.sets[ctl]
	var from *core.KeySet
	if len(stored) == 0 {
		if first.Version != 1 {
			reply(w, 422, "history", map[string]string{"error_code": "history"})
			return
		}
		if from, err = core.VerifyFirst(c.Sets[0].Doc, c.Sets[0].Signatures); err != nil {
			refuse422(w, err)
			return
		}
	} else {
		for i, el := range c.Sets {
			if v := int(first.Version) + i; v <= len(stored) && !bytes.Equal(stored[v-1].Doc, el.Doc) {
				reply(w, 409, "conflict", map[string]string{"error_code": "conflict"})
				return
			}
		}
		from = f.newest(ctl)
	}
	if _, err := core.Advance(from, req.Chain); err != nil {
		refuse422(w, err)
		return
	}
	var added []int
	for i, el := range c.Sets {
		if v := int(first.Version) + i; v > len(stored) {
			stored = append(stored, el)
			added = append(added, v)
		}
	}
	f.sets[ctl] = stored
	out := f.setView(ctl)
	out["stored"] = added
	reply(w, 200, "Key set stored", out)
}

func (f *ctlFake) delegationView(ctl, id string, withBytes bool) map[string]any {
	var sd core.SignedDelegation
	_ = cbor.Unmarshal(f.dels[ctl][id], &sd)
	d, _ := core.ParseDelegation(sd.Doc)
	v := map[string]any{"id": id, "control_id": ctl, "delegate": d.Delegate.KID, "classes": d.Classes, "scope": d.Scope,
		"set_version": d.SetVersion, "not_before": d.NotBefore, "not_after": d.NotAfter,
		"expired": !time.Now().Before(d.NotAfter), "revoked": f.newest(ctl).Revoked(id), "created_at": time.Now()}
	if withBytes {
		v["delegation"] = f.dels[ctl][id]
	}
	return v
}

func (f *ctlFake) putDelegation(w http.ResponseWriter, ctl, id string, body []byte) {
	var req struct {
		Delegation []byte `json:"delegation"`
	}
	if decodeStrictJSON(body, &req) != nil {
		reply(w, 400, "bad body", nil)
		return
	}
	sd, err := parseSignedDelegation(req.Delegation)
	if err != nil {
		refuse422(w, core.ErrMalformed)
		return
	}
	d, err := core.VerifyDelegation(f.newest(ctl), sd.Doc, sd.Signatures)
	if err != nil {
		refuse422(w, err)
		return
	}
	if d.ID != id {
		reply(w, 422, "id", map[string]string{"error_code": "delegation_id"})
		return
	}
	if f.dels[ctl] == nil {
		f.dels[ctl] = map[string][]byte{}
	}
	f.dels[ctl][id] = req.Delegation
	reply(w, 201, "Delegation stored", f.delegationView(ctl, id, false))
}

func (f *ctlFake) readBack(w http.ResponseWriter, r *http.Request, ctl string) {
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	page, limit = max(page, 1), max(limit, 1)
	fleets := []string{}
	for id, p := range f.policies {
		if p.Control != nil && *p.Control == ctl {
			fleets = append(fleets, id)
		}
	}
	var devs []map[string]any
	for _, d := range f.devices {
		for _, fl := range fleets {
			if d["fleet_id"] == fl {
				devs = append(devs, d)
			}
		}
	}
	lo, hi := min(len(devs), (page-1)*limit), min(len(devs), page*limit)
	reply(w, 200, "Success", map[string]any{"control_id": ctl, "newest": len(f.sets[ctl]), "fleets": fleets,
		"devices":    append([]map[string]any{}, devs[lo:hi]...),
		"pagination": map[string]any{"page": page, "limit": limit, "total": len(devs), "totalPages": (len(devs) + limit - 1) / limit}})
}

func (f *ctlFake) policy(w http.ResponseWriter, r *http.Request, fleet string, body []byte) {
	p := f.policies[fleet]
	if p == nil {
		reply(w, 404, "Not found", nil)
		return
	}
	if r.Method == http.MethodPut {
		var req fakePolicy
		if decodeStrictJSON(body, &req) != nil {
			reply(w, 400, "bad body", nil)
			return
		}
		if req.Control != nil && *req.Control != "" && len(f.sets[*req.Control]) == 0 {
			reply(w, 422, "unknown", map[string]string{"error_code": "unknown_control"})
			return
		}
		if req.Control == nil {
			req.Control = p.Control
		}
		*p = req
	}
	reply(w, 200, "Success", map[string]any{"fleet_id": fleet, "require_tpm": p.RequireTPM, "require_secure_boot": p.RequireSecureBoot,
		"require_disk_encryption": p.RequireDiskEncryption, "require_recovery_key_escrow": p.RequireRecoveryKeyEscrow,
		"workload_host_access": nil, "identity": "", "control": *p.Control, "enforced": true, "can_manage": true})
}

// ---- helpers ----

func cliIn(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(args, io.NopCloser(strings.NewReader(stdin)), &out, &errb)
	return code, out.String(), errb.String()
}

// machine is one signer's computer: its own keys directory.
type machine struct {
	t    *testing.T
	keys string
	log  *strings.Builder // every output
}

func newMachine(t *testing.T) machine {
	return machine{t: t, keys: filepath.Join(t.TempDir(), "keys"), log: &strings.Builder{}}
}

func (m machine) run(stdin string, args ...string) (int, string, string) {
	m.t.Helper()
	code, out, e := cliIn(m.t, stdin, append(append([]string{"control"}, args...), "--keys", m.keys)...)
	m.log.WriteString(out + e)
	return code, out, e
}

func (m machine) ok(args ...string) string {
	m.t.Helper()
	code, out, e := m.run("", args...)
	if code != 0 {
		m.t.Fatalf("%v: exit %d\nstdout: %s\nstderr: %s", args, code, out, e)
	}
	return out + e
}

// signer makes a signer on m and returns its public file.
func (m machine) signer(work, kid string) string {
	m.t.Helper()
	p := filepath.Join(work, kid+".signer.json")
	m.ok("signer", "new", "--kid", kid, "--out", p)
	return p
}

// seeds returns the private seeds of every key on m, raw and as written.
func (m machine) seeds() [][]byte {
	m.t.Helper()
	var out [][]byte
	ents, _ := os.ReadDir(m.keys)
	for _, en := range ents {
		if !strings.HasSuffix(en.Name(), ".key") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(m.keys, en.Name()))
		if err != nil {
			m.t.Fatal(err)
		}
		var kf map[string]string
		if err := json.Unmarshal(b, &kf); err != nil {
			m.t.Fatal(err)
		}
		for _, f := range []string{"ed25519_seed", "ml_dsa_87_seed"} {
			raw, err := base64.RawURLEncoding.DecodeString(kf[f])
			if err != nil || len(raw) != 32 {
				m.t.Fatalf("%s %s: %v", en.Name(), f, err)
			}
			out = append(out, raw, []byte(kf[f]), []byte(base64.StdEncoding.EncodeToString(raw)), []byte(hex.EncodeToString(raw)))
		}
	}
	return out
}

func hasAll(t *testing.T, what, s string, wants ...string) {
	t.Helper()
	for _, w := range wants {
		if !strings.Contains(s, w) {
			t.Errorf("%s: missing %q in:\n%s", what, w, s)
		}
	}
}

// ---- the flow ----

// Three signers on three machines run a 2-of-3 key set from version 1 to a
// change, a delegation, the read-back and the device file. No private key
// byte reaches the API or the output.
func TestControlFlow(t *testing.T) {
	d, f := newCtlFake(t)
	work := t.TempDir()
	a, b, c, dm, fresh := newMachine(t), newMachine(t), newMachine(t), newMachine(t), newMachine(t)
	alice, bob, carol, dave := a.signer(work, "alice"), b.signer(work, "bob"), c.signer(work, "carol"), dm.signer(work, "dave")

	// Version 1, signed on two machines.
	p1 := filepath.Join(work, "v1.json")
	out := a.ok("init", "--threshold", "2", "--signer", alice, "--signer", bob, "--signer", carol, "--out", p1)
	hasAll(t, "init", out, "Key set "+testOrg+", version 1", "2 of 3 signers", "alice", "carol")
	out = a.ok("sign", p1)
	hasAll(t, "sign alice", out, "Signed by alice. version 1: 1 of 2 needed (alice)", "Pass ")
	before, _ := os.ReadFile(p1)
	hasAll(t, "sign again", a.ok("sign", p1), "Already signed by alice")
	if again, _ := os.ReadFile(p1); !bytes.Equal(before, again) {
		t.Error("signing twice changed the file")
	}
	if code, _, e := a.run("", "submit", p1); code != 1 || !strings.Contains(e, "not enough signatures yet") || len(f.puts) != 0 {
		t.Fatalf("submit with one signature: %d %q, %d PUTs", code, e, len(f.puts))
	}
	hasAll(t, "sign bob", b.ok("sign", p1), "2 of 2 needed (alice, bob)", "Enough signatures")
	out = a.ok("submit", p1)
	hasAll(t, "submit v1", out, "Stored version 1 of "+testOrg)
	if len(f.sets[testOrg]) != 1 {
		t.Fatalf("stored %d versions", len(f.sets[testOrg]))
	}

	// The fleet switch keeps the policy's booleans.
	hasAll(t, "follow", a.ok("follow", "staging"), "Fleet staging follows "+testOrg+": version 1, mode observe")
	if p := f.policies[testFleet]; *p.Control != testOrg || !p.RequireTPM || !p.RequireDiskEncryption || p.RequireSecureBoot {
		t.Fatalf("policy after follow: %+v", p)
	}

	// Version 2 adds dave; carol signs on a machine with no chain; bob
	// submits from a machine that first takes the API's history.
	p2 := filepath.Join(work, "v2.json")
	out = a.ok("change", "--add-signer", dave, "--out", p2)
	hasAll(t, "change", out, "version 2", "replaces", "verified against this machine's chain", "added   dave", "kept    alice", "2 of 3 -> 2 of 4")
	a.ok("sign", p2)
	out = c.ok("sign", p2)
	hasAll(t, "carol", out, "taken from the proposal file", "current set (version 1): 2 of 2 needed (alice, carol); new set (version 2): 2 of 2 needed (alice, carol)")
	out = b.ok("submit", p2)
	hasAll(t, "submit v2", out, "Stored version 2")
	hasAll(t, "adopt", out, "this machine had no chain of "+testOrg+": took the API's versions 1-1")
	if len(f.sets[testOrg]) != 2 {
		t.Fatalf("stored %d versions", len(f.sets[testOrg]))
	}

	// A delegation to dave for the staging fleet.
	p3 := filepath.Join(work, "deleg.json")
	out = a.ok("delegate", "new", "--delegate", dave, "--classes", "config,command", "--scope", "staging", "--days", "30", "--out", p3)
	hasAll(t, "delegate", out, "Delegation ", "command, config", "fleets "+testFleet, "key set      version 2")
	a.ok("sign", p3)
	hasAll(t, "deleg sign b", b.ok("sign", p3), "verified against your local chain", "key set version 2: 2 of 2 needed")
	hasAll(t, "deleg submit", a.ok("submit", p3), "Stored delegation", "dave may approve command, config for fleets "+testFleet)
	if len(f.dels[testOrg]) != 1 {
		t.Fatalf("delegations stored: %d", len(f.dels[testOrg]))
	}
	var delID string
	for id := range f.dels[testOrg] {
		delID = id
	}
	hasAll(t, "delegate show", a.ok("delegate", "show", delID), "verified against your local chain (key set version 2)", "state        live")
	hasAll(t, "delegate list", a.ok("delegate", "list"), delID, "dave", "live")

	// Status: verified on a machine with the chain, not on a fresh one.
	out = a.ok("status")
	hasAll(t, "status", out, "Version      2   verified against your local chain", "Threshold    2 of 4 signers", testFleet, delID, "live")
	out = fresh.ok("status")
	hasAll(t, "status fresh", out, "as the API says, not verified locally")
	if _, err := os.Stat(filepath.Join(fresh.keys, "chains")); err == nil {
		t.Error("status stored a first copy")
	}
	var st ctlStatusOut
	if err := json.Unmarshal([]byte(a.ok("status", "--json")), &st); err != nil || !st.Verified || st.Version != 2 || len(st.Delegations) != 1 {
		t.Fatalf("status json: %v %+v", err, st)
	}

	// Read-back: one device right, one with another fingerprint.
	fp2 := docFP(f.sets[testOrg][1].Doc)
	f.devices = []map[string]any{
		{"device_id": testDevice, "name": "edge-1", "fleet_id": testFleet, "agent_too_old": false, "microcontroller": false, "conditions": []any{},
			"reported": map[string]any{"org": testOrg, "set_version": 2, "fingerprint": fp2, "mode": "observe", "refused": map[string]int{"config": 3}}},
		{"device_id": "aaaaaaaa-0000-4000-8000-000000000009", "name": "edge-2", "fleet_id": testFleet, "agent_too_old": false, "microcontroller": false,
			"conditions": []any{map[string]string{"type": "ControlKeySetRefused", "status": "True"}},
			"reported":   map[string]any{"org": testOrg, "set_version": 2, "fingerprint": strings.Repeat("ab", 32), "mode": "observe"}},
		{"device_id": "aaaaaaaa-0000-4000-8000-00000000000a", "name": "edge-3", "fleet_id": testFleet, "agent_too_old": true, "microcontroller": false,
			"conditions": []any{}, "reported": nil, "trust_pending": "0c5e4b1a-1f2d-4e5f-8a9b-0000000000bb"},
	}
	code, out, e := a.run("", "verify")
	if code != 1 || !strings.Contains(e, "1 device(s) report another key set") {
		t.Fatalf("verify: %d %s %s", code, out, e)
	}
	hasAll(t, "verify", out, "edge-1", "match", "config=3", "edge-2", "wrong_fingerprint", "ControlKeySetRefused", "edge-3", "none", "agent too old",
		"Trust material for edge-3 waits for approval (item 0c5e4b1a-1f2d-4e5f-8a9b-0000000000bb; the device takes it within about 10 minutes): admrl approve sign 0c5e4b1a-1f2d-4e5f-8a9b-0000000000bb --name default")
	if strings.Count(out, "waits for approval") != 1 {
		t.Errorf("trust pending lines: %s", out)
	}
	code, out, _ = a.run("", "verify", "--json")
	var vr struct {
		Devices    []verifyRow `json:"devices"`
		Mismatches int         `json:"mismatches"`
	}
	if err := json.Unmarshal([]byte(out), &vr); code != 1 || err != nil || vr.Mismatches != 1 || len(vr.Devices) != 3 || vr.Devices[1].Result != "wrong_fingerprint" ||
		vr.Devices[2].TrustPending != "0c5e4b1a-1f2d-4e5f-8a9b-0000000000bb" || vr.Devices[0].TrustPending != "" {
		t.Fatalf("verify json: %d %v %+v", code, err, vr)
	}
	f.devices = f.devices[:1]
	a.ok("verify")

	// The device file.
	file := filepath.Join(work, "org-control.cbor")
	hasAll(t, "export", a.ok("export", "--out", file), "versions 1-2", "fingerprint "+fp2)
	chain, _ := os.ReadFile(file)
	if ks, err := core.Advance(nil, chain); err != nil || ks.Version != 2 || docFP(ks.Bytes()) != fp2 {
		t.Fatalf("exported chain: %v", err)
	}

	// No private key byte in any upload, any request or any output.
	var seeds [][]byte
	for _, m := range []machine{a, b, c, dm} {
		seeds = append(seeds, m.seeds()...)
	}
	if len(seeds) != 4*2*4 {
		t.Fatalf("%d seed forms", len(seeds))
	}
	var hay [][]byte
	for _, r := range d.reqs {
		hay = append(hay, []byte(r.Body))
		var m map[string][]byte // decoded chain and delegation fields
		if json.Unmarshal([]byte(r.Body), &m) == nil {
			for _, v := range m {
				hay = append(hay, v)
			}
		}
	}
	for _, m := range []machine{a, b, c, dm, fresh} {
		hay = append(hay, []byte(m.log.String()))
	}
	for _, p := range []string{p1, p2, p3, file, alice, bob, carol, dave} {
		b, _ := os.ReadFile(p)
		hay = append(hay, b)
	}
	for _, h := range hay {
		for _, s := range seeds {
			if bytes.Contains(h, s) {
				t.Fatalf("private key material found in an upload, request or file")
			}
		}
	}
	if len(f.puts) < 4 {
		t.Fatalf("only %d uploads checked", len(f.puts))
	}
}

// ---- refusals ----

// A backend that serves another history than the local chain is refused
// and nothing is taken.
func TestControlForkRefused(t *testing.T) {
	_, f := newCtlFake(t)
	work := t.TempDir()
	a, x := newMachine(t), newMachine(t)
	alice := a.signer(work, "alice")
	p1 := filepath.Join(work, "v1.json")
	a.ok("init", "--threshold", "1", "--signer", alice, "--out", p1)
	a.ok("sign", p1)
	a.ok("submit", p1)

	// Someone else's history, served in place of ours: its own v1 and v2.
	mallory := x.signer(work, "mallory")
	q1 := filepath.Join(work, "m1.json")
	f.sets = map[string][]core.SignedKeySet{}
	x.ok("init", "--threshold", "1", "--signer", mallory, "--out", q1)
	x.ok("sign", q1)
	x.ok("submit", q1)
	x.ok("change", "--mode", "observe", "--threshold", "1", "--out", filepath.Join(work, "m2.json"))
	x.ok("sign", filepath.Join(work, "m2.json"))
	x.ok("submit", filepath.Join(work, "m2.json"))

	for _, args := range [][]string{{"status"}, {"verify"}, {"export", "--out", filepath.Join(work, "x.cbor")}, {"follow", "staging"}} {
		code, _, e := a.run("", args...)
		if code != 1 || !strings.Contains(e, "REFUSED: the API serves a key set history for "+testOrg) {
			t.Errorf("%v: %d %q", args, code, e)
		}
	}
	if _, err := os.Stat(filepath.Join(work, "x.cbor")); err == nil {
		t.Error("export wrote a file")
	}
	lc, err := loadChain(a.keys, testOrg)
	if err != nil || lc.set.Version != 1 || lc.set.Signers[0].KID != "alice" {
		t.Fatalf("local chain changed: %v", err)
	}
	if *f.policies[testFleet].Control != "" {
		t.Error("follow went through")
	}

	// A backend that only lost versions (behind, same history) is not a fork.
	f.sets[testOrg] = nil
	code, _, e := a.run("", "status")
	if code != 0 || !strings.Contains(e, "the API holds no key set for "+testOrg) {
		t.Errorf("status with an empty API: %d %q", code, e)
	}
}

// A revoked delegation shows as revoked; an API that lost versions but
// holds the same history is behind, not a fork; one that holds another
// version 1 is a fork.
func TestControlRevokeAndBehind(t *testing.T) {
	_, f := newCtlFake(t)
	work := t.TempDir()
	a, x := newMachine(t), newMachine(t)
	alice, eve := a.signer(work, "alice"), x.signer(work, "eve")
	step := func(args ...string) {
		p := filepath.Join(work, strconv.Itoa(len(f.puts))+".json")
		a.ok(append(args, "--out", p)...)
		a.ok("sign", p)
		a.ok("submit", p)
	}
	step("init", "--threshold", "1", "--signer", alice)
	step("delegate", "new", "--delegate", eve, "--classes", "release", "--scope", "*", "--days", "1")
	var id string
	for k := range f.dels[testOrg] {
		id = k
	}
	step("change", "--revoke", id)
	hasAll(t, "list", a.ok("delegate", "list"), id, "eve", "release", "*", "revoked")
	var list []delegationView
	if err := json.Unmarshal([]byte(a.ok("delegate", "list", "--json")), &list); err != nil || len(list) != 1 || !list[0].Revoked || list[0].Expired {
		t.Fatalf("list json: %v %+v", err, list)
	}
	hasAll(t, "show", a.ok("delegate", "show", id), "NOT VALID against your verified key set version 2", "revoked")

	f.sets[testOrg] = f.sets[testOrg][:1]
	code, out, e := a.run("", "status")
	if code != 0 || !strings.Contains(e, "the API holds version 1 of "+testOrg+"; this machine holds version 2") || !strings.Contains(out, "Version      2") {
		t.Fatalf("behind: %d %s %s", code, out, e)
	}
	ks, _ := core.ParseKeySet(f.sets[testOrg][0].Doc)
	ks.NotBefore = ks.NotBefore.Add(time.Second)
	doc, _ := core.EncodeKeySet(ks)
	f.sets[testOrg] = []core.SignedKeySet{{Doc: doc, Signatures: f.sets[testOrg][0].Signatures}}
	if code, _, e := a.run("", "status"); code != 1 || !strings.Contains(e, "REFUSED") || !strings.Contains(e, "another document for version 1") {
		t.Fatalf("fork while behind: %d %s", code, e)
	}
}

// Turning enforcement on asks for the key set name and says what cannot
// be undone; a wrong answer writes and signs nothing.
func TestControlEnforceConfirmation(t *testing.T) {
	_, _ = newCtlFake(t)
	work := t.TempDir()
	a := newMachine(t)
	alice := a.signer(work, "alice")
	p1 := filepath.Join(work, "v1.json")
	a.ok("init", "--threshold", "1", "--signer", alice, "--out", p1)
	a.ok("sign", p1)
	a.ok("submit", p1)

	p2 := filepath.Join(work, "v2.json")
	code, _, e := a.run("yes\n", "change", "--mode", "enforce", "--out", p2)
	if code != 1 || !strings.Contains(e, "not confirmed") {
		t.Fatalf("wrong answer: %d %q", code, e)
	}
	hasAll(t, "prompt", e, "turns ENFORCEMENT on", "Admiral cannot undo this", "If fewer than 1 of its signers keep their keys, these devices can only be recovered at the device",
		"Type the key set name (default)")
	if _, err := os.Stat(p2); err == nil {
		t.Fatal("proposal written without confirmation")
	}
	if code, _, e := a.run("", "change", "--mode", "enforce", "--out", p2); code != 1 || !strings.Contains(e, "not confirmed") {
		t.Fatalf("no answer: %d %q", code, e)
	}
	if code, out, e := a.run("default\n", "change", "--mode", "enforce", "--out", p2); code != 0 || !strings.Contains(out, "observe -> enforce") {
		t.Fatalf("confirmed: %d %s %s", code, out, e)
	}
	// Signing it asks again; a wrong name leaves the file unsigned.
	before, _ := os.ReadFile(p2)
	if code, _, e := a.run("nope\n", "sign", p2); code != 1 || !strings.Contains(e, "not confirmed") {
		t.Fatalf("sign wrong answer: %d %q", code, e)
	}
	if after, _ := os.ReadFile(p2); !bytes.Equal(before, after) {
		t.Fatal("signed without confirmation")
	}
	if code, out, e := a.run("default\n", "sign", p2); code != 0 || !strings.Contains(out, "Signed by alice") {
		t.Fatalf("sign confirmed: %d %s %s", code, out, e)
	}
	a.ok("submit", p2)
	// Following an enforcing set asks too.
	if code, _, e := a.run("\n", "follow", "staging"); code != 1 || !strings.Contains(e, "Type the key set name") {
		t.Fatalf("follow enforce: %d %q", code, e)
	}
	if code, _, e := a.run("default\n", "follow", "staging"); code != 0 {
		t.Fatalf("follow confirmed: %d %q", code, e)
	}
}

// Key files and directories other users can reach are refused.
func TestControlKeyPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no mode bits")
	}
	_, _ = newCtlFake(t)
	work := t.TempDir()
	m := newMachine(t)
	p := m.signer(work, "alice")
	fi, err := os.Stat(m.keys)
	if err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("keys dir %v %v", fi.Mode(), err)
	}
	kf := filepath.Join(m.keys, "alice.key")
	if fi, _ := os.Stat(kf); fi.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode %v", fi.Mode())
	}
	prop := filepath.Join(work, "v1.json")
	m.ok("init", "--threshold", "1", "--signer", p, "--out", prop)

	if err := os.Chmod(kf, 0o640); err != nil {
		t.Fatal(err)
	}
	if code, _, e := m.run("", "sign", prop); code != 1 || !strings.Contains(e, "other users can reach it (mode 0640)") || !strings.Contains(e, "chmod 600") {
		t.Errorf("group-readable key: %d %q", code, e)
	}
	_ = os.Chmod(kf, 0o600)
	if err := os.Chmod(m.keys, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"sign", prop}, {"signer", "list"}, {"signer", "new", "--kid", "bob", "--out", filepath.Join(work, "bob.json")}} {
		if code, _, e := m.run("", args...); code != 1 || !strings.Contains(e, "other users can reach it (mode 0755)") || !strings.Contains(e, "chmod 700") {
			t.Errorf("%v with an open dir: %d %q", args, code, e)
		}
	}
	_ = os.Chmod(m.keys, 0o700)
	// A symlinked key file is refused.
	other := filepath.Join(work, "elsewhere.key")
	b, _ := os.ReadFile(kf)
	_ = os.WriteFile(other, b, 0o600)
	_ = os.Remove(kf)
	_ = os.Symlink(other, kf)
	if code, _, e := m.run("", "sign", prop); code != 1 || !strings.Contains(e, "not a regular file") {
		t.Errorf("symlinked key: %d %q", code, e)
	}
	// The keys directory may not sit in the login's config directory.
	inCfg := filepath.Join(os.Getenv("ADMRL_CONFIG_DIR"), "control")
	if code, _, e := cliIn(t, "", "control", "signer", "new", "--kid", "x", "--keys", inCfg); code != 1 || !strings.Contains(e, "inside the login's config directory") {
		t.Errorf("keys in config dir: %d %q", code, e)
	}
}

// Every refusal code of the API reads as a sentence; 409 exits 3.
func TestControlAPIErrors(t *testing.T) {
	d, _ := newCtlFake(t)
	work := t.TempDir()
	a := newMachine(t)
	alice := a.signer(work, "alice")
	p1 := filepath.Join(work, "v1.json")
	a.ok("init", "--threshold", "1", "--signer", alice, "--out", p1)
	a.ok("sign", p1)
	for code, want := range controlRefusals {
		d.on("PUT /v1/control/sets/default", func(w http.ResponseWriter, _ *http.Request) {
			reply(w, 422, "refused", map[string]string{"error_code": code})
		})
		c, _, e := a.run("", "submit", p1)
		if c != 1 || !strings.Contains(e, "refused ("+code+"): "+want) {
			t.Errorf("%s: %d %q", code, c, e)
		}
	}
	d.on("PUT /v1/control/sets/default", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, 409, "conflict", map[string]string{"error_code": "conflict"})
	})
	if c, _, e := a.run("", "submit", p1); c != 3 || !strings.Contains(e, "someone submitted a different change first") {
		t.Errorf("409: %d %q", c, e)
	}
	d.on("PUT /v1/control/sets/default", func(w http.ResponseWriter, _ *http.Request) { reply(w, 402, "enterprise_required", nil) })
	if c, _, e := a.run("", "submit", p1); c != 1 || !strings.Contains(e, "does not offer customer-held control to this organisation yet") {
		t.Errorf("402: %d %q", c, e)
	}
	if _, err := os.Stat(chainDir(a.keys, testOrg)); err == nil {
		t.Error("a refused upload was kept locally")
	}
}

// Proposals that do not parse, signers that do not belong and stale
// proposals are refused with a reason.
func TestControlProposalRefusals(t *testing.T) {
	_, _ = newCtlFake(t)
	work := t.TempDir()
	a, x := newMachine(t), newMachine(t)
	alice := a.signer(work, "alice")
	x.signer(work, "eve")
	p1 := filepath.Join(work, "v1.json")
	a.ok("init", "--threshold", "1", "--signer", alice, "--out", p1)
	if code, _, e := x.run("", "sign", p1); code != 1 || !strings.Contains(e, `signer "eve" (with these keys) is not a signer`) {
		t.Errorf("outsider: %d %q", code, e)
	}
	b, _ := os.ReadFile(p1)
	for name, mut := range map[string]string{
		"unknown field": strings.Replace(string(b), `"kind"`, `"extra": 1, "kind"`, 1),
		"schema":        strings.Replace(string(b), proposalSchema, "x", 1),
		"trailing":      string(b) + "{}",
	} {
		bad := filepath.Join(work, "bad.json")
		_ = os.WriteFile(bad, []byte(mut), 0o644)
		if code, _, e := a.run("", "sign", bad); code != 1 || !strings.Contains(e, "bad.json") {
			t.Errorf("%s: %d %q", name, code, e)
		}
	}
	if code, _, e := a.run("", "init", "--threshold", "1", "--signer", alice, "--out", p1); code != 1 || !strings.Contains(e, "already exists") {
		t.Errorf("overwrite: %d %q", code, e)
	}
	if code, _, e := a.run("", "init", "--threshold", "2", "--signer", alice, "--out", filepath.Join(work, "t.json")); code != 2 || !strings.Contains(e, "threshold 2 of 1 signers") {
		t.Errorf("threshold: %d %q", code, e)
	}
	if code, _, e := a.run("", "delegate", "new", "--delegate", alice, "--classes", "config", "--scope", "*", "--days", "91"); code != 2 || !strings.Contains(e, "1 to 90") {
		t.Errorf("days: %d %q", code, e)
	}
	if code, _, e := a.run("", "change", "--threshold", "1"); code != 1 || !strings.Contains(e, "no key set for "+testOrg) {
		t.Errorf("change without a set: %d %q", code, e)
	}
	if code, _, e := a.run("", "init", "--name", "Bad_Name", "--threshold", "1", "--signer", alice); code != 2 || !strings.Contains(e, "--name") {
		t.Errorf("name: %d %q", code, e)
	}
	// A named key set: control id <org>:<name>, route name in the path.
	pn := filepath.Join(work, "pilot.json")
	hasAll(t, "named", a.ok("init", "--name", "pilot", "--threshold", "1", "--signer", alice, "--out", pn), "Key set "+testOrg+":pilot, version 1")
	a.ok("sign", pn)
	hasAll(t, "named submit", a.ok("submit", pn), "Stored version 1 of "+testOrg+":pilot")
	if _, err := os.Stat(filepath.Join(a.keys, "chains", testOrg, "pilot", "1.cbor")); err != nil {
		t.Errorf("named chain not stored: %v", err)
	}
}

// The signer commands.
func TestControlSignerCommands(t *testing.T) {
	_, _ = newCtlFake(t)
	work := t.TempDir()
	m := newMachine(t)
	p := m.signer(work, "alice")
	s, err := readSignerFile(p)
	if err != nil || s.KID != "alice" {
		t.Fatalf("signer file: %v", err)
	}
	if code, _, e := m.run("", "signer", "new", "--kid", "alice", "--out", filepath.Join(work, "x.json")); code != 1 || !strings.Contains(e, "exists already") {
		t.Errorf("duplicate: %d %q", code, e)
	}
	if code, _, e := m.run("", "signer", "new", "--kid", "a:b"); code != 2 {
		t.Errorf("bad kid: %d %q", code, e)
	}
	hasAll(t, "list", m.ok("signer", "list"), "KID", "alice", keyFP(s.Keys[0])[:16])
	code, out, e := m.run("", "signer", "show", "alice")
	if code != 0 || !strings.Contains(e, keyFP(s.Keys[1])) {
		t.Fatalf("show: %d %q", code, e)
	}
	if again, _ := os.ReadFile(p); out != string(again) {
		t.Error("show differs from the signer file")
	}
	if strings.Contains(out, "seed") || strings.Contains(e, "seed") {
		t.Error("show printed key material")
	}
}

// Every control command is in the README, and every one has help.
func TestControlCommandsDocumented(t *testing.T) {
	readme, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	e := &Env{stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
	ctl, _, err := e.newRoot().Find([]string{"control"})
	if err != nil {
		t.Fatal(err)
	}
	var walk func(c *cobra.Command)
	n := 0
	walk = func(c *cobra.Command) {
		if !c.HasSubCommands() {
			n++
			if !strings.Contains(string(readme), "`"+c.CommandPath()) {
				t.Errorf("README does not document %q", c.CommandPath())
			}
		}
		for _, s := range c.Commands() {
			walk(s)
		}
	}
	walk(ctl)
	if n != 15 {
		t.Errorf("%d control commands", n)
	}
	for _, args := range [][]string{
		{"control", "signer", "new", "--kid", "a", "--out", "f", "--keys", "/k"},
		{"control", "init", "--name", "p", "--threshold", "2", "--signer", "a", "--signer", "b", "--mode", "observe", "--out", "f", "--org", testOrg},
		{"control", "change", "--add-signer", "a", "--remove-signer", "b", "--threshold", "2", "--mode", "enforce", "--revoke", "x", "--revoke", "y"},
		{"control", "sign", "f", "--kid", "a"},
		{"control", "submit", "f"},
		{"control", "delegate", "new", "--delegate", "f", "--classes", "config,command", "--scope", "*", "--days", "30"},
		{"control", "delegate", "list", "--json"},
		{"control", "delegate", "show", "id", "--json"},
		{"control", "status", "--name", "p", "--json"},
		{"control", "verify", "--json"},
		{"control", "follow", "prod", "--name", "p"},
		{"control", "unfollow", "prod"},
		{"control", "export", "--out", "f"},
	} {
		resolveForm(t, args...)
	}
}

// ---- parser ----

func FuzzParseProposal(f *testing.F) {
	k, err := core.GenerateSigner("alice", nil)
	if err != nil {
		f.Fatal(err)
	}
	ks := &core.KeySet{Schema: core.KeySetSchema, Org: testOrg, Version: 1, Threshold: 1, Signers: []core.Signer{k.Signer()},
		Enforce: core.ModeObserve, NotBefore: time.Unix(1700000000, 0).UTC()}
	doc, _ := core.EncodeKeySet(ks)
	cp := &controlProposal{p: proposal{Schema: proposalSchema, Kind: proposalKeySet, Document: doc}, ks: ks}
	f.Add(cp.encode())
	if _, err := cp.sign(k); err != nil {
		f.Fatal(err)
	}
	f.Add(cp.encode())
	sigs := cp.p.Signatures
	next := *ks
	next.Version = 2
	doc2, _ := core.EncodeKeySet(&next)
	prev, _ := core.EncodeChain(&core.Chain{Sets: []core.SignedKeySet{{Doc: doc, Signatures: sigs}}})
	f.Add((&controlProposal{p: proposal{Schema: proposalSchema, Kind: proposalKeySet, Document: doc2, Previous: prev}}).encode())
	f.Add([]byte(`{"schema":"admiral.org-control-proposal/v1","kind":"delegation","document":"","signatures":[]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		cp, err := parseProposal(b)
		if err != nil {
			return
		}
		again, err := parseProposal(cp.encode())
		if err != nil {
			t.Fatalf("re-encoded proposal does not parse: %v", err)
		}
		if !bytes.Equal(again.p.Document, cp.p.Document) {
			t.Fatal("document changed")
		}
		_, _ = cp.sigState()
	})
}

// The first upload of a name needs an acknowledgement of the documentation
// version the API names: asked once, by typing the name, or given with
// --accept-docs. The first request never carries the field, so an API from
// before it answers as it always did.
func TestControlSubmitAcknowledgement(t *testing.T) {
	setup := func(t *testing.T, interactive bool) (*docAPI, *ctlFake, machine, string) {
		old := isInteractive
		isInteractive = func() bool { return interactive }
		t.Cleanup(func() { isInteractive = old })
		d, f := newCtlFake(t)
		f.docs = "2026-12-19"
		work := t.TempDir()
		a := newMachine(t)
		p := filepath.Join(work, "v1.json")
		a.ok("init", "--threshold", "1", "--signer", a.signer(work, "alice"), "--out", p)
		a.ok("sign", p)
		return d, f, a, p
	}
	const ackBody = `"acknowledgement":{"docs_version":"2026-12-19"}`

	t.Run("typed name", func(t *testing.T) {
		_, f, a, p := setup(t, true)
		code, _, e := a.run("default\n", "submit", p)
		if code != 0 {
			t.Fatalf("submit: %d %s", code, e)
		}
		hasAll(t, "prompt", e, "https://docs.example/control", "documentation version 2026-12-19",
			"1. You hold the keys and Admiral cannot recover them.", "2. Enforcing fleets need your approval",
			"3. Leaving Admiral is device exit ('admrl device exit')", "docs.admrl.co/leaving-admiral")
		if len(f.puts) != 2 || strings.Contains(f.puts[0], "acknowledgement") || !strings.Contains(f.puts[1], ackBody) {
			t.Fatalf("puts: %q", f.puts)
		}
		if len(f.sets[testOrg]) != 1 {
			t.Error("not stored")
		}
		// Version 2 of the same name is not asked.
		p2 := filepath.Join(t.TempDir(), "v2.json")
		a.ok("change", "--threshold", "1", "--mode", "observe", "--out", p2)
		a.ok("sign", p2)
		a.ok("submit", p2)
		if len(f.puts) != 3 || strings.Contains(f.puts[2], "acknowledgement") || len(f.sets[testOrg]) != 2 {
			t.Errorf("version 2: %q", f.puts[2:])
		}
	})

	t.Run("wrong name", func(t *testing.T) {
		_, f, a, p := setup(t, true)
		code, _, e := a.run("yes\n", "submit", p)
		if code != 1 || !strings.Contains(e, "not confirmed: nothing was uploaded") {
			t.Fatalf("wrong name: %d %q", code, e)
		}
		if len(f.puts) != 1 || len(f.sets[testOrg]) != 0 {
			t.Errorf("sent after refusal: %q", f.puts)
		}
		if _, err := os.Stat(chainDir(a.keys, testOrg)); err == nil {
			t.Error("a refused upload was kept locally")
		}
	})

	t.Run("flag without a terminal", func(t *testing.T) {
		_, f, a, p := setup(t, false)
		if code, _, e := a.run("", "submit", p, "--accept-docs", "2026-12-19"); code != 0 {
			t.Fatalf("flag: %d %s", code, e)
		}
		if len(f.puts) != 2 || strings.Contains(f.puts[0], "acknowledgement") || !strings.Contains(f.puts[1], ackBody) || len(f.sets[testOrg]) != 1 {
			t.Errorf("puts: %q", f.puts)
		}
	})

	t.Run("flag names an old version", func(t *testing.T) {
		_, f, a, p := setup(t, false)
		code, _, e := a.run("", "submit", p, "--accept-docs", "2020-01-01")
		hasAll(t, "stderr", e, "--accept-docs 2020-01-01 is not the current documentation version 2026-12-19", "https://docs.example/control")
		if code != 1 || len(f.puts) != 1 || len(f.sets[testOrg]) != 0 {
			t.Errorf("%d %q", code, f.puts)
		}
	})

	t.Run("no terminal and no flag", func(t *testing.T) {
		_, f, a, p := setup(t, false)
		code, _, e := a.run("default\n", "submit", p)
		hasAll(t, "stderr", e, "read https://docs.example/control first", "--accept-docs 2026-12-19")
		if code != 1 || len(f.puts) != 1 || len(f.sets[testOrg]) != 0 {
			t.Errorf("%d %q", code, f.puts)
		}
	})

	t.Run("old API", func(t *testing.T) {
		d, f, a, p := setup(t, true)
		f.docs = ""
		if code, _, e := a.run("", "submit", p); code != 0 || strings.Contains(f.puts[0], "acknowledgement") {
			t.Fatalf("old API: %d %q %q", code, e, f.puts)
		}
		// A non-Enterprise organisation on an old API: the 402 reads as before and nothing is asked.
		f.puts = nil
		d.on("PUT /v1/control/sets/other", func(w http.ResponseWriter, _ *http.Request) { reply(w, 402, "enterprise_required", nil) })
		p2 := filepath.Join(t.TempDir(), "o.json")
		a.ok("init", "--name", "other", "--threshold", "1", "--signer", a.signer(t.TempDir(), "bob"), "--out", p2)
		a.ok("sign", p2, "--kid", "bob")
		if code, _, e := a.run("", "submit", p2); code != 1 || !strings.Contains(e, "does not offer customer-held control to this organisation yet") {
			t.Errorf("402: %d %q", code, e)
		}
	})
}
