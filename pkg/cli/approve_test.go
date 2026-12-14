package cli

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/qdynamicsco/admrl-core/api/consolecontrol"
	"github.com/qdynamicsco/admrl-core/api/container"
	"github.com/qdynamicsco/admrl-core/api/desired"
	"github.com/qdynamicsco/admrl-core/api/device"
	"github.com/qdynamicsco/admrl-core/api/deviceexit"
	"github.com/qdynamicsco/admrl-core/api/diagnostics"
	"github.com/qdynamicsco/admrl-core/api/image"
	"github.com/qdynamicsco/admrl-core/api/localmode"
	"github.com/qdynamicsco/admrl-core/api/memtest"
	"github.com/qdynamicsco/admrl-core/api/network"
	core "github.com/qdynamicsco/admrl-core/api/orgcontrol"
	"github.com/qdynamicsco/admrl-core/api/updates"
)

// approveFake adds the five approval routes to the control fake, as the
// backend implements them: lists without bytes, the item with its bytes,
// and uploads verified item by item with orgcontrol.Verify against the
// newest key set (all or nothing), idempotent per statement.
type approveFake struct {
	*ctlFake
	d         *docAPI
	items     []*pendingView
	approvals map[string]map[string]any // by id
	byStmt    map[string]string         // statement hash -> approval id
	listFail  int                       // answer the next list requests 503
	putFail   int                       // answer the next uploads 503
	putRefuse int                       // answer the next uploads 422 refuseMsg
	refuseMsg string
	lists     int
	uploads   []approvalUpload
	onList    func(n int) // called with f.mu held
}

func newApproveFake(t *testing.T) *approveFake {
	d, f := newCtlFake(t)
	af := &approveFake{ctlFake: f, d: d, approvals: map[string]map[string]any{}, byStmt: map[string]string{}}
	d.fallback = af.serve
	return af
}

func (af *approveFake) serve(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1/"), "/")
	if len(parts) < 4 || parts[0] != "control" || parts[1] != "sets" || (parts[3] != "pending" && parts[3] != "approvals") {
		af.ctlFake.serve(w, r)
		return
	}
	af.mu.Lock()
	defer af.mu.Unlock()
	if r.Header.Get("X-Organization-ID") != testOrg || r.Header.Get("Authorization") != "Bearer admrl_cli_t" {
		reply(w, 400, "org or token missing", nil)
		return
	}
	ctl := testOrg
	if parts[2] != "default" {
		ctl += ":" + parts[2]
	}
	if len(af.sets[ctl]) == 0 {
		reply(w, 404, "Not found", nil)
		return
	}
	body, _ := io.ReadAll(r.Body)
	switch {
	case parts[3] == "pending" && len(parts) == 4:
		af.lists++
		if af.onList != nil {
			af.onList(af.lists)
		}
		if af.listFail > 0 {
			af.listFail--
			reply(w, 503, "unavailable", nil)
			return
		}
		af.list(w, r, ctl)
	case parts[3] == "pending" && len(parts) == 5:
		for _, it := range af.items {
			if it.ID == parts[4] && it.ControlID == ctl {
				reply(w, 200, "Success", it)
				return
			}
		}
		reply(w, 404, "Not found", nil)
	case parts[3] == "approvals" && len(parts) == 4 && r.Method == http.MethodPut:
		if af.putFail > 0 {
			af.putFail--
			reply(w, 503, "unavailable", nil)
			return
		}
		if af.putRefuse > 0 {
			af.putRefuse--
			reply(w, 422, af.refuseMsg, map[string]any{"error_code": "odd" + af.refuseMsg, "item": 0})
			return
		}
		af.put(w, ctl, body)
	case parts[3] == "approvals" && len(parts) == 5:
		a := af.approvals[parts[4]]
		if a == nil {
			reply(w, 404, "Not found", nil)
			return
		}
		reply(w, 200, "Success", a)
	default:
		reply(w, 404, "no route", nil)
	}
}

func (af *approveFake) list(w http.ResponseWriter, r *http.Request, ctl string) {
	q := r.URL.Query()
	page, _ := strconv.Atoi(q.Get("page"))
	limit, _ := strconv.Atoi(q.Get("limit"))
	page, limit = max(page, 1), max(min(limit, 200), 1)
	var out []pendingView
	for i := len(af.items) - 1; i >= 0; i-- {
		it := af.items[i]
		if it.ControlID != ctl || (q.Get("state") != "" && it.State != q.Get("state")) || (q.Get("class") != "" && it.Class != q.Get("class")) ||
			(q.Get("device") != "" && it.DeviceID != q.Get("device")) || (q.Get("fleet") != "" && it.FleetID != q.Get("fleet")) {
			continue
		}
		v := *it
		v.Bytes, v.Reply = nil, nil
		out = append(out, v)
	}
	lo, hi := min(len(out), (page-1)*limit), min(len(out), page*limit)
	reply(w, 200, "Success", map[string]any{"items": append([]pendingView{}, out[lo:hi]...),
		"pagination": map[string]any{"page": page, "limit": limit, "total": len(out), "totalPages": (len(out) + limit - 1) / limit}})
}

var fakeVerifyReasons = []struct {
	err  error
	code string
}{
	{core.ErrMalformed, "malformed"}, {core.ErrOrg, "org"}, {core.ErrSetVersion, "set_version"}, {core.ErrClass, "class"},
	{core.ErrLifetime, "lifetime"}, {core.ErrNotYet, "not_yet"}, {core.ErrExpired, "expired"}, {core.ErrThreshold, "threshold"},
	{core.ErrDelegate, "delegate"}, {core.ErrRevoked, "revoked"}, {core.ErrDelegClass, "delegation_class"}, {core.ErrScope, "scope"},
	{core.ErrDelegNotYet, "delegation_not_yet"}, {core.ErrDelegExpired, "delegation_expired"},
	{core.ErrDelegThreshold, "delegation_threshold"}, {core.ErrProof, "proof"},
}

func fakeCode(err error) string {
	for _, r := range fakeVerifyReasons {
		if errors.Is(err, r.err) {
			return r.code
		}
	}
	return "other"
}

func (af *approveFake) put(w http.ResponseWriter, ctl string, body []byte) {
	var up struct {
		approvalUpload
		Delegation []byte `json:"delegation,omitempty"`
	}
	if err := decodeStrictJSON(body, &up); err != nil || len(up.Statement) == 0 || len(up.Signatures) == 0 || len(up.Items) == 0 {
		reply(w, 400, "Invalid request body", nil)
		return
	}
	af.uploads = append(af.uploads, up.approvalUpload)
	set := af.newest(ctl)
	st, err := core.ParseStatement(up.Statement)
	if err != nil {
		reply(w, 422, err.Error(), map[string]string{"error_code": fakeCode(err)})
		return
	}
	var sd *core.SignedDelegation
	if up.DelegationID != "" {
		b := af.dels[ctl][up.DelegationID]
		if b == nil {
			reply(w, 422, "no delegation", map[string]string{"error_code": "delegation_id"})
			return
		}
		sd, _ = parseSignedDelegation(b)
	}
	now := time.Now()
	var hit []*pendingView
	for i, in := range up.Items {
		var it *pendingView
		for _, x := range af.items {
			if x.ID == in.ID && x.ControlID == ctl {
				it = x
			}
		}
		if it == nil {
			reply(w, 422, "item", map[string]any{"error_code": "item", "item": i})
			return
		}
		if it.Class != st.Class {
			reply(w, 422, "class", map[string]any{"error_code": "class", "item": i})
			return
		}
		content, _ := hex32(it.ContentHash)
		hdr, err := core.EncodeHeader(&core.Header{Statement: up.Statement, Signatures: up.Signatures, Delegation: sd, LeafIndex: in.LeafIndex,
			TreeSize: up.TreeSize, Path: in.Path})
		if err == nil {
			_, err = core.Verify(set, hdr, core.Query{DeviceID: it.DeviceID, FleetID: it.FleetID, Class: st.Class, SubjectClass: it.SubjectClass,
				ContentHash: content, Now: now, ClockTrusted: true})
		}
		if err != nil {
			reply(w, 422, err.Error(), map[string]any{"error_code": fakeCode(err), "item": i})
			return
		}
		hit = append(hit, it)
	}
	h := sha256.Sum256(up.Statement)
	hash := hex.EncodeToString(h[:])
	id, ok := af.byStmt[hash]
	if !ok {
		id = fmt.Sprintf("7d1e2f3a-4b5c-4d6e-8f70-%012d", len(af.byStmt)+1)
		af.byStmt[hash] = id
		af.approvals[id] = map[string]any{"id": id, "control_id": ctl, "class": st.Class, "statement_hash": hash, "delegation_id": up.DelegationID,
			"signers": []string{}, "tree_size": up.TreeSize, "issued": time.Unix(st.Issued, 0).UTC(), "expires_at": time.Unix(st.Expires, 0).UTC(),
			"created_at": now, "statement": up.Statement, "signatures": up.Signatures, "items": []map[string]any{}}
	}
	a := af.approvals[id]
	var items []map[string]any
	for i, it := range hit {
		if it.State == "pending" {
			it.State, it.ApprovalID = "approved", id
		}
		items = append(items, map[string]any{"item_id": it.ID, "device_id": it.DeviceID, "subject_class": it.SubjectClass, "content_hash": it.ContentHash,
			"leaf": it.Leaf, "leaf_index": up.Items[i].LeafIndex, "expires_at": a["expires_at"], "used": false, "state": it.State})
	}
	a["items"] = items
	reply(w, 200, "Approval stored", a)
}

// add parks an item the way the backend does: content and leaf computed
// from the bytes (bundle bytes are the approval view).
func (af *approveFake) add(class, sc, kind string, b []byte, dev string) *pendingView {
	af.mu.Lock()
	defer af.mu.Unlock()
	v := mkView(class, sc, kind, b, dev, testFleet)
	v.ID = fmt.Sprintf("0c5e4b1a-1f2d-4e5f-8a9b-%012d", len(af.items)+1)
	v.CreatedAt = time.Now().Add(time.Duration(len(af.items)) * time.Second)
	af.items = append(af.items, v)
	return v
}

func mkView(class, sc, kind string, b []byte, dev, fleet string) *pendingView {
	content := sha256.Sum256(b)
	if kind == kindBundle {
		h := sha256.New()
		h.Write([]byte(desired.ApprovalDomain))
		h.Write(b)
		h.Sum(content[:0])
	}
	leaf, _ := core.Leaf(class, dev, sc, content)
	return &pendingView{ID: "0c5e4b1a-1f2d-4e5f-8a9b-000000000000", ControlID: testOrg, DeviceID: dev, FleetID: fleet, Class: class, SubjectClass: sc,
		ContentHash: hex.EncodeToString(content[:]), Leaf: hex.EncodeToString(leaf[:]), Kind: kind, Subject: "cmd." + dev + "." + sc,
		UntrustedSummary: "trust me", Mode: core.ModeEnforce, State: "pending", ExpiresAt: time.Now().Add(24 * time.Hour), Bytes: b}
}

func (af *approveFake) item(id string) *pendingView {
	af.mu.Lock()
	defer af.mu.Unlock()
	for _, it := range af.items {
		if it.ID == id {
			return it
		}
	}
	return nil
}

func mustCBOR(t testing.TB, v any) []byte {
	b, err := cbor.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// sample is one acting message of a subject class, as the backend stores it.
type sample struct {
	class, sc, kind string
	b               []byte
	want            string // in the plain-words description
}

func samples(t testing.TB) []sample {
	sum := strings.Repeat("ab", 32)
	bundle := mustCBOR(t, &desired.Bundle{Generation: 7, Revision: "rev", RenderedAt: time.Unix(1700000000, 0),
		Services: &container.ServiceSet{ConfigurationName: "shop", Version: 3, Services: []container.Service{
			{Name: "web", Image: "ghcr.io/acme/web@sha256:" + sum}, {Name: "db", Image: "ghcr.io/acme/db:16"}}},
		Identity:   &device.IdentityMessage{Identity: &device.Identification{DeviceId: testDevice, FleetId: testFleet}},
		System:     &desired.SystemSpec{Hostname: "edge"},
		SecretRefs: []desired.SecretRef{{ID: "s1", Path: "/run/secrets/token", SHA256: sum}},
		Secrets:    []container.SecretFile{{Path: "/run/secrets/token"}}})
	view, err := desired.ApprovalView(bundle)
	if err != nil {
		t.Fatal(err)
	}
	art, _ := json.Marshal(&updates.BoardArtifact{BoardID: "carrier-a", Revision: 2, BaseTarget: "jetson", BaseVersion: "1.2", SHA256: sum})
	return []sample{
		{"config", "desired", kindBundle, view, "services: set shop version 3, 2 services"},
		{"command", "desired", kindBody, mustCBOR(t, &desired.Push{ClearLocalOverride: []string{"workload.env"}}), "clear the device's local override: workload.env"},
		{"config", "identity", kindBody, mustCBOR(t, &device.IdentityMessage{Features: &device.FeatureFlags{RemoteSupport: true}}), "features: remote support true"},
		{"command", "identity", kindBody, mustCBOR(t, &device.IdentityMessage{Control: &device.Control{Operation: device.OperationShutdown}}), "device operation shutdown"},
		{"command", "device.control", kindBody, mustCBOR(t, &device.Control{Operation: device.OperationReboot}), "device operation reboot"},
		{"config", "container", kindBody, mustCBOR(t, &container.ContainerMessage{Configuration: &container.Configuration{ConfigurationName: "app", Version: 2,
			Image: "ghcr.io/acme/app:1"}}), "container: configuration app version 2, image ghcr.io/acme/app:1"},
		{"command", "container", kindBody, mustCBOR(t, &container.ContainerMessage{Command: &container.ContainerCommand{Action: "RESTART", Service: "web"}}), "container RESTART, service web"},
		{"command", "volume", kindBody, mustCBOR(t, &container.VolumeMessage{Command: &container.VolumeCommand{Action: "DELETE", Name: "data"}}), "volume DELETE name data"},
		{"command", "cache_manifest", kindBody, mustCBOR(t, &image.ImageManifest{ImageNames: []string{"ghcr.io/acme/app:1"}}), "image cache manifest: keep ghcr.io/acme/app:1"},
		{"command", "image", kindBody, mustCBOR(t, &image.ImageManagementMessage{DeleteRequest: &image.DeleteImageRequest{ImageID: "old:1"}}), "delete image old:1"},
		{"config", "network", kindBody, mustCBOR(t, &network.NetworkMessage{Configuration: &network.NetworkConfiguration{ClientNetworks: []network.ClientNetwork{{SSID: "lab", PSK: "x"}}}}), "client networks lab"},
		{"command", "network", kindBody, mustCBOR(t, &network.NetworkMessage{Command: &network.NetworkCommand{Action: "RESTART"}}), "network RESTART"},
		{"config", "ssh.keys", kindBody, []byte(`{"v":1,"support":false,"keys":["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyBodyForTests user@example"]}`), "ssh keys: 1 user keys"},
		{"config", "usb.policy", kindBody, []byte(`{"v":1,"mode":"allow-list","allow":[{"vendor_id":"1d6b"}]}`), "usb policy: mode allow-list, 1 allow rules"},
		{"command", "exit", kindBody, mustCBOR(t, &deviceexit.Request{Op: deviceexit.OpArm, Image: &deviceexit.Image{URL: "https://images.example.com/a.img", SHA256: sum}}), "device exit arm: write image https://images.example.com/a.img"},
		{"command", "memtest", kindBody, mustCBOR(t, &memtest.Request{Op: memtest.OpStart, Plan: &memtest.Plan{Quick: true}}), "memory test start"},
		{"command", "console.control", kindBody, mustCBOR(t, &consolecontrol.Request{Op: consolecontrol.OpInput, SessionID: "cc_1", UserID: "u1", UserLabel: "ops",
			Events: []consolecontrol.Event{{Kind: consolecontrol.KindText, Text: "ls"}}}), `console control input for ops (session cc_1), type "ls"`},
		{"command", "diagnostics.mode", kindBody, mustCBOR(t, &diagnostics.ModeRequest{Enabled: true, Reason: "debug"}), "diagnostics mode enable"},
		{"command", "devunlock", kindBody, mustCBOR(t, &updates.DevUnlockCommand{}), "developer unlock: clear the stored grant"},
		{"command", "board.try", kindBody, mustCBOR(t, &localmode.CloudBoardTry{Artifact: art}), "try board carrier-a revision 2"},
	}
}

func (m machine) approve(stdin string, args ...string) (int, string, string) {
	m.t.Helper()
	code, out, e := cliIn(m.t, stdin, append(append([]string{"approve"}, args...), "--keys", m.keys)...)
	m.log.WriteString(out + e)
	return code, out, e
}

// keySet makes a key set of the machines' signers with threshold m; the
// first m sign it.
func keySet(t *testing.T, threshold int, ms ...machine) []string {
	work := t.TempDir()
	var files []string
	args := []string{"init", "--threshold", strconv.Itoa(threshold)}
	for i, m := range ms {
		files = append(files, m.signer(work, "s"+strconv.Itoa(i)))
		args = append(args, "--signer", files[i])
	}
	p := filepath.Join(work, "v1.json")
	ms[0].ok(append(args, "--out", p)...)
	for _, m := range ms[:threshold] {
		m.ok("sign", p)
	}
	ms[0].ok("submit", p)
	return files
}

// delegation signs a delegation with the key of signer kid on m and
// stores it in the fake, as 'control delegate' would (times are free).
func (af *approveFake) delegation(t *testing.T, m machine, kid string, to core.Signer, classes, scope []string, nb, na time.Time) string {
	t.Helper()
	k, err := readSignerKey(m.keys, kid)
	if err != nil {
		t.Fatal(err)
	}
	var idb [core.IDSize]byte
	_, _ = rand.Read(idb[:])
	d := &core.Delegation{Schema: core.DelegationSchema, ID: hex.EncodeToString(idb[:]), Org: testOrg, SetVersion: af.newest(testOrg).Version,
		Delegate: to, Classes: classes, Scope: scope, NotBefore: nb.UTC().Truncate(time.Second), NotAfter: na.UTC().Truncate(time.Second)}
	doc, err := core.EncodeDelegation(d)
	if err != nil {
		t.Fatal(err)
	}
	sigs, err := core.SignDelegation(doc, k)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := cborDet.Marshal(&core.SignedDelegation{Doc: doc, Signatures: sigs})
	af.mu.Lock()
	if af.dels[testOrg] == nil {
		af.dels[testOrg] = map[string][]byte{}
	}
	af.dels[testOrg][d.ID] = b
	af.mu.Unlock()
	return d.ID
}

func signerOf(t *testing.T, path string) core.Signer {
	s, err := readSignerFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// ---- show ----

// Every subject class of the backend's class table decodes, is described
// and is signable; the API's summary is labelled untrusted in JSON and
// never printed as text.
func TestApproveShowEverySubjectClass(t *testing.T) {
	af := newApproveFake(t)
	a := newMachine(t)
	keySet(t, 1, a)
	for _, s := range samples(t) {
		v := af.add(s.class, s.sc, s.kind, s.b, testDevice)
		code, out, e := a.approve("", "show", v.ID)
		if code != 0 {
			t.Errorf("%s/%s: exit %d %s %s", s.class, s.sc, code, out, e)
			continue
		}
		hasAll(t, s.sc, out, s.want, v.ContentHash+" (computed here)", v.Leaf+" (computed here)", s.class+" / "+s.sc)
		if strings.Contains(out, "trust me") || strings.Contains(out, "MISMATCH") {
			t.Errorf("%s: %s", s.sc, out)
		}
		code, out, _ = a.approve("", "show", v.ID, "--json")
		var j itemJSON
		if err := json.Unmarshal([]byte(out), &j); code != 0 || err != nil || !j.Signable || j.UntrustedSummary != "trust me" || j.ContentHash != v.ContentHash {
			t.Errorf("%s json: %d %v %+v", s.sc, code, err, j)
		}
	}
	// The bundle outline names what policies look at.
	var j itemJSON
	_, out, _ := a.approve("", "show", af.items[0].ID, "--json")
	_ = json.Unmarshal([]byte(out), &j)
	if len(j.Images) != 2 || !strings.Contains(strings.Join(j.Description, "\n"), "secret file /run/secrets/token") {
		t.Errorf("bundle: %+v", j)
	}
}

// A tampered content_hash, leaf, class, kind, subject or bytes is shown as
// MISMATCH, exits 1 and is never signed.
func TestApproveTamperedRefused(t *testing.T) {
	af := newApproveFake(t)
	a := newMachine(t)
	keySet(t, 1, a)
	reboot := mustCBOR(t, &device.Control{Operation: device.OperationReboot})
	cases := map[string]func(v *pendingView){
		"content_hash": func(v *pendingView) { v.ContentHash = strings.Repeat("00", 32) },
		"leaf":         func(v *pendingView) { v.Leaf = strings.Repeat("11", 32) },
		"class":        func(v *pendingView) { v.Class = "config" },
		"kind":         func(v *pendingView) { v.Kind = kindBundle },
		"bytes":        func(v *pendingView) { v.Bytes = mustCBOR(t, &device.Control{Operation: device.OperationReset}) },
		"subject":      func(v *pendingView) { v.Subject = "cmd." + testDevice + ".memtest" },
		"undecodable":  func(v *pendingView) { v.Bytes = []byte{0xa1, 0x19, 0x03, 0xe7, 0x01} },
		"read": func(v *pendingView) {
			v.Bytes = mustCBOR(t, &container.VolumeMessage{Command: &container.VolumeCommand{Action: "LIST"}})
			v.SubjectClass = "volume"
		},
	}
	for name, mut := range cases {
		v := af.add("command", "device.control", kindBody, reboot, testDevice)
		af.mu.Lock()
		mut(v)
		af.mu.Unlock()
		code, out, e := a.approve("", "show", v.ID)
		if code != 1 || !strings.Contains(out, "MISMATCH") || !strings.Contains(out, "NOT SIGNABLE") || !strings.Contains(e, "do not approve it") {
			t.Errorf("%s: show %d\n%s\n%s", name, code, out, e)
		}
		code, out, e = a.approve("yes\n", "sign", v.ID)
		if code != 1 || !strings.Contains(out, "NOT SIGNED") || !strings.Contains(e, "nothing to sign") {
			t.Errorf("%s: sign %d\n%s\n%s", name, code, out, e)
		}
	}
	if len(af.uploads) != 0 {
		t.Fatalf("%d uploads of tampered items", len(af.uploads))
	}
	// A bundle that is not a canonical approval view.
	raw := mustCBOR(t, &desired.Bundle{Generation: 1, Identity: &device.IdentityMessage{Identity: &device.Identification{DeviceId: testDevice}}})
	v := af.add("config", "desired", kindBundle, raw, testDevice)
	if code, out, _ := a.approve("", "show", v.ID); code != 1 || !strings.Contains(out, "not a canonical approval view") {
		t.Errorf("raw bundle: %d %s", code, out)
	}
	// A bundle that moves the device to another fleet.
	view, _ := desired.ApprovalView(mustCBOR(t, &desired.Bundle{Identity: &device.IdentityMessage{Identity: &device.Identification{DeviceId: testDevice, FleetId: testFleet2}}}))
	v = af.add("config", "desired", kindBundle, view, testDevice)
	if code, out, _ := a.approve("", "show", v.ID); code != 1 || !strings.Contains(out, "moves the device to fleet "+testFleet2) {
		t.Errorf("fleet move: %d %s", code, out)
	}
}

// ---- sign ----

// A delegate signs: the delegation is found by the key, checked against
// the local chain, and the upload verifies on the backend.
func TestApproveSignDelegate(t *testing.T) {
	af := newApproveFake(t)
	a, dm := newMachine(t), newMachine(t)
	keySet(t, 1, a)
	dave := signerOf(t, dm.signer(t.TempDir(), "dave"))
	id := af.delegation(t, a, "s0", dave, []string{"command", "config"}, []string{testFleet}, time.Now().Add(-time.Hour), time.Now().Add(30*24*time.Hour))
	var ids []string
	for _, s := range samples(t)[:5] {
		ids = append(ids, af.add(s.class, s.sc, s.kind, s.b, testDevice).ID)
	}
	code, out, e := dm.approve("no\n", append([]string{"sign"}, ids...)...)
	if code != 1 || !strings.Contains(e, "not confirmed") || len(af.uploads) != 0 {
		t.Fatalf("unconfirmed: %d %s %s", code, out, e)
	}
	hasAll(t, "first copy", e, "this machine had no chain of "+testOrg)
	code, out, e = dm.approve("yes\n", append([]string{"sign"}, ids...)...)
	if code != 0 {
		t.Fatalf("sign: %d\n%s\n%s", code, out, e)
	}
	hasAll(t, "sign", out, "Signing as dave, delegate under delegation "+id, "Approve 3 command (valid 30m0s) and 2 config (valid 168h0m0s) as dave?",
		"Uploaded command approval", "Uploaded config approval", "approved")
	if len(af.uploads) != 2 || af.uploads[0].DelegationID != id {
		t.Fatalf("uploads: %+v", af.uploads)
	}
	for _, x := range ids {
		if it := af.item(x); it.State != "approved" {
			t.Errorf("%s: %s", x, it.State)
		}
	}
	// The statement's lifetime is the class default.
	for _, up := range af.uploads {
		st, _ := core.ParseStatement(up.Statement)
		want := map[string]time.Duration{"command": 30 * time.Minute, "config": 7 * 24 * time.Hour}[st.Class]
		if got := time.Duration(st.Expires-st.Issued) * time.Second; got != want {
			t.Errorf("%s lifetime %s", st.Class, got)
		}
	}
	// --yes alone is refused; a second run finds nothing pending.
	if code, _, e := dm.approve("", "sign", "--all", "--yes"); code != 2 || !strings.Contains(e, "--yes needs --policy") {
		t.Errorf("--yes: %d %s", code, e)
	}
	if code, _, e := dm.approve("", "sign", "--all"); code != 0 || !strings.Contains(e, "No pending items") {
		t.Errorf("again: %d %s", code, e)
	}
	// --ttl over the class maximum.
	v := af.add("command", "device.control", kindBody, samples(t)[4].b, "aaaaaaaa-0000-4000-8000-000000000009")
	if code, _, e := dm.approve("yes\n", "sign", v.ID, "--ttl", "2h"); code != 2 || !strings.Contains(e, "command approvals live at most 1h0m0s") {
		t.Errorf("ttl: %d %s", code, e)
	}
}

// The signer of a threshold-1 key set uploads at once; the API's view of
// the approval and of each item is readable with status.
func TestApproveSignThresholdOne(t *testing.T) {
	af := newApproveFake(t)
	a := newMachine(t)
	keySet(t, 1, a)
	s := samples(t)
	v1 := af.add(s[4].class, s[4].sc, s[4].kind, s[4].b, testDevice)
	v2 := af.add(s[5].class, s[5].sc, s[5].kind, s[5].b, testDevice)
	hasAll(t, "status line", a.ok("status"), "Pending      2 items wait for approval")
	code, out, e := a.approve("yes\n", "sign", "--all", "--ttl", "20m")
	if code != 0 {
		t.Fatalf("sign: %d %s %s", code, out, e)
	}
	hasAll(t, "sign", out, "signer of key set "+testOrg+" version 1 (threshold 1 of 1)", "Approve 1 command (valid 20m0s) and 1 config (valid 20m0s)")
	if af.item(v1.ID).State != "approved" || af.item(v2.ID).State != "approved" || len(af.uploads) != 2 || af.uploads[0].DelegationID != "" {
		t.Fatalf("not approved: %+v", af.uploads)
	}
	_, out, _ = a.approve("", "status", v1.ID)
	hasAll(t, "item status", out, "state        approved", "approval     7d1e2f3a")
	approval := af.item(v1.ID).ApprovalID
	_, out, _ = a.approve("", "status", approval)
	hasAll(t, "approval status", out, "Approval "+approval, "signers", v1.ID, "device.control")
	if code, _, e := a.approve("", "status", "0c5e4b1a-1f2d-4e5f-8a9b-999999999999"); code != 1 || !strings.Contains(e, "no pending item or approval") {
		t.Errorf("unknown: %d %s", code, e)
	}
	hasAll(t, "status line after", a.ok("status"), "Pending      0 items")
}

// 2 of 3 on three machines: alice writes the proposal, bob checks every
// item against bytes he fetches himself and signs, carol submits. A
// proposal whose item changed is refused whole.
func TestApproveProposalTwoOfThree(t *testing.T) {
	af := newApproveFake(t)
	a, b, c := newMachine(t), newMachine(t), newMachine(t)
	files := keySet(t, 2, a, b, c)
	s := samples(t)
	var ids []string
	for _, x := range []int{4, 6, 7} {
		ids = append(ids, af.add(s[x].class, s[x].sc, s[x].kind, s[x].b, testDevice).ID)
	}
	work := t.TempDir()
	prop := filepath.Join(work, "p.json")
	code, out, e := a.approve("yes\n", append([]string{"sign", "--out", prop, "--ttl", "1h"}, ids...)...)
	if code != 0 {
		t.Fatalf("propose: %d %s %s", code, out, e)
	}
	hasAll(t, "propose", out, "Wrote "+prop+": 3 command items, key set version 1: 1 of 2 needed (s0)", "approve sign "+prop)
	if len(af.uploads) != 0 {
		t.Fatal("uploaded below the threshold")
	}
	// carol holds no chain: submit never takes the API's first copy.
	if code, _, e := c.approve("", "submit", prop); code != 1 || !strings.Contains(e, "this machine holds no verified chain of key set default") ||
		!strings.Contains(e, "'admrl control verify --name default'") {
		t.Fatalf("submit without a chain: %d %s", code, e)
	}
	if _, err := os.Stat(filepath.Join(c.keys, "chains")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("submit took a chain: %v", err)
	}
	c.ok("verify")
	if code, _, e := c.approve("", "submit", prop); code != 1 || !strings.Contains(e, "not enough signatures yet") {
		t.Fatalf("early submit: %d %s", code, e)
	}
	if code, _, e := cliIn(t, "", "control", "sign", prop, "--keys", b.keys); code != 2 || !strings.Contains(e, "is an approval proposal") {
		t.Fatalf("control sign: %d %s", code, e)
	}

	// One item's bytes change on the API: bob refuses the whole proposal.
	it := af.item(ids[1])
	saved := *it
	af.mu.Lock()
	it.Bytes = mustCBOR(t, &container.ContainerMessage{Command: &container.ContainerCommand{Action: "STOP"}})
	sum := sha256.Sum256(it.Bytes)
	it.ContentHash = hex.EncodeToString(sum[:])
	leaf, _ := core.Leaf(it.Class, it.DeviceID, it.SubjectClass, sum)
	it.Leaf = hex.EncodeToString(leaf[:])
	af.mu.Unlock()
	before, _ := os.ReadFile(prop)
	// bob holds no chain: signing a proposal never takes the API's first
	// copy either (item E); the file stays as it was.
	if code, _, e := b.approve("yes\n", "sign", prop); code != 1 || !strings.Contains(e, "this machine holds no verified chain of key set default") ||
		!strings.Contains(e, "nothing was signed") || !strings.Contains(e, "'admrl control verify --name default'") {
		t.Fatalf("sign without a chain: %d %s", code, e)
	}
	if _, err := os.Stat(filepath.Join(b.keys, "chains")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("sign took a chain: %v", err)
	}
	if after, _ := os.ReadFile(prop); !bytes.Equal(before, after) {
		t.Fatal("signed a proposal without a verified chain")
	}
	b.ok("verify")
	code, out, e = b.approve("yes\n", "sign", prop)
	if code != 1 || !strings.Contains(out, "MISMATCH: the proposal's content hash or leaf") || !strings.Contains(e, "1 of 3 items do not check out") {
		t.Fatalf("changed item: %d %s %s", code, out, e)
	}
	if after, _ := os.ReadFile(prop); !bytes.Equal(before, after) {
		t.Fatal("signed a proposal with a changed item")
	}
	af.mu.Lock()
	*it = saved
	af.mu.Unlock()

	code, out, e = b.approve("yes\n", "sign", prop)
	if code != 0 {
		t.Fatalf("bob: %d %s %s", code, out, e)
	}
	hasAll(t, "bob", out, "verified against your local chain", "Signed by s1. key set version 1: 2 of 2 needed (s0, s1)", "Enough signatures")
	code, out, e = c.approve("", "submit", prop)
	if code != 0 {
		t.Fatalf("submit: %d %s %s", code, out, e)
	}
	hasAll(t, "submit", out, "Uploaded command approval")
	for _, id := range ids {
		if af.item(id).State != "approved" {
			t.Errorf("%s not approved", id)
		}
	}
	// A tampered proposal file does not parse.
	var p map[string]any
	pb, _ := os.ReadFile(prop)
	_ = json.Unmarshal(pb, &p)
	p["items"].([]any)[0].(map[string]any)["leaf_index"] = 2
	bad := filepath.Join(work, "bad.json")
	nb, _ := json.Marshal(p)
	_ = os.WriteFile(bad, nb, 0o644)
	if code, _, e := c.approve("", "submit", bad); code != 1 || !strings.Contains(e, "leaf index 2 where 0 is due") {
		t.Errorf("tampered proposal: %d %s", code, e)
	}

	// No private key byte in any request, output or file but the key files.
	checkNoSeeds(t, af.d, []machine{a, b, c}, append(files, prop))
}

func checkNoSeeds(t *testing.T, d *docAPI, ms []machine, files []string) {
	t.Helper()
	var seeds [][]byte
	for _, m := range ms {
		seeds = append(seeds, m.seeds()...)
	}
	if len(seeds) == 0 {
		t.Fatal("no seeds found")
	}
	var hay [][]byte
	d.mu.Lock()
	for _, r := range d.reqs {
		hay = append(hay, []byte(r.Body))
		var m map[string]any
		if json.Unmarshal([]byte(r.Body), &m) == nil {
			if s, ok := m["statement"].(string); ok {
				b, _ := base64Std(s)
				hay = append(hay, b)
			}
		}
	}
	d.mu.Unlock()
	for _, m := range ms {
		hay = append(hay, []byte(m.log.String()))
		_ = filepath.WalkDir(m.keys, func(p string, de os.DirEntry, err error) error {
			if err == nil && !de.IsDir() && !strings.HasSuffix(p, ".key") {
				b, _ := os.ReadFile(p)
				hay = append(hay, b)
			}
			return nil
		})
	}
	for _, p := range files {
		b, _ := os.ReadFile(p)
		hay = append(hay, b)
	}
	for _, h := range hay {
		for _, s := range seeds {
			if bytes.Contains(h, s) {
				t.Fatal("private key material found in a request, output or file")
			}
		}
	}
}

// A withheld item has no bytes and is refused with the reason.
func TestApproveWithheld(t *testing.T) {
	af := newApproveFake(t)
	a := newMachine(t)
	keySet(t, 1, a)
	v := af.add("config", "container", kindBody, nil, testDevice)
	af.mu.Lock()
	v.Withheld, v.Bytes = "the configuration carries secret files or registry credentials", nil
	af.mu.Unlock()
	code, out, _ := a.approve("", "show", v.ID)
	if code != 0 || !strings.Contains(out, "CANNOT") || !strings.Contains(out, "withheld: the API keeps no bytes for it (the configuration carries secret files") {
		t.Errorf("show: %d %s", code, out)
	}
	code, out, e := a.approve("yes\n", "sign", v.ID)
	if code != 1 || !strings.Contains(out, "NOT SIGNED") || !strings.Contains(e, "nothing to sign") || len(af.uploads) != 0 {
		t.Errorf("sign: %d %s %s", code, out, e)
	}
	_, out, _ = a.approve("", "list")
	hasAll(t, "list", out, v.ID, "withheld: the configuration carries")
}

// Expired, out-of-scope and wrong-class delegations are refused before
// anything is signed: what a device would refuse is never signed.
func TestApproveDelegationRefusals(t *testing.T) {
	af := newApproveFake(t)
	a, dm := newMachine(t), newMachine(t)
	keySet(t, 1, a)
	dave := signerOf(t, dm.signer(t.TempDir(), "dave"))
	now := time.Now()
	reboot := af.add("command", "device.control", kindBody, samples(t)[4].b, testDevice)
	cases := []struct {
		name           string
		classes, scope []string
		nb, na         time.Time
		want           string
	}{
		{"expired", []string{"command"}, []string{"*"}, now.Add(-48 * time.Hour), now.Add(-time.Hour), "expired at"},
		{"scope", []string{"command"}, []string{testFleet2}, now.Add(-time.Hour), now.Add(time.Hour), "fleet not in the delegation's scope"},
		{"class", []string{"config"}, []string{"*"}, now.Add(-time.Hour), now.Add(time.Hour), "class not in the delegation"},
		{"not yet", []string{"command"}, []string{"*"}, now.Add(time.Hour), now.Add(2 * time.Hour), "valid only from"},
	}
	for _, tc := range cases {
		id := af.delegation(t, a, "s0", dave, tc.classes, tc.scope, tc.nb, tc.na)
		code, out, e := dm.approve("yes\n", "sign", reboot.ID, "--delegation", id)
		if code != 1 || !strings.Contains(out+e, tc.want) {
			t.Errorf("%s: %d %s %s", tc.name, code, out, e)
		}
	}
	// A key that is not the delegate's.
	id := af.delegation(t, a, "s0", signerOf(t, a.signer(t.TempDir(), "other")), []string{"command"}, []string{"*"}, now.Add(-time.Hour), now.Add(time.Hour))
	if code, _, e := dm.approve("yes\n", "sign", reboot.ID, "--delegation", id); code != 1 || !strings.Contains(e, "with other keys than signer key \"dave\"") {
		t.Errorf("other delegate: %d %s", code, e)
	}
	// A revoked delegation: the key set revokes it.
	good := af.delegation(t, a, "s0", dave, []string{"command"}, []string{"*"}, now.Add(-time.Hour), now.Add(time.Hour))
	p := filepath.Join(t.TempDir(), "v2.json")
	a.ok("change", "--revoke", good, "--out", p)
	a.ok("sign", p, "--kid", "s0")
	a.ok("submit", p)
	if code, _, e := dm.approve("yes\n", "sign", reboot.ID, "--delegation", good); code != 1 || !strings.Contains(e, "delegation revoked") {
		t.Errorf("revoked: %d %s", code, e)
	}
	if len(af.uploads) != 0 || af.item(reboot.ID).State != "pending" {
		t.Fatalf("something was signed: %d uploads", len(af.uploads))
	}
}

// ---- policy ----

func testPolicy(t *testing.T, s string) *approvePolicy {
	t.Helper()
	p, err := parsePolicy([]byte(s))
	if err != nil {
		t.Fatalf("%s: %v", s, err)
	}
	return p
}

func TestApprovePolicyParse(t *testing.T) {
	good := `{"schema":"admiral.approve-policy/v1","fleets":["*"],"max_batch":10,"command":{"operations":{"device.control":["reboot"]},"lifetime":"10m"}}`
	p := testPolicy(t, good)
	if p.ttlFor("command") != 10*time.Minute || p.ttlFor("config") != defaultConfigTTL {
		t.Errorf("ttl %v", p.ttl)
	}
	for name, bad := range map[string]string{
		"unknown field": `{"schema":"admiral.approve-policy/v1","fleets":["*"],"max_batch":1,"command":{"operations":{"device.control":["reboot"]}},"x":1}`,
		"schema":        `{"schema":"v0","fleets":["*"],"max_batch":1,"command":{"operations":{"device.control":["reboot"]}}}`,
		"max_batch":     `{"schema":"admiral.approve-policy/v1","fleets":["*"],"max_batch":0,"command":{"operations":{"device.control":["reboot"]}}}`,
		"no devices":    `{"schema":"admiral.approve-policy/v1","max_batch":1,"command":{"operations":{"device.control":["reboot"]}}}`,
		"nothing":       `{"schema":"admiral.approve-policy/v1","fleets":["*"],"max_batch":1}`,
		"wildcard":      `{"schema":"admiral.approve-policy/v1","fleets":["*","` + testFleet + `"],"max_batch":1,"command":{"operations":{"device.control":["reboot"]}}}`,
		"fleet name":    `{"schema":"admiral.approve-policy/v1","fleets":["prod"],"max_batch":1,"command":{"operations":{"device.control":["reboot"]}}}`,
		"lifetime":      `{"schema":"admiral.approve-policy/v1","fleets":["*"],"max_batch":1,"command":{"operations":{"device.control":["reboot"]},"lifetime":"2h"}}`,
		"upper op":      `{"schema":"admiral.approve-policy/v1","fleets":["*"],"max_batch":1,"command":{"operations":{"device.control":["REBOOT"]}}}`,
		"subject":       `{"schema":"admiral.approve-policy/v1","fleets":["*"],"max_batch":1,"command":{"operations":{"ssh.keys":["x"]}}}`,
		"config sc":     `{"schema":"admiral.approve-policy/v1","fleets":["*"],"max_batch":1,"config":{"subject_classes":["exit"]}}`,
		"exit":          `{"schema":"admiral.approve-policy/v1","fleets":["*"],"max_batch":1,"command":{"operations":{"exit":["arm"]}}}`,
		"empty ops":     `{"schema":"admiral.approve-policy/v1","fleets":["*"],"max_batch":1,"command":{"operations":{"device.control":[]}}}`,
		"trailing":      good + `{}`,
		"too big":       good + strings.Repeat(" ", maxPolicySize),
	} {
		if _, err := parsePolicy([]byte(bad)); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
}

// Every rule allows what it names and refuses the rest, naming itself.
func TestApprovePolicyRules(t *testing.T) {
	sum := strings.Repeat("cd", 32)
	cfg := func(img string) *checkedItem {
		return checkItem(mkView("config", "container", kindBody, mustCBOR(t, &container.ContainerMessage{Configuration: &container.Configuration{Image: img}}), testDevice, testFleet), testOrg)
	}
	set := func(svc container.Service) *checkedItem {
		view, _ := desired.ApprovalView(mustCBOR(t, &desired.Bundle{Services: &container.ServiceSet{Services: []container.Service{svc}}}))
		return checkItem(mkView("config", "desired", kindBundle, view, testDevice, testFleet), testOrg)
	}
	cmd := func(op device.OperationType) *checkedItem {
		return checkItem(mkView("command", "device.control", kindBody, mustCBOR(t, &device.Control{Operation: op}), testDevice, testFleet), testOrg)
	}
	access := checkItem(mkView("config", "identity", kindBody, mustCBOR(t, &device.IdentityMessage{Features: &device.FeatureFlags{RemoteSupport: true}}), testDevice, testFleet), testOrg)
	other := checkItem(mkView("command", "device.control", kindBody, mustCBOR(t, &device.Control{Operation: "reboot"}), testDevice, testFleet2), testOrg)
	pol := testPolicy(t, `{"schema":"admiral.approve-policy/v1","fleets":["`+testFleet+`"],"max_batch":5,
		"config":{"subject_classes":["container","desired","identity"],"images":["ghcr.io/acme/","docker.io/library/nginx"],"require_digest":true},
		"command":{"operations":{"device.control":["reboot"]}}}`)
	noCmd := testPolicy(t, `{"schema":"admiral.approve-policy/v1","fleets":["*"],"max_batch":5,"config":{"subject_classes":["ssh.keys"]}}`)
	noCfg := testPolicy(t, `{"schema":"admiral.approve-policy/v1","devices":["`+testDevice+`"],"max_batch":5,"command":{"operations":{"device.control":["*"]}}}`)
	loose := testPolicy(t, `{"schema":"admiral.approve-policy/v1","fleets":["*"],"max_batch":5,
		"config":{"subject_classes":["desired","identity"],"images":["*"],"allow_host_access":true,"allow_access_grants":true}}`)
	for _, tc := range []struct {
		name string
		p    *approvePolicy
		ci   *checkedItem
		want string // "" allowed, else the rule
	}{
		{"digest under prefix", pol, cfg("ghcr.io/acme/app@sha256:" + sum), ""},
		{"repository entry", pol, cfg("docker.io/library/nginx@sha256:" + sum), ""},
		{"tag", pol, cfg("ghcr.io/acme/app:1"), `"config.require_digest"`},
		{"registry", pol, cfg("evil.example/acme/app@sha256:" + sum), `"config.images"`},
		{"repository is not a prefix", pol, cfg("docker.io/library/nginx2@sha256:" + sum), `"config.images"`},
		{"privileged", pol, set(container.Service{Name: "a", Image: "ghcr.io/acme/a@sha256:" + sum, Privileged: true}), `"config.allow_host_access"`},
		{"privileged allowed", loose, set(container.Service{Name: "a", Image: "x", Privileged: true}), ""},
		{"access", pol, access, `"config.allow_access_grants"`},
		{"access allowed", loose, access, ""},
		{"subject class", loose, cfg("x"), `"config.subject_classes"`},
		{"reboot", pol, cmd("reboot"), ""},
		{"shutdown", pol, cmd("shutdown"), `"command.operations"`},
		{"fleet", pol, other, `"fleets"`},
		{"device listed", noCfg, other, ""},
		{"no command", noCmd, cmd("reboot"), `"command"`},
		{"no config", noCfg, cfg("x"), `"config"`},
	} {
		if !tc.ci.ok() {
			t.Fatalf("%s: item does not check: %v %s", tc.name, tc.ci.problems, tc.ci.refusal)
		}
		got := tc.p.allow(tc.ci, time.Now())
		if (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

// ---- watch ----

func writePolicy(t *testing.T, s string) string {
	p := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func watchFor(t *testing.T, polls int) {
	oldMin, oldMax := watchMinInterval, watchMaxPolls
	watchMinInterval, watchMaxPolls = time.Millisecond, polls
	t.Cleanup(func() { watchMinInterval, watchMaxPolls = oldMin, oldMax })
}

// The unattended signer over several polls: it signs what the policy
// allows, logs every other item once with the reason, survives a 503,
// and after a restart uploads its journaled approval again instead of
// signing a second statement.
func TestApproveWatch(t *testing.T) {
	af := newApproveFake(t)
	a := newMachine(t)
	keySet(t, 1, a)
	pol := writePolicy(t, `{"schema":"admiral.approve-policy/v1","fleets":["`+testFleet+`"],"max_batch":10,"command":{"operations":{"device.control":["reboot"]}}}`)
	reboot := af.add("command", "device.control", kindBody, mustCBOR(t, &device.Control{Operation: "reboot"}), testDevice)
	shutdown := af.add("command", "device.control", kindBody, mustCBOR(t, &device.Control{Operation: "shutdown"}), testDevice)
	held := af.add("config", "container", kindBody, nil, testDevice)
	bad := af.add("command", "device.control", kindBody, mustCBOR(t, &device.Control{Operation: "reboot"}), "aaaaaaaa-0000-4000-8000-000000000009")
	af.mu.Lock()
	held.Withheld, held.Bytes = "the configuration carries secret files or registry credentials", nil
	bad.Bytes = mustCBOR(t, &device.Control{Operation: "reset"})
	af.putFail = 1 // the process "dies" before its upload lands
	af.listFail = 1
	af.mu.Unlock()

	// Run 1: a 503 on the first list, then sign; the upload fails.
	watchFor(t, 2)
	code, out, e := a.approve("", "watch", "--policy", pol, "--interval", "1ms")
	if code != 0 {
		t.Fatalf("run 1: %d\n%s\n%s", code, out, e)
	}
	hasAll(t, "run 1 stderr", e, "watching "+testOrg, "the server had a problem", "(retrying)")
	hasAll(t, "run 1", out, shutdown.ID+" "+testDevice+` command/device.control refused by policy rule "command.operations": operation "shutdown"`,
		held.ID+" "+testDevice+" config/container withheld: the configuration carries", bad.ID+" aaaaaaaa-0000-4000-8000-000000000009 command/device.control MISMATCH:")
	if af.item(reboot.ID).State != "pending" || len(af.uploads) != 0 {
		t.Fatalf("run 1 uploaded: %+v", af.uploads)
	}
	jb, err := os.ReadFile(journalPath(a.keys, testOrg))
	if err != nil || bytes.Count(jb, []byte("\n")) != 1 {
		t.Fatalf("journal after run 1: %v %q", err, jb)
	}
	if fi, _ := os.Stat(journalPath(a.keys, testOrg)); fi.Mode().Perm() != 0o600 {
		t.Errorf("journal mode %v", fi.Mode())
	}
	// Each refused item is logged once, not once per poll.
	if n := strings.Count(out, shutdown.ID); n != 1 {
		t.Errorf("shutdown logged %d times", n)
	}

	// Run 2, a new process: the journaled statement is uploaded again, the
	// second time after one more 503. The watcher forgets items once they
	// leave the pending list: reboot when approved, shutdown when
	// superseded before the third poll.
	lists := af.lists
	af.mu.Lock()
	af.putFail = 1
	af.onList = func(n int) {
		if n == lists+3 {
			shutdown.State = "superseded"
		}
	}
	af.mu.Unlock()
	type snap struct{ seen, reloaded map[string]bool }
	var snaps []snap
	watchAfterPoll = func(w *watcher) { snaps = append(snaps, snap{maps.Clone(w.seen), maps.Clone(w.reloaded)}) }
	t.Cleanup(func() { watchAfterPoll = nil })
	watchFor(t, 3)
	code, out, e = a.approve("", "watch", "--policy", pol, "--interval", "1ms")
	if code != 0 || !strings.Contains(e, "(retrying)") {
		t.Fatalf("run 2: %d\n%s\n%s", code, out, e)
	}
	watchAfterPoll = nil
	if len(snaps) != 3 || !snaps[1].reloaded[reboot.ID] || !snaps[1].seen[shutdown.ID] {
		t.Fatalf("run 2 maps: %+v", snaps)
	}
	if last := snaps[2]; last.seen[shutdown.ID] || last.reloaded[reboot.ID] || !last.seen[held.ID] || len(last.seen) != 2 || len(last.reloaded) != 0 {
		t.Errorf("run 2 maps after the third poll (want only the still pending held and bad items): %+v", last)
	}
	af.mu.Lock()
	af.onList = nil
	af.mu.Unlock()
	hasAll(t, "run 2", out, reboot.ID+" "+testDevice+" command/device.control uploaded again (journaled approval, not signed twice), approval")
	if af.item(reboot.ID).State != "approved" || len(af.uploads) != 1 {
		t.Fatalf("run 2: %s, %d uploads", af.item(reboot.ID).State, len(af.uploads))
	}
	if jb2, _ := os.ReadFile(journalPath(a.keys, testOrg)); !bytes.Equal(jb, jb2) {
		t.Error("run 2 signed again")
	}
	if got := af.lists - lists; got != 3 {
		t.Errorf("%d list requests in 3 polls", got)
	}

	// Run 3: a new allowed item is signed and uploaded at once.
	more := af.add("command", "device.control", kindBody, mustCBOR(t, &device.Control{Operation: "reboot"}), "aaaaaaaa-0000-4000-8000-00000000000a")
	watchFor(t, 2)
	_, out, _ = a.approve("", "watch", "--policy", pol, "--interval", "1ms")
	hasAll(t, "run 3", out, more.ID+" aaaaaaaa-0000-4000-8000-00000000000a command/device.control signed, approval")
	if af.item(more.ID).State != "approved" || len(af.uploads) != 2 {
		t.Fatalf("run 3: %d uploads", len(af.uploads))
	}
	stmts := map[string]bool{}
	for _, u := range af.uploads {
		stmts[string(u.Statement)] = true
	}
	if len(stmts) != 2 {
		t.Errorf("%d statements for 2 signed batches", len(stmts))
	}
	checkNoSeeds(t, af.d, []machine{a}, []string{journalPath(a.keys, testOrg)})

	// Two watchers on one keys directory exclude each other.
	unlock, err := lockJournal(strings.TrimSuffix(journalPath(a.keys, testOrg), ".jsonl") + ".lock")
	if err != nil {
		t.Fatal(err)
	}
	if code, _, e := a.approve("", "watch", "--policy", pol, "--interval", "1ms"); code != 1 || !strings.Contains(e, "another 'approve watch'") {
		t.Errorf("second watcher: %d %s", code, e)
	}
	unlock()
}

// The watcher needs a policy, a sane interval and a signer that may sign
// alone; a fork of the key set history stops it with exit 1, even in the
// middle of a run.
func TestApproveWatchStops(t *testing.T) {
	af := newApproveFake(t)
	a, x := newMachine(t), newMachine(t)
	work := t.TempDir()
	pol := writePolicy(t, `{"schema":"admiral.approve-policy/v1","fleets":["*"],"max_batch":10,"command":{"operations":{"device.control":["*"]}}}`)
	watchFor(t, 5)
	if code, _, e := a.approve("", "watch"); code != 2 || !strings.Contains(e, "--policy FILE is required") {
		t.Errorf("no policy: %d %s", code, e)
	}
	watchMinInterval = time.Second
	if code, _, e := a.approve("", "watch", "--policy", pol, "--interval", "1ms"); code != 2 || !strings.Contains(e, "at least 1s") {
		t.Errorf("interval: %d %s", code, e)
	}
	watchMinInterval = time.Millisecond

	// Mallory's history, built first and kept aside.
	mallory := x.signer(work, "mallory")
	q1 := filepath.Join(work, "m1.json")
	x.ok("init", "--threshold", "1", "--signer", mallory, "--out", q1)
	x.ok("sign", q1)
	x.ok("submit", q1)
	q2 := filepath.Join(work, "m2.json")
	x.ok("change", "--threshold", "1", "--mode", "observe", "--out", q2)
	x.ok("sign", q2)
	x.ok("submit", q2)
	forked := af.sets[testOrg]
	af.sets = map[string][]core.SignedKeySet{}
	keySet(t, 1, a)

	af.add("command", "device.control", kindBody, mustCBOR(t, &device.Control{Operation: "reboot"}), testDevice)
	af.onList = func(n int) {
		if n == 2 {
			af.sets[testOrg] = forked
			af.items = append(af.items, mkView("command", "device.control", kindBody, mustCBOR(t, &device.Control{Operation: "reboot"}), "aaaaaaaa-0000-4000-8000-00000000000b", testFleet))
			af.items[len(af.items)-1].ID = "0c5e4b1a-1f2d-4e5f-8a9b-000000000077"
		}
	}
	code, out, e := a.approve("", "watch", "--policy", pol, "--interval", "1ms")
	if code != 1 || !strings.Contains(e, "REFUSED: the API serves a key set history") {
		t.Fatalf("fork: %d\n%s\n%s", code, out, e)
	}
	if !strings.Contains(out, "signed, approval") || len(af.uploads) != 1 {
		t.Errorf("first poll: %s (%d uploads)", out, len(af.uploads))
	}
}

// A torn last line (a crash while writing) is dropped; damage elsewhere
// stops the watcher; expired entries are compacted away.
func TestApproveJournal(t *testing.T) {
	keys := t.TempDir()
	now := time.Now()
	line := func(id string, exp time.Time) string {
		b, _ := json.Marshal(&journalEntry{V: 1, Class: "command", Statement: []byte{1}, TreeSize: 1, Expires: exp,
			Items: []journalItem{{ID: id, ContentHash: strings.Repeat("0", 64)}}})
		return string(b) + "\n"
	}
	p := journalPath(keys, testOrg)
	_ = os.MkdirAll(filepath.Dir(p), 0o700)
	_ = os.WriteFile(p, []byte(line("a", now.Add(time.Hour))+line("b", now.Add(-time.Hour))+`{"v":1,"cla`), 0o600)
	j, err := openJournal(keys, testOrg, now)
	if err != nil {
		t.Fatal(err)
	}
	if j.live("a", now) == nil || j.live("b", now) != nil {
		t.Error("live entries")
	}
	j.close()
	if b, _ := os.ReadFile(p); string(b) != line("a", now.Add(time.Hour)) {
		t.Errorf("compacted: %q", b)
	}
	_ = os.WriteFile(p, []byte("garbage\n"+line("a", now.Add(time.Hour))), 0o600)
	if _, err := openJournal(keys, testOrg, now); err == nil || !strings.Contains(err.Error(), "damaged at line 1") {
		t.Errorf("damaged: %v", err)
	}
}

// A signer of a threshold-2 key set cannot watch alone.
func TestApproveWatchNeedsOneSigner(t *testing.T) {
	_ = newApproveFake(t)
	a, b := newMachine(t), newMachine(t)
	keySet(t, 2, a, b)
	watchFor(t, 1)
	pol := writePolicy(t, `{"schema":"admiral.approve-policy/v1","fleets":["*"],"max_batch":1,"command":{"operations":{"device.control":["*"]}}}`)
	if code, _, e := a.approve("", "watch", "--policy", pol, "--interval", "1ms"); code != 1 || !strings.Contains(e, "needs 2 signatures: the watcher signs alone") {
		t.Errorf("threshold 2: %d %s", code, e)
	}
}

// ---- list ----

func TestApproveList(t *testing.T) {
	af := newApproveFake(t)
	a := newMachine(t)
	keySet(t, 1, a)
	s := samples(t)
	v := af.add(s[4].class, s[4].sc, s[4].kind, s[4].b, testDevice)
	af.add(s[5].class, s[5].sc, s[5].kind, s[5].b, "aaaaaaaa-0000-4000-8000-000000000009")
	out := a.ok2("list", "--class", "command", "--device", "edge-1")
	hasAll(t, "list", out, "ID", "SUBJECT CLASS", v.ID, "device.control", "enforce", "pending")
	if strings.Contains(out, "trust me") || strings.Contains(out, "container") {
		t.Errorf("list: %s", out)
	}
	q := af.d.requests("GET", "/v1/control/sets/default/pending")
	if last := q[len(q)-1].Query; !strings.Contains(last, "device="+testDevice) || !strings.Contains(last, "class=command") || !strings.Contains(last, "state=pending") {
		t.Errorf("query %s", last)
	}
	var items []pendingView
	if err := json.Unmarshal([]byte(a.ok2("list", "--json")), &items); err != nil || len(items) != 2 || items[0].Bytes != nil {
		t.Fatalf("json: %v %+v", err, items)
	}
	if code, _, e := a.approve("", "list", "--state", "open"); code != 2 || !strings.Contains(e, "--state") {
		t.Errorf("bad state: %d %s", code, e)
	}
}

func (m machine) ok2(args ...string) string {
	m.t.Helper()
	code, out, e := m.approve("", args...)
	if code != 0 {
		m.t.Fatalf("%v: exit %d\n%s\n%s", args, code, out, e)
	}
	return out
}

// Every approve command is in the README and resolves its documented form.
func TestApproveCommandsDocumented(t *testing.T) {
	readme, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	e := &Env{stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
	g, _, err := e.newRoot().Find([]string{"approve"})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, c := range g.Commands() {
		n++
		if !strings.Contains(string(readme), "`"+c.CommandPath()) {
			t.Errorf("README does not document %q", c.CommandPath())
		}
	}
	if n != 7 {
		t.Errorf("%d approve commands", n)
	}
	for _, args := range [][]string{
		{"approve", "list", "--name", "p", "--class", "command", "--device", "d", "--fleet", "f", "--state", "sent", "--json"},
		{"approve", "show", "id", "--json"},
		{"approve", "sign", "a", "b", "--kid", "k", "--delegation", "x", "--ttl", "10m", "--out", "f"},
		{"approve", "sign", "--all", "--class", "config", "--policy", "p", "--yes"},
		{"approve", "submit", "f"},
		{"approve", "watch", "--policy", "p", "--kid", "k", "--delegation", "x", "--interval", "30s", "--keys", "/k"},
		{"approve", "status", "id", "--json"},
		{"approve", "withdraw", "id", "--name", "p"},
		{"approve", "list", "--class", "release", "--state", "withdrawn"},
	} {
		resolveForm(t, args...)
	}
}

// ---- parsers ----

func base64Std(s string) ([]byte, error) {
	var out []byte
	err := json.Unmarshal([]byte(`"`+s+`"`), &out)
	return out, err
}

// approvalProposalSeed is a valid approval proposal for the fuzzer.
func approvalProposalSeed(f testing.TB) []byte {
	k, err := core.GenerateSigner("alice", nil)
	if err != nil {
		f.Fatal(err)
	}
	ks := &core.KeySet{Schema: core.KeySetSchema, Org: testOrg, Version: 1, Threshold: 1, Signers: []core.Signer{k.Signer()},
		Enforce: core.ModeObserve, NotBefore: time.Unix(1700000000, 0).UTC()}
	doc, _ := core.EncodeKeySet(ks)
	sigs, _ := core.SignKeySet(doc, k)
	prev, _ := core.EncodeChain(&core.Chain{Sets: []core.SignedKeySet{{Doc: doc, Signatures: sigs}}})
	var items []approvalItem
	var leaves [][32]byte
	for i, sc := range []string{"device.control", "container", "memtest"} {
		c := sha256.Sum256([]byte(sc))
		l, _ := core.Leaf("command", testDevice, sc, c)
		leaves = append(leaves, l)
		items = append(items, approvalItem{ID: fmt.Sprintf("0c5e4b1a-1f2d-4e5f-8a9b-%012d", i), DeviceID: testDevice, FleetID: testFleet,
			SubjectClass: sc, ContentHash: hex.EncodeToString(c[:]), Leaf: hex.EncodeToString(l[:])})
	}
	root, proofs, _ := core.BuildTree(leaves)
	for i := range items {
		items[i].LeafIndex, items[i].Path = proofs[i].Index, proofs[i].Path
	}
	st, err := core.EncodeStatement(&core.Statement{Org: testOrg, SetVersion: 1, Class: "command", Root: root[:], Issued: 1700000000,
		Expires: 1700000600, Nonce: make([]byte, core.NonceSize)})
	if err != nil {
		f.Fatal(err)
	}
	asigs, _ := core.SignApproval(st, k)
	return (&controlProposal{p: proposal{Schema: proposalSchema, Kind: proposalApproval, Document: st, Previous: prev, Signatures: asigs, Items: items}}).encode()
}

func TestApprovalProposalParse(t *testing.T) {
	b := approvalProposalSeed(t)
	cp, err := parseProposal(b)
	if err != nil || cp.st == nil || len(cp.p.Items) != 3 {
		t.Fatalf("%v", err)
	}
	if state, ok := cp.sigState(); !ok || !strings.Contains(state, "1 of 1 needed (alice)") {
		t.Errorf("sig state %q", state)
	}
	for name, mut := range map[string]func(p *proposal){
		"no items":    func(p *proposal) { p.Items = nil },
		"leaf":        func(p *proposal) { p.Items[1].Leaf = p.Items[0].Leaf },
		"content":     func(p *proposal) { p.Items[1].ContentHash = strings.Repeat("0", 64) },
		"path":        func(p *proposal) { p.Items[2].Path = p.Items[1].Path },
		"dup":         func(p *proposal) { p.Items[2].ID = p.Items[0].ID },
		"no previous": func(p *proposal) { p.Previous = nil },
		"items on a key set": func(p *proposal) {
			p.Kind, p.Document, p.Previous, p.Signatures = proposalKeySet, cp.prev.Doc, nil, nil
		},
	} {
		c, _ := parseProposal(b)
		mut(&c.p)
		if _, err := parseProposal(c.encode()); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
	if len(cp.p.Signatures) != 2 {
		t.Errorf("%d signatures", len(cp.p.Signatures))
	}
}

func FuzzParseApprovalProposal(f *testing.F) {
	f.Add(approvalProposalSeed(f))
	f.Add([]byte(`{"schema":"admiral.org-control-proposal/v1","kind":"approval","document":"","signatures":[],"items":[]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		cp, err := parseProposal(b)
		if err != nil {
			return
		}
		again, err := parseProposal(cp.encode())
		if err != nil {
			t.Fatalf("re-encoded proposal does not parse: %v", err)
		}
		if !bytes.Equal(again.p.Document, cp.p.Document) || len(again.p.Items) != len(cp.p.Items) {
			t.Fatal("proposal changed")
		}
		_, _ = cp.sigState()
	})
}

func FuzzParsePolicy(f *testing.F) {
	f.Add([]byte(`{"schema":"admiral.approve-policy/v1","fleets":["*"],"max_batch":10,"command":{"operations":{"device.control":["reboot"]},"lifetime":"10m"}}`))
	f.Add([]byte(`{"schema":"admiral.approve-policy/v1","devices":["` + testDevice + `"],"max_batch":1,"config":{"subject_classes":["desired"],"images":["ghcr.io/a/"],"require_digest":true}}`))
	ci := checkItem(mkView("command", "device.control", kindBody, mustCBOR(f, &device.Control{Operation: "reboot"}), testDevice, testFleet), testOrg)
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := parsePolicy(b)
		if err != nil {
			return
		}
		_ = p.allow(ci, time.Now())
		if p.MaxBatch < 1 || (p.Config == nil && p.Command == nil) {
			t.Fatalf("accepted a policy that allows nothing: %s", b)
		}
	})
}

// 'approve sign' journals before it uploads: after a failed upload the next
// run uploads the same statement again and never signs a second one.
func TestApproveSignJournalNoDoubleSign(t *testing.T) {
	af := newApproveFake(t)
	a := newMachine(t)
	keySet(t, 1, a)
	v := af.add("command", "device.control", kindBody, rollbackCBOR(t, device.OperationRollback, "rootfs", "2.3.1"), testDevice)
	af.mu.Lock()
	af.putFail = 5
	af.mu.Unlock()
	if code, out, e := a.approve("yes\n", "sign", v.ID); code == 0 {
		t.Fatalf("upload failure succeeded:\n%s\n%s", out, e)
	}
	af.mu.Lock()
	af.putFail = 0
	af.uploads = nil
	af.mu.Unlock()
	code, out, e := a.approve("yes\n", "sign", v.ID)
	if code != 0 || len(af.uploads) != 1 {
		t.Fatalf("rerun: %d %d\n%s\n%s", code, len(af.uploads), out, e)
	}
	hasAll(t, "rerun", out, "was signed on this machine before: uploading that approval again (not signed twice)")
	j, err := openJournal(a.keys, testOrg, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	defer j.close()
	en := j.live(v.ID, time.Now())
	if en == nil || !bytes.Equal(en.Statement, af.uploads[0].Statement) {
		t.Fatalf("the rerun uploaded a statement that is not the journaled one")
	}
}
