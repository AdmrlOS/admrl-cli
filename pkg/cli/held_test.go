package cli

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/qdynamicsco/admrl-core/api/desired"
	"github.com/qdynamicsco/admrl-core/api/device"
	"github.com/qdynamicsco/admrl-core/api/deviceexit"
	"github.com/qdynamicsco/admrl-core/api/localmode"
	"github.com/qdynamicsco/admrl-core/api/updates"
)

const (
	heldID    = "0c5e4b1a-1f2d-4e5f-8a9b-0000000000aa"
	heldBoard = "c-3a204815-32cc-4db7-81f0-259a08e439c4"
	otherDev  = "aaaaaaaa-0000-4000-8000-000000000009"
)

// heldBody is the backend's 202 answer (controllers/helper.go
// writePendingApproval).
func heldBody(id, ctl, class string) map[string]any {
	return map[string]any{"success": true, "msg": "Held for organisation approval", "code": 202,
		"data": map[string]any{"pending_approval": map[string]any{"id": id, "control": ctl, "class": class}}}
}

// holdOn answers key with a held item.
func (af *approveFake) holdOn(key, id, class string) {
	af.d.json(key, 202, heldBody(id, testOrg, class))
}

// pushHeld answers a document write: stored, push held (X-Admrl-Push).
func pushHeld(d *docAPI, key string, doc map[string]any) {
	d.on(key, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Admrl-Push", "held")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(doc)
	})
}

// sendOnApprove makes the device take the approved item: the item's GET
// answers sent once it is approved.
func (af *approveFake) sendOnApprove(id string) {
	af.d.on("GET /v1/control/sets/default/pending/"+id, func(w http.ResponseWriter, r *http.Request) {
		af.mu.Lock()
		it := *af.itemLocked(id)
		if it.State == "approved" {
			af.itemLocked(id).State = "sent"
		}
		af.mu.Unlock()
		reply(w, 200, "Success", it)
	})
}

func (af *approveFake) itemLocked(id string) *pendingView {
	for _, it := range af.items {
		if it.ID == id {
			return it
		}
	}
	return nil
}

func rollbackCBOR(t *testing.T, op device.OperationType, component, version string) []byte {
	return mustCBOR(t, &device.Control{Operation: op, Rollback: &device.RollbackOptions{Component: component, ExpectVersion: version}})
}

func fastHeld(t *testing.T) {
	old := heldPoll
	heldPoll = time.Millisecond
	t.Cleanup(func() { heldPoll = old })
}

// boardRoutes answers a cloud board try up to the try itself.
func boardRoutes(t *testing.T, d *docAPI) {
	bp := "/v1/boards/" + heldBoard
	d.json("POST "+bp+"/revisions", 200, map[string]any{"success": true, "data": map[string]any{"revisions": []map[string]any{{"revision": 2}}}})
	d.json("GET "+bp, 200, map[string]any{"success": true, "data": map[string]any{"revisions": []map[string]any{{"revision": 2, "status": "ready"}}}})
	pt, tt := revisionPoll, tryPoll
	revisionPoll, tryPoll = time.Millisecond, time.Millisecond
	t.Cleanup(func() { revisionPoll, tryPoll = pt, tt })
	t.Chdir(t.TempDir())
	_ = os.WriteFile("admiral.yaml", []byte("board:\n  base: nvidia-orin-nano-super-devkit\n  dts: ./carrier.dts\n"), 0o600)
	_ = os.WriteFile("carrier.dts", []byte("/dts-v1/;\n/ { model = \"lab\"; };\n"), 0o600)
}

func boardTryArgs(d *docAPI) []string {
	return []string{"board", "try", testDevice, "--board", heldBoard, "--api", d.srv.URL, "--org", testOrg}
}

// Every command that can be held goes through the shared detection: the
// fake backend answers each one held, and with no key on this machine each
// says so, names the item (when the answer does) and exits 5.
func TestHeldEveryCommand(t *testing.T) {
	af := newApproveFake(t)
	d := af.d
	t.Setenv("ADMRL_CONTROL_KEYS", filepath.Join(t.TempDir(), "keys"))
	fastPoll(t)
	devDoc := "/v1/devices/" + testDevice + "/document"
	d.json("GET "+devDoc, 200, deviceDoc("rv-7", 7, testFleet))
	d.json("POST "+devDoc+":render", 200, renderReply(testFleet, testFleet2))
	pushHeld(d, "PUT "+devDoc, deviceDoc("rv-8", 8, testFleet))
	pushHeld(d, "PATCH "+devDoc, deviceDoc("rv-8", 8, testFleet))
	af.holdOn("POST /v1/devices/"+testDevice+"/rollback", heldID, "command")
	af.holdOn("POST "+exitPath, heldID, "command")
	af.holdOn("POST "+exitPath+"/confirm", heldID, "command")
	af.holdOn("POST "+exitPath+"/abort", heldID, "command")
	af.holdOn("POST "+exitPath+"/retry", heldID, "command")
	d.json("GET "+exitPath, 200, envelope(xs("staged")))
	af.holdOn("POST /v1/boards/"+heldBoard+"/revisions/2/try", heldID, "command")
	const ro = "5a0e8400-e29b-41d4-a716-446655440077"
	d.json("GET /v1/rollouts/"+ro, 200, map[string]any{"success": true, "data": map[string]any{"id": ro, "name": "up", "type": "config", "status": "in_progress"}})
	d.json("GET /v1/rollouts/"+ro+"/devices", 200, map[string]any{"success": true, "data": []map[string]any{
		{"device_id": testDevice, "device_name": "edge-1", "status": "waiting_approval", "pending_approval": map[string]any{"id": heldID, "control": testOrg}}},
		"pagination": map[string]any{"page": 1, "limit": 100, "total": 1, "totalPages": 1}})
	file := filepath.Join(t.TempDir(), "docs.yaml")
	_ = os.WriteFile(file, []byte("apiVersion: admrl.co/v1\nkind: Device\nmetadata:\n  id: "+testDevice+"\n  resourceVersion: rv-7\nspec:\n  fleet: "+testFleet+"\n"), 0o600)
	fakeEditor(t, "syd", "mel")

	withItem := []string{"Held for organisation approval", "item", heldID, "key set", "default",
		"approve sign " + heldID + " --name default"}
	pushOnly := []string{"was stored; its push to the device waits for an approval", "approve list --device " + testDevice}
	cases := []struct {
		name  string
		args  []string
		wants []string
	}{
		{"rollback", []string{"rollback", "device", testDevice, "system", "--to", "2.3.1", "--yes"}, withItem},
		{"exit arm", armArgs("--yes"), withItem},
		{"exit confirm", []string{"device", "exit", exitNameArg, "--confirm", "--yes"}, withItem},
		{"exit abort", []string{"device", "exit", exitNameArg, "--abort", "--yes"}, withItem},
		{"exit retry", []string{"device", "exit", exitNameArg, "--retry", "--yes"}, withItem},
		{"board try", nil, withItem},
		{"rollout status", []string{"rollout", "status", ro}, withItem},
		{"edit", []string{"edit", "device", testDevice, "--yes"}, pushOnly},
		{"apply", []string{"apply", "-f", file}, pushOnly},
		{"move", []string{"move", "device", testDevice, "--fleet", testFleet}, pushOnly},
		{"override", []string{"override", "device", testDevice, "--set", "env.A=1"}, pushOnly},
	}
	boardRoutes(t, d)
	for _, tc := range cases {
		if tc.wants == nil {
			continue
		}
		args := tc.args
		if args == nil {
			args = boardTryArgs(d)
		}
		code, out, e := cli(t, args...)
		if code != exitHeld {
			t.Errorf("%s: exit %d, want %d\n%s\n%s", tc.name, code, exitHeld, out, e)
			continue
		}
		hasAll(t, tc.name, out+e, tc.wants...)
		if strings.Contains(out+e, "Signing as") {
			t.Errorf("%s: signed without a key", tc.name)
		}
		// --json: stdout is the held answer and nothing else; the
		// command's status lines ("override updated", the rollout
		// table) go to stderr.
		code, out, e = cli(t, append(slices.Clone(args), "--json")...)
		var j heldJSON
		dec := json.NewDecoder(strings.NewReader(out))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&j); code != exitHeld || err != nil || dec.More() || j.Outcome != "held" {
			t.Errorf("%s --json: exit %d, decode %v, want stdout only the held JSON\nstdout:\n%s\nstderr:\n%s", tc.name, code, err, out, e)
		}
	}
	if len(af.uploads) != 0 {
		t.Fatalf("uploads without a key: %d", len(af.uploads))
	}
}

// The gate's refusals that record nothing are explained, not shown as an
// API error or a success.
func TestHeldGateRefusals(t *testing.T) {
	d := newDocAPI(t)
	for code, want := range map[string]string{
		"pending_queue_full":         "queue of items waiting for approval is full",
		"approval_check_unavailable": "approval check is unavailable",
		"device_refused_approval":    "nothing was done: the device refused the organisation approval it was sent with: stale key set",
	} {
		d.json("POST /v1/devices/"+testDevice+"/rollback", 503, map[string]any{"success": false, "msg": "x",
			"data": map[string]any{"error_code": code, "reason": "stale key set"}})
		c, _, e := cli(t, "rollback", "device", testDevice, "system", "--to", "1", "--yes")
		wantCode := 1
		if code == "device_refused_approval" {
			wantCode = exitRefused
		}
		if c != wantCode || !strings.Contains(e, want) {
			t.Errorf("%s: %d %s", code, c, e)
		}
	}
}

// A signer of a threshold-1 key set signs the held rollback in the same
// invocation, it is verified, uploaded and followed until sent; private
// keys never leave the key file.
func TestHeldSignThresholdOne(t *testing.T) {
	af := newApproveFake(t)
	fastHeld(t)
	a := newMachine(t)
	files := keySet(t, 1, a)
	v := af.add("command", "device.control", kindBody, rollbackCBOR(t, device.OperationRollback, "rootfs", "2.3.1"), testDevice)
	af.holdOn("POST /v1/devices/"+testDevice+"/rollback", v.ID, "command")
	af.sendOnApprove(v.ID)
	code, out, e := cliIn(t, "", "rollback", "device", testDevice, "system", "--to", "2.3.1", "--yes", "--keys", a.keys)
	a.log.WriteString(out + e)
	if code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, out, e)
	}
	hasAll(t, "signed", out, "Held for organisation approval: roll back system (rootfs)", "Signing as s0, signer of key set",
		"device operation rollback", "Approve 1 command (valid 30m0s) as s0?", "Uploaded command approval", "Item "+v.ID+": sent to device "+testDevice)
	if len(af.uploads) != 1 || af.item(v.ID).State != "sent" {
		t.Fatalf("uploads %d, state %s", len(af.uploads), af.item(v.ID).State)
	}
	checkNoSeeds(t, af.d, []machine{a}, files)

	// Not sent within --approve-wait: approved, and how to follow it.
	v2 := af.add("command", "device.control", kindBody, rollbackCBOR(t, device.OperationRollback, "initram", "1.9.0"), testDevice)
	af.holdOn("POST /v1/devices/"+testDevice+"/rollback", v2.ID, "command")
	code, out, e = cliIn(t, "", "rollback", "device", testDevice, "agent", "--to", "1.9.0", "--yes", "--approve-wait", "0s", "--keys", a.keys, "--json")
	var j heldJSON
	if code != 0 || json.Unmarshal([]byte(out), &j) != nil || j.Outcome != "approved" || len(j.PendingApproval) != 1 || j.PendingApproval[0].ID != v2.ID {
		t.Fatalf("approved, not sent: %d %s %s", code, out, e)
	}
	hasAll(t, "not sent", e, "approved, not sent yet", "approve status "+v2.ID)
}

// Without --yes the same question as 'approve sign' is asked; no answer is
// no approval and the action stays held (exit 5).
func TestHeldSignAsks(t *testing.T) {
	af := newApproveFake(t)
	a := newMachine(t)
	keySet(t, 1, a)
	v := af.add("command", "exit", kindBody, mustCBOR(t, &deviceexit.Request{Op: deviceexit.OpAbort}), testDevice)
	af.holdOn("POST "+exitPath+"/abort", v.ID, "command")
	code, out, e := cliIn(t, "y\n", "device", "exit", exitNameArg, "--abort", "--keys", a.keys)
	if code != exitHeld || len(af.uploads) != 0 {
		t.Fatalf("unanswered: %d\n%s\n%s", code, out, e)
	}
	hasAll(t, "asked", out, "device exit abort", "Approve 1 command", "Approve it later with: admrl approve sign "+v.ID+" --name default")
}

// The held message is compared with the request before anything else: a
// different operation, parameter or device under the item id is printed
// with the request and never signed.
func TestHeldMismatchNotSigned(t *testing.T) {
	af := newApproveFake(t)
	a := newMachine(t)
	keySet(t, 1, a)
	for name, c := range map[string]struct {
		b    []byte
		dev  string
		want string
	}{
		"other operation": {mustCBOR(t, &device.Control{Operation: device.OperationReboot}), testDevice, "operation: asked rollback, held reboot"},
		"other version":   {rollbackCBOR(t, device.OperationRollback, "rootfs", "1.0.0"), testDevice, "expected version: asked 2.3.1, held 1.0.0"},
		"other device":    {rollbackCBOR(t, device.OperationRollback, "rootfs", "2.3.1"), otherDev, "device: asked " + testDevice + ", held " + otherDev},
		"other class":     {mustCBOR(t, &deviceexit.Request{Op: deviceexit.OpAbort}), testDevice, "message: asked a device.control rollback, held a exit message"},
	} {
		sc := "device.control"
		if strings.HasPrefix(name, "other class") {
			sc = "exit"
		}
		v := af.add("command", sc, kindBody, c.b, c.dev)
		af.holdOn("POST /v1/devices/"+testDevice+"/rollback", v.ID, "command")
		code, out, e := cliIn(t, "yes\n", "rollback", "device", testDevice, "system", "--to", "2.3.1", "--yes", "--keys", a.keys)
		if code != 1 || !strings.Contains(e, "the held message is not what this command asked for") {
			t.Errorf("%s: %d\n%s\n%s", name, code, out, e)
		}
		hasAll(t, name, out, "is not what this command asked for", "asked", "held", c.want)
	}
	if len(af.uploads) != 0 {
		t.Fatalf("signed a mismatch: %d uploads", len(af.uploads))
	}
}

// One comparison per command kind.
func TestHeldCompare(t *testing.T) {
	sum := strings.Repeat("ab", 32)
	ci := func(sc, kind string, b []byte, dev string) *checkedItem {
		v := mkView("command", sc, kind, b, dev, testFleet)
		if kind == kindBundle {
			v = mkView("config", sc, kind, b, dev, testFleet)
		}
		c := checkItem(v, testOrg)
		if !c.ok() {
			t.Fatalf("%s: %v %s", sc, c.problems, c.refusal)
		}
		return c
	}
	exitArm := func(url, sha string, auto bool) []byte {
		return mustCBOR(t, &deviceexit.Request{Op: deviceexit.OpArm, Image: &deviceexit.Image{URL: url, SHA256: sha}, AutoConfirm: auto})
	}
	f := false
	restore := &restoreBody{CaptureID: "cap-1", AllVolumes: &f, Volumes: []restoreVolume{{Set: "shop", Name: "db", Dest: "/var/db", Mode: "replace"}}}
	heldRestore := mustCBOR(t, &deviceexit.Request{Op: deviceexit.OpArm, Restore: &deviceexit.Restore{CaptureID: "cap-1", AllVolumes: &f,
		Volumes: []deviceexit.VolumeMap{{Set: "shop", Name: "db", Dest: "/var/db", Mode: "replace"}}}})
	art := func(board string, rev uint32, devs ...string) []byte {
		a := &updates.BoardArtifact{BoardID: board, Revision: rev, BaseTarget: "jetson", BaseVersion: "1.2", SHA256: sum}
		if devs != nil {
			a.Dev = &updates.BoardDev{Devices: devs, Expires: time.Now().Add(time.Hour).Unix()}
		}
		b, _ := json.Marshal(a)
		return mustCBOR(t, &localmode.CloudBoardTry{Artifact: b})
	}
	view, _ := desired.ApprovalView(mustCBOR(t, &desired.Bundle{Generation: 1, Identity: &device.IdentityMessage{Identity: &device.Identification{DeviceId: testDevice, FleetId: testFleet}}}))
	rb := matchRollback("rootfs", "2.3.1")
	cases := []struct {
		name string
		req  *heldReq
		item *checkedItem
		want string // "" matches
	}{
		{"rollback", &heldReq{device: testDevice, match: rb}, ci("device.control", kindBody, rollbackCBOR(t, device.OperationRollback, "rootfs", "2.3.1"), testDevice), ""},
		{"rollback component", &heldReq{device: testDevice, match: rb}, ci("device.control", kindBody, rollbackCBOR(t, device.OperationRollback, "initram", "2.3.1"), testDevice), "component: asked rootfs, held initram"},
		{"rollback wipe", &heldReq{device: testDevice, match: rb}, ci("device.control", kindBody, mustCBOR(t, &device.Control{Operation: device.OperationRollback,
			Rollback: &device.RollbackOptions{Component: "rootfs", ExpectVersion: "2.3.1"}, WipeOptions: &device.WipeOptions{}}), testDevice), "options: asked none"},
		{"rollback device", &heldReq{device: otherDev, match: rb}, ci("device.control", kindBody, rollbackCBOR(t, device.OperationRollback, "rootfs", "2.3.1"), testDevice), "device: asked " + otherDev},
		{"exit arm", &heldReq{device: testDevice, match: matchExit("arm", &deviceexit.Image{URL: "https://i/a", SHA256: sum}, nil, true)}, ci("exit", kindBody, exitArm("https://i/a", sum, true), testDevice), ""},
		{"exit url", &heldReq{device: testDevice, match: matchExit("arm", &deviceexit.Image{URL: "https://i/a", SHA256: sum}, nil, true)}, ci("exit", kindBody, exitArm("https://evil/a", sum, true), testDevice), "image URL: asked https://i/a, held https://evil/a"},
		{"exit sha", &heldReq{device: testDevice, match: matchExit("arm", &deviceexit.Image{URL: "https://i/a", SHA256: sum}, nil, true)}, ci("exit", kindBody, exitArm("https://i/a", strings.Repeat("cd", 32), true), testDevice), "image sha256"},
		{"exit confirms itself", &heldReq{device: testDevice, match: matchExit("arm", &deviceexit.Image{URL: "https://i/a", SHA256: sum}, nil, false)}, ci("exit", kindBody, exitArm("https://i/a", sum, true), testDevice), "confirms itself: asked false, held true"},
		{"exit image for restore", &heldReq{device: testDevice, match: matchExit("arm", nil, restore, false)}, ci("exit", kindBody, exitArm("https://i/a", sum, false), testDevice), "image: asked a restore, held an image"},
		{"restore", &heldReq{device: testDevice, match: matchExit("arm", nil, restore, false)}, ci("exit", kindBody, heldRestore, testDevice), ""},
		{"exit op", &heldReq{device: testDevice, match: matchExit("abort", nil, nil, false)}, ci("exit", kindBody, mustCBOR(t, &deviceexit.Request{Op: deviceexit.OpConfirm}), testDevice), "operation: asked abort, held confirm"},
		{"board try", &heldReq{device: testDevice, match: matchBoardTry("b1", 2, testDevice)}, ci("board.try", kindBody, art("b1", 2, testDevice), testDevice), ""},
		{"board revision", &heldReq{device: testDevice, match: matchBoardTry("b1", 2, testDevice)}, ci("board.try", kindBody, art("b1", 3), testDevice), "revision: asked 2, held 3"},
		{"board dev other device", &heldReq{device: testDevice, match: matchBoardTry("b1", 2, testDevice)}, ci("board.try", kindBody, art("b1", 2, otherDev), testDevice), "not for device"},
		{"rollout op", &heldReq{device: testDevice, match: matchOperation("device.control", "rollback")}, ci("device.control", kindBody, mustCBOR(t, &device.Control{Operation: device.OperationReboot}), testDevice), "asked device.control rollback, held device.control reboot"},
		{"config bundle", &heldReq{device: testDevice, config: true}, ci("desired", kindBundle, view, testDevice), ""},
		{"config got command", &heldReq{device: testDevice, config: true}, ci("device.control", kindBody, rollbackCBOR(t, device.OperationRollback, "rootfs", "1"), testDevice), "asked a configuration change"},
		{"command got bundle", &heldReq{what: "x", device: testDevice, match: rb}, ci("desired", kindBundle, view, testDevice), "held a configuration bundle"},
		{"no comparison", &heldReq{device: testDevice}, ci("device.control", kindBody, rollbackCBOR(t, device.OperationRollback, "rootfs", "1"), testDevice), "cannot compare"},
	}
	for _, tc := range cases {
		d := strings.Join(tc.req.compare(tc.item), "\n")
		if (tc.want == "") != (d == "") || !strings.Contains(d, tc.want) {
			t.Errorf("%s: %q, want %q", tc.name, d, tc.want)
		}
	}
}

// A delegate whose delegation covers the item signs it; a board try held
// for a dev build of another device is refused as a mismatch.
func TestHeldDelegateBoardTry(t *testing.T) {
	af := newApproveFake(t)
	fastHeld(t)
	a, dm := newMachine(t), newMachine(t)
	keySet(t, 1, a)
	dave := signerOf(t, dm.signer(t.TempDir(), "dave"))
	af.delegation(t, a, "s0", dave, []string{"command"}, []string{testFleet}, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
	sum := strings.Repeat("ab", 32)
	try := func(devs ...string) *pendingView {
		b, _ := json.Marshal(&updates.BoardArtifact{BoardID: heldBoard, Revision: 2, BaseTarget: "jetson", BaseVersion: "1.2", SHA256: sum,
			Dev: &updates.BoardDev{Devices: devs, Expires: time.Now().Add(time.Hour).Unix()}})
		return af.add("command", "board.try", kindBody, mustCBOR(t, &localmode.CloudBoardTry{Artifact: b}), testDevice)
	}
	// The delegate's machine took the chain before (approve sign does).
	first := try(testDevice)
	dm.approve("no\n", "sign", first.ID)
	boardRoutes(t, af.d)
	af.d.json("GET /v1/devices/"+testDevice+"/state", 200, map[string]any{"success": true, "data": map[string]any{
		"state": map[string]any{"boardTry": map[string]any{"revision": 2, "outcome": "kept"}}}})

	bad := try(otherDev)
	af.holdOn("POST /v1/boards/"+heldBoard+"/revisions/2/try", bad.ID, "command")
	code, out, e := cliIn(t, "", append(boardTryArgs(af.d), "--yes", "--keys", dm.keys)...)
	if code != 1 || !strings.Contains(out, "dev build: for "+otherDev+", not for device "+testDevice) || len(af.uploads) != 0 {
		t.Fatalf("other device's dev build: %d\n%s\n%s", code, out, e)
	}

	af.holdOn("POST /v1/boards/"+heldBoard+"/revisions/2/try", first.ID, "command")
	af.sendOnApprove(first.ID)
	code, out, e = cliIn(t, "", append(boardTryArgs(af.d), "--yes", "--keys", dm.keys)...)
	if len(af.uploads) != 1 || af.uploads[0].DelegationID == "" {
		t.Fatalf("delegate: %d %+v\n%s\n%s", code, af.uploads, out, e)
	}
	hasAll(t, "delegate", out, "Signing as dave, delegate under delegation", "try board "+heldBoard+" revision 2", "sent to device")
	hasAll(t, "followed", out+e, "trial-booting revision 2")
}

// A key set of threshold 2: the first signer writes the proposal in the
// current directory, prints the next signer's command and exits 6; the
// next signer and a submit approve it. --approval-out names the file.
func TestHeldProposalTwoOfThree(t *testing.T) {
	af := newApproveFake(t)
	a, b, c := newMachine(t), newMachine(t), newMachine(t)
	files := keySet(t, 2, a, b, c)
	b.ok("verify") // the signer and the submitter need a verified chain
	c.ok("verify")
	t.Chdir(t.TempDir())
	v := af.add("command", "device.control", kindBody, rollbackCBOR(t, device.OperationRollback, "rootfs", "2.3.1"), testDevice)
	af.holdOn("POST /v1/devices/"+testDevice+"/rollback", v.ID, "command")
	code, out, e := cliIn(t, "", "rollback", "device", testDevice, "system", "--to", "2.3.1", "--yes", "--keys", a.keys)
	a.log.WriteString(out + e)
	prop := "approval-" + v.ID + ".proposal.json"
	if code != exitPartial {
		t.Fatalf("proposal: %d\n%s\n%s", code, out, e)
	}
	hasAll(t, "proposal", out, "needs 2 signatures. The next signer runs: admrl approve sign "+prop+" --org "+testOrg)
	if len(af.uploads) != 0 {
		t.Fatal("uploaded below the threshold")
	}
	if code, out, e := b.approve("yes\n", "sign", prop); code != 0 || !strings.Contains(out, "Enough signatures") {
		t.Fatalf("bob: %d %s %s", code, out, e)
	}
	if code, out, e := c.approve("", "submit", prop); code != 0 || af.item(v.ID).State != "approved" {
		t.Fatalf("submit: %d %s %s", code, out, e)
	}
	checkNoSeeds(t, af.d, []machine{a, b, c}, append(files, prop))

	v2 := af.add("command", "device.control", kindBody, rollbackCBOR(t, device.OperationRollback, "initram", "1.9.0"), testDevice)
	af.holdOn("POST /v1/devices/"+testDevice+"/rollback", v2.ID, "command")
	named := filepath.Join(t.TempDir(), "p.json")
	code, out, e = cliIn(t, "", "rollback", "device", testDevice, "agent", "--to", "1.9.0", "--yes", "--approval-out", named, "--keys", a.keys)
	if _, err := os.Stat(named); code != exitPartial || err != nil || !strings.Contains(out, "approve sign "+named) {
		t.Fatalf("--approval-out: %d %v\n%s\n%s", code, err, out, e)
	}
}

// --no-sign and --json: never signed, the item in JSON, exit 5.
func TestHeldNoSignJSON(t *testing.T) {
	af := newApproveFake(t)
	a := newMachine(t)
	keySet(t, 1, a)
	v := af.add("command", "device.control", kindBody, rollbackCBOR(t, device.OperationRollback, "rootfs", "2.3.1"), testDevice)
	af.holdOn("POST /v1/devices/"+testDevice+"/rollback", v.ID, "command")
	code, out, e := cliIn(t, "", "rollback", "device", testDevice, "system", "--to", "2.3.1", "--yes", "--no-sign", "--json", "--keys", a.keys)
	var j heldJSON
	if code != exitHeld || json.Unmarshal([]byte(out), &j) != nil || len(af.uploads) != 0 {
		t.Fatalf("%d\n%s\n%s", code, out, e)
	}
	if j.Outcome != "held" || len(j.PendingApproval) != 1 || j.PendingApproval[0].ID != v.ID || j.PendingApproval[0].Class != "command" ||
		j.Command != "admrl approve sign "+v.ID+" --name default" {
		t.Errorf("json: %+v", j)
	}
	hasAll(t, "stderr", e, "Held for organisation approval")
}

// A key that is no signer and holds no covering delegation is not usable:
// the action is reported held with the reason.
func TestHeldNoUsableKey(t *testing.T) {
	af := newApproveFake(t)
	a, other := newMachine(t), newMachine(t)
	keySet(t, 1, a)
	other.signer(t.TempDir(), "eve")
	v := af.add("command", "device.control", kindBody, rollbackCBOR(t, device.OperationRollback, "rootfs", "2.3.1"), testDevice)
	other.approve("no\n", "sign", "--all", "--kid", "eve") // takes the chain
	af.holdOn("POST /v1/devices/"+testDevice+"/rollback", v.ID, "command")
	code, out, e := cliIn(t, "", "rollback", "device", testDevice, "system", "--to", "2.3.1", "--yes", "--keys", other.keys)
	if code != exitHeld || len(af.uploads) != 0 {
		t.Fatalf("%d\n%s\n%s", code, out, e)
	}
	hasAll(t, "no key", out, "not signed", "is a signer of key set default version 1 or the delegate", "approve sign "+v.ID+" --name default")
}

// Several held items in one call (a rollout's devices): one outline each,
// one question, one approval.
func TestHeldRolloutBatch(t *testing.T) {
	af := newApproveFake(t)
	fastHeld(t)
	a := newMachine(t)
	keySet(t, 1, a)
	v1 := af.add("command", "device.control", kindBody, rollbackCBOR(t, device.OperationRollback, "rootfs", ""), testDevice)
	v2 := af.add("command", "device.control", kindBody, rollbackCBOR(t, device.OperationRollback, "rootfs", ""), otherDev)
	af.sendOnApprove(v1.ID)
	af.sendOnApprove(v2.ID)
	const ro = "5a0e8400-e29b-41d4-a716-446655440077"
	af.d.json("GET /v1/rollouts/"+ro, 200, map[string]any{"success": true, "data": map[string]any{"id": ro, "name": "back", "type": "rollback", "status": "in_progress"}})
	row := func(dev, id string) map[string]any {
		return map[string]any{"device_id": dev, "device_name": dev[:4], "status": "waiting_approval", "pending_approval": map[string]any{"id": id, "control": testOrg}}
	}
	af.d.json("GET /v1/rollouts/"+ro+"/devices", 200, map[string]any{"success": true, "data": []map[string]any{row(testDevice, v1.ID), row(otherDev, v2.ID)},
		"pagination": map[string]any{"page": 1, "limit": 100, "total": 2, "totalPages": 1}})
	code, out, e := cliIn(t, "yes\n", "rollout", "status", ro, "--keys", a.keys)
	if code != 0 {
		t.Fatalf("%d\n%s\n%s", code, out, e)
	}
	if strings.Count(out, "device operation rollback") != 2 || strings.Count(out, "Approve 2 command") != 1 || len(af.uploads) != 1 {
		t.Fatalf("batch: %d uploads\n%s", len(af.uploads), out)
	}
	hasAll(t, "batch", out, "Item "+v1.ID+": sent", "Item "+v2.ID+": sent")
}

// An upload that fails after signing is retried with the journaled
// statement on the next run: never signed twice.
func TestHeldJournalNoDoubleSign(t *testing.T) {
	af := newApproveFake(t)
	fastHeld(t)
	a := newMachine(t)
	keySet(t, 1, a)
	v := af.add("command", "device.control", kindBody, rollbackCBOR(t, device.OperationRollback, "rootfs", "2.3.1"), testDevice)
	af.holdOn("POST /v1/devices/"+testDevice+"/rollback", v.ID, "command")
	af.sendOnApprove(v.ID)
	af.mu.Lock()
	af.putFail = 5
	af.mu.Unlock()
	args := []string{"rollback", "device", testDevice, "system", "--to", "2.3.1", "--yes", "--keys", a.keys}
	if code, out, e := cliIn(t, "", args...); code == 0 {
		t.Fatalf("upload failure succeeded:\n%s\n%s", out, e)
	}
	af.mu.Lock()
	af.putFail = 0
	af.mu.Unlock()
	code, out, e := cliIn(t, "", args...)
	if code != 0 || len(af.uploads) != 1 {
		t.Fatalf("retry: %d %d\n%s\n%s", code, len(af.uploads), out, e)
	}
	hasAll(t, "retry", out, "was signed on this machine before: uploading that approval again (not signed twice)", "sent to device")
}

// A held configuration push (document write): the item is found for the
// device, the outline and the earlier bundle with its verified approval
// are the check, and --yes alone does not sign it.
func TestHeldConfigBundle(t *testing.T) {
	af := newApproveFake(t)
	fastHeld(t)
	a := newMachine(t)
	keySet(t, 1, a)
	bundle := func(gen int64, svc string) []byte {
		view, err := desired.ApprovalView(mustCBOR(t, &desired.Bundle{Generation: gen, System: &desired.SystemSpec{Hostname: svc},
			Identity: &device.IdentityMessage{Identity: &device.Identification{DeviceId: testDevice, FleetId: testFleet}}}))
		if err != nil {
			t.Fatal(err)
		}
		return view
	}
	old := af.add("config", "desired", kindBundle, bundle(1, "edge-a"), testDevice)
	if code, out, e := a.approve("yes\n", "sign", old.ID); code != 0 {
		t.Fatalf("earlier: %d %s %s", code, out, e)
	}
	cur := af.add("config", "desired", kindBundle, bundle(2, "edge-b"), testDevice)
	af.sendOnApprove(cur.ID)
	devDoc := "/v1/devices/" + testDevice + "/document"
	af.d.json("GET "+devDoc, 200, deviceDoc("rv-7", 7, testFleet))
	af.d.json("POST "+devDoc+":render", 200, renderReply(testFleet, testFleet2))
	pushHeld(af.d, "PUT "+devDoc, deviceDoc("rv-8", 8, testFleet))
	fakeEditor(t, "syd", "mel")

	code, out, e := cliIn(t, "", "edit", "device", testDevice, "--yes", "--keys", a.keys)
	if code != exitHeld || len(af.uploads) != 1 {
		t.Fatalf("--yes alone: %d %d\n%s\n%s", code, len(af.uploads), out, e)
	}
	hasAll(t, "outline", out, "device/edge-1 edited", "Held for organisation approval: the change to device/edge-1", cur.ID,
		"earlier bundle: item "+old.ID+" (approved", "approval verified (approval 7d1e2f3a", "key set version 1)",
		"- system hostname edge-a", "+ system hostname edge-b",
		"A configuration is rendered by Admiral: it cannot be compared with your request")
	code, out, e = cliIn(t, "", "edit", "device", testDevice, "--yes", "--yes-config", "--keys", a.keys)
	if code != 0 || len(af.uploads) != 2 || !strings.Contains(out, "sent to device") {
		t.Fatalf("--yes-config: %d\n%s\n%s", code, out, e)
	}

	// The baseline's approval as the API returns it is checked here.
	apID := af.item(cur.ID).ApprovalID
	af.mu.Lock()
	ap := af.approvals[apID]
	sigs := ap["signatures"]
	ap["signatures"] = nil
	af.mu.Unlock()
	next := af.add("config", "desired", kindBundle, bundle(3, "edge-c"), testDevice)
	_, out, _ = a.approve("", "show", next.ID)
	hasAll(t, "no signatures", out, "approval not verified: the API does not return its statement and signatures")
	af.mu.Lock()
	ap["signatures"] = sigs
	ap["items"] = []map[string]any{}
	af.mu.Unlock()
	_, out, _ = a.approve("", "show", next.ID)
	hasAll(t, "no leaves", out, "approval not verified: the API returns 0 of its 1 leaves and no inclusion path")
}

// The outline of a device exit says what its operation does to the disk:
// an abort cancels and erases nothing; arm, confirm and retry warn.
func TestDecodeExitOutline(t *testing.T) {
	for op, want := range map[string]string{
		deviceexit.OpArm:     "ERASES THE DEVICE when it completes",
		deviceexit.OpConfirm: "ERASES THE DEVICE",
		deviceexit.OpRetry:   "ERASES THE DEVICE when it completes",
		deviceexit.OpAbort:   "cancels the pending exit before the write starts, erases nothing",
		"future-op":          "ERASES THE DEVICE when it completes",
	} {
		req := &deviceexit.Request{Op: op}
		if op == deviceexit.OpArm {
			req.Image = &deviceexit.Image{URL: "https://example.com/os.img", SHA256: strings.Repeat("a", 64)}
		}
		d, err := decodeExit(mustCBOR(t, req))
		if err != nil || len(d.lines) != 1 {
			t.Fatalf("%s: %v %q", op, err, d.lines)
		}
		line := d.lines[0]
		if !strings.Contains(line, want) {
			t.Errorf("%s: %q, want %q", op, line, want)
		}
		if op == deviceexit.OpAbort && strings.Contains(line, "ERASES") {
			t.Errorf("abort warns of an erase: %q", line)
		}
	}
}
