package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/qdynamicsco/admrl-cli/pkg/api"
	"github.com/qdynamicsco/admrl-core/api/desired"
	core "github.com/qdynamicsco/admrl-core/api/orgcontrol"
)

const (
	testCfg   = "c0f1c000-0000-4000-8000-000000000001"
	sealDev2  = "6a0d8c6e-5b7f-4c41-9d0e-000000000002"
	sealDev3  = "6a0d8c6e-5b7f-4c41-9d0e-000000000003"
	sealDev4  = "6a0d8c6e-5b7f-4c41-9d0e-000000000004"
	sealDev5  = "6a0d8c6e-5b7f-4c41-9d0e-000000000005"
	otherOrg  = "0b9f1c2e-1111-4222-8333-000000000000"
	sealPlain = "s3cr3t-value-for-the-seal-test\n"
)

// The backend's request shapes (secret_file_controller.go and
// org_control_seal_controller.go as built), decoded strictly here: a field
// this admrl sends under another name fails the test.
type beWrap struct {
	FileID     string `json:"file_id,omitempty"`
	DeviceID   string `json:"device_id"`
	KeyFP      string `json:"key_fp"`
	Hash       string `json:"hash,omitempty"`
	WrapBase64 string `json:"wrap_base64"`
}

type beUpload struct {
	ID            string `json:"id,omitempty"`
	Path          string `json:"path"`
	Mode          string `json:"mode,omitempty"`
	UID           int    `json:"uid,omitempty"`
	GID           int    `json:"gid,omitempty"`
	ContentBase64 string `json:"content_base64,omitempty"`
	Sealed        *struct {
		CTBase64 string   `json:"ct_base64"`
		Hash     string   `json:"hash"`
		Wraps    []beWrap `json:"wraps"`
	} `json:"sealed,omitempty"`
}

type fakeSealed struct {
	core.SealedFile
	scope, scopeID, hash string
}

// sealFake serves the secret file routes, the key set read-back and the
// seal routes with the backend's checks: the SealedHash is recomputed, the
// id rule applied, each wrap must be WrapSize bytes for a device in scope
// whose stored key fingerprint is key_fp.
type sealFake struct {
	t        *testing.T
	d        *docAPI
	mu       sync.Mutex
	fleets   []string
	devices  []map[string]any
	usage    []map[string]any
	storedFP map[string]string // device -> the seal key fingerprint the backend holds
	files    map[string]*fakeSealed
	wraps    map[string][]byte // file/device
	missing  []sealMissingJSON
	uploads  []string
	puts     [][]beWrap
	deleted  []string
	failCode string
	failStat int
}

func newSealFake(t *testing.T) *sealFake {
	d := newDocAPI(t)
	f := &sealFake{t: t, d: d, fleets: []string{testFleet}, storedFP: map[string]string{}, files: map[string]*fakeSealed{}, wraps: map[string][]byte{},
		usage: []map[string]any{{"id": testFleet, "name": "staging", "devices": 4}, {"id": testFleet2, "name": "prod", "devices": 5}}}
	d.fallback = f.serve
	return f
}

func (f *sealFake) addDevice(id, name string, capable bool, fp string) {
	f.devices = append(f.devices, map[string]any{"device_id": id, "name": name, "fleet_id": testFleet, "agent_too_old": false,
		"microcontroller": false, "seal_key_fp": fp, "seal_capable": capable, "seal_missing": 0, "conditions": []any{}})
	f.storedFP[id] = fp
}

func (f *sealFake) inScope(scope, scopeID, dev string) bool {
	if scope == "device" {
		return scopeID == dev
	}
	for _, d := range f.devices {
		if d["device_id"] == dev {
			return scopeID == testCfg
		}
	}
	return false
}

func (f *sealFake) list(scope, scopeID string) []map[string]any {
	out := []map[string]any{}
	for id, x := range f.files {
		if x.scope == scope && x.scopeID == scopeID {
			out = append(out, map[string]any{"id": id, "scope": scope, "path": x.Path, "mode": fmt.Sprintf("%04o", x.Mode), "uid": x.UID, "gid": x.GID,
				"size": len(x.CT) - 28, "sha256": "", "sealed": true, "sealed_hash": x.hash, "updated_at": "2026-12-08T00:00:00Z"})
		}
	}
	return out
}

func (f *sealFake) refuse(w http.ResponseWriter, status int, code, msg string) {
	reply(w, status, msg, map[string]string{"error_code": code})
}

// checkWraps is the backend's all-or-nothing wrap check.
func (f *sealFake) checkWraps(w http.ResponseWriter, ws []beWrap, file func(beWrap) *fakeSealed) bool {
	if len(ws) > maxWrapsPerRequest {
		reply(w, 400, "too many wraps", nil)
		return false
	}
	for _, x := range ws {
		b, err := base64.StdEncoding.DecodeString(x.WrapBase64)
		if err != nil || len(b) != core.WrapSize || len(x.KeyFP) != 64 {
			f.refuse(w, 400, "seal_wrap_invalid", "bad wrap")
			return false
		}
		fl := file(x)
		switch {
		case fl == nil:
			f.refuse(w, 404, "seal_file_not_found", "sealed file "+x.FileID+" not found")
			return false
		case x.Hash != "" && x.Hash != fl.hash:
			f.refuse(w, 409, "seal_stale", "stale")
			return false
		case f.storedFP[x.DeviceID] == "" && !f.inScope(fl.scope, fl.scopeID, x.DeviceID):
			f.refuse(w, 404, "seal_device_not_found", "device "+x.DeviceID+" not found")
			return false
		case !f.inScope(fl.scope, fl.scopeID, x.DeviceID):
			f.refuse(w, 400, "seal_device_out_of_scope", "device "+x.DeviceID+" is not in this file's scope")
			return false
		case f.storedFP[x.DeviceID] != x.KeyFP:
			f.refuse(w, 409, "seal_key_changed", "device "+x.DeviceID+" holds another seal key")
			return false
		}
	}
	return true
}

func (f *sealFake) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("X-Organization-ID") != testOrg || r.Header.Get("Authorization") != "Bearer admrl_cli_t" {
		reply(w, 400, "org or token missing", nil)
		return
	}
	var body bytes.Buffer
	_, _ = body.ReadFrom(r.Body)
	p := strings.TrimPrefix(r.URL.Path, "/v1/")
	switch {
	case p == "configurations/"+testCfg+"/document" && r.Method == http.MethodGet:
		reply(w, 200, "Success", map[string]any{"apiVersion": "admrl.co/v1", "kind": "Configuration", "metadata": map[string]any{"id": testCfg, "name": "web"},
			"status": map[string]any{"fleetUsage": f.usage}})
	case p == "control/sets/default/devices" && r.Method == http.MethodGet:
		reply(w, 200, "Success", map[string]any{"control_id": testOrg, "newest": 1, "fleets": f.fleets, "devices": f.devices,
			"pagination": map[string]any{"page": 1, "limit": 200, "total": len(f.devices), "totalPages": 1}})
	case p == "control/sets/default/seal/missing" && r.Method == http.MethodGet:
		if r.URL.Query().Get("limit") != "200" {
			reply(w, 400, "limit", nil)
			return
		}
		reply(w, 200, "Success", map[string]any{"control_id": testOrg, "items": f.missing,
			"pagination": map[string]any{"page": 1, "limit": 200, "total": 1, "totalPages": 1}})
	case p == "control/sets/default/seal/wraps" && r.Method == http.MethodPut:
		var req struct {
			Wraps []beWrap `json:"wraps"`
		}
		if err := decodeStrictJSON(body.Bytes(), &req); err != nil || len(req.Wraps) == 0 {
			reply(w, 400, "Invalid request body", nil)
			return
		}
		for _, x := range req.Wraps {
			if x.FileID == "" || x.Hash == "" {
				reply(w, 400, "file_id and hash are required in a batch", nil)
				return
			}
		}
		if !f.checkWraps(w, req.Wraps, func(x beWrap) *fakeSealed { return f.files[x.FileID] }) {
			return
		}
		for _, x := range req.Wraps {
			f.wraps[x.FileID+"/"+x.DeviceID], _ = base64.StdEncoding.DecodeString(x.WrapBase64)
		}
		f.puts = append(f.puts, req.Wraps)
		reply(w, 200, "Wraps stored", map[string]int{"stored": len(req.Wraps)})
	case p == "configurations/"+testCfg+"/secret-files" || p == "devices/"+testDevice+"/secret-files":
		scope, scopeID := "configuration", testCfg
		if strings.HasPrefix(p, "devices/") {
			scope, scopeID = "device", testDevice
		}
		switch r.Method {
		case http.MethodGet:
			reply(w, 200, "Secret files retrieved", map[string]any{"enabled": true, "files": f.list(scope, scopeID),
				"limits": map[string]int{"max_file_bytes": 65536, "max_files_per_scope": 32, "max_total_bytes": 524288}})
		case http.MethodPost:
			f.upload(w, scope, scopeID, body.Bytes())
		default:
			reply(w, 405, "method", nil)
		}
	case strings.HasPrefix(p, "configurations/"+testCfg+"/secret-files/") && r.Method == http.MethodDelete:
		id := strings.TrimPrefix(p, "configurations/"+testCfg+"/secret-files/")
		if f.files[id] == nil {
			reply(w, 404, "Secret file not found", nil)
			return
		}
		delete(f.files, id)
		f.deleted = append(f.deleted, id)
		reply(w, 200, "Secret file deleted", nil)
	default:
		reply(w, 404, "no route "+r.Method+" "+p, nil)
	}
}

func (f *sealFake) upload(w http.ResponseWriter, scope, scopeID string, body []byte) {
	f.uploads = append(f.uploads, string(body))
	var in beUpload
	if err := decodeStrictJSON(body, &in); err != nil {
		reply(w, 400, "Invalid request payload: "+err.Error(), nil)
		return
	}
	if f.failCode != "" {
		f.refuse(w, f.failStat, f.failCode, "refused for the test")
		return
	}
	if in.Sealed == nil {
		f.refuse(w, 409, "control_sealed_required", "upload the file sealed")
		return
	}
	if in.ContentBase64 != "" {
		reply(w, 400, "content_base64 and sealed are exclusive", nil)
		return
	}
	var mode uint32
	for _, c := range in.Mode {
		mode = mode<<3 | uint32(c-'0')
	}
	ct, err := base64.StdEncoding.DecodeString(in.Sealed.CTBase64)
	if err != nil {
		reply(w, 400, "ct_base64 is not valid base64", nil)
		return
	}
	sf := core.SealedFile{ID: in.ID, Path: in.Path, Mode: mode, UID: uint32(in.UID), GID: uint32(in.GID), CT: ct} // #nosec G115 -- test values
	h, err := core.SealedHashHex(&sf)
	if err != nil || h != in.Sealed.Hash {
		f.refuse(w, 400, "seal_hash_mismatch", "hash is not the SealedHash of the uploaded file")
		return
	}
	for id, x := range f.files {
		if x.scope == scope && x.scopeID == scopeID && x.Path == in.Path && id != in.ID {
			f.refuse(w, 409, "seal_id_conflict", "id is neither this path's file id nor unused")
			return
		}
	}
	rec := &fakeSealed{SealedFile: sf, scope: scope, scopeID: scopeID, hash: h}
	if !f.checkWraps(w, in.Sealed.Wraps, func(beWrap) *fakeSealed { return rec }) {
		return
	}
	f.files[in.ID] = rec
	for k := range f.wraps {
		if strings.HasPrefix(k, in.ID+"/") {
			delete(f.wraps, k)
		}
	}
	for _, x := range in.Sealed.Wraps {
		f.wraps[in.ID+"/"+x.DeviceID], _ = base64.StdEncoding.DecodeString(x.WrapBase64)
	}
	reply(w, 200, "Secret file saved", map[string]any{"id": in.ID, "path": in.Path, "sealed": true, "sealed_hash": h})
}

// open is what the device does: its key, the organisation id and its own
// device id open the stored file with the wrap stored for it.
func (f *sealFake) open(k *core.SealKey, org, dev, fileID, wrapFor string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fl := f.files[fileID]
	w := f.wraps[fileID+"/"+wrapFor]
	if fl == nil || w == nil {
		return nil, errors.New("no file or wrap stored")
	}
	return core.Open(k, org, dev, &core.SealedItem{File: fl.SealedFile, Wrap: w})
}

func sealKeysDir(t *testing.T) string {
	keys := filepath.Join(t.TempDir(), "keys")
	if err := os.MkdirAll(keys, 0o700); err != nil {
		t.Fatal(err)
	}
	return keys
}

func newSealKey(t *testing.T) *core.SealKey {
	k, err := core.GenerateSealKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// pinSealKey writes the trust baseline 'approve sign' keeps for dev: the
// trust view of a reply that echoes pub as seal_key.
func pinSealKey(t *testing.T, keys, dev string, pub []byte) {
	t.Helper()
	rep, err := cborDet.Marshal(map[string]any{"hub_urls": []string{"wss://hub.example.invalid"}, core.SealKeyField: pub})
	if err != nil {
		t.Fatal(err)
	}
	view, err := core.TrustView(rep)
	if err != nil {
		t.Fatal(err)
	}
	p := trustBaselinePath(keys, testOrg, dev)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, view, 0o600); err != nil {
		t.Fatal(err)
	}
}

func fpOf(k *core.SealKey) string { return sealFP(k.Public()) }

func writePlain(t *testing.T, s string) string {
	p := filepath.Join(t.TempDir(), "app.env")
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// sealWorld: dev1 pinned and matching; dev2 pinned, but the API holds
// another key for it; dev3 capable with no pin; dev4 not capable; fleet
// prod runs the configuration but does not follow the key set.
type sealWorld struct {
	f          *sealFake
	keys       string
	k1, k2, k3 *core.SealKey
}

func newSealWorld(t *testing.T) *sealWorld {
	sw := &sealWorld{f: newSealFake(t), keys: sealKeysDir(t), k1: newSealKey(t), k2: newSealKey(t), k3: newSealKey(t)}
	rogue := newSealKey(t)
	sw.f.addDevice(testDevice, "edge-1", true, fpOf(sw.k1))
	sw.f.addDevice(sealDev2, "edge-2", true, fpOf(rogue))
	sw.f.addDevice(sealDev3, "edge-3", true, fpOf(sw.k3))
	sw.f.addDevice(sealDev4, "edge-4", false, "")
	pinSealKey(t, sw.keys, testDevice, sw.k1.Public())
	pinSealKey(t, sw.keys, sealDev2, sw.k2.Public())
	return sw
}

func (sw *sealWorld) put(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	return cli(t, append([]string{"secret", "put", "--keys", sw.keys}, args...)...)
}

func (sw *sealWorld) onlyFileID(t *testing.T) string {
	t.Helper()
	if len(sw.f.files) != 1 {
		t.Fatalf("%d files stored", len(sw.f.files))
	}
	for id := range sw.f.files {
		return id
	}
	return ""
}

func TestSecretPutSealsForPinnedKeysOnly(t *testing.T) {
	sw := newSealWorld(t)
	plain := writePlain(t, sealPlain)
	code, out, e := sw.put(t, plain, "--path", "/admrl/secrets/app.env", "--configuration", testCfg, "--mode", "0640", "--uid", "1000", "--gid", "100")
	if code != 0 {
		t.Fatalf("put: %d\n%s\n%s", code, out, e)
	}
	id := sw.onlyFileID(t)
	if !fileIDOK(id) {
		t.Fatalf("file id %q is not a lowercase UUID", id)
	}
	// The device opens it: org, device id, file id and hash are bound.
	got, err := sw.f.open(sw.k1, testOrg, testDevice, id, testDevice)
	if err != nil || string(got) != sealPlain {
		t.Fatalf("device open: %q %v", got, err)
	}
	if _, err := sw.f.open(sw.k1, testOrg, sealDev2, id, testDevice); !errors.Is(err, core.ErrSealOpen) {
		t.Fatalf("another device id opened it: %v", err)
	}
	if _, err := sw.f.open(sw.k1, otherOrg, testDevice, id, testDevice); !errors.Is(err, core.ErrSealOpen) {
		t.Fatalf("another organisation opened it: %v", err)
	}
	if _, err := sw.f.open(sw.k2, testOrg, testDevice, id, testDevice); !errors.Is(err, core.ErrSealOpen) {
		t.Fatalf("another key opened it: %v", err)
	}
	fl := sw.f.files[id]
	if fl.Mode != 0o640 || fl.UID != 1000 || fl.GID != 100 || fl.Path != "/admrl/secrets/app.env" {
		t.Fatalf("metadata %+v", fl.SealedFile)
	}
	moved := *fl
	moved.Path = "/admrl/secrets/other.env"
	if _, err := core.Open(sw.k1, testOrg, testDevice, &core.SealedItem{File: moved.SealedFile, Wrap: sw.f.wraps[id+"/"+testDevice]}); err == nil {
		t.Fatal("a moved file opened")
	}
	renamed := *fl
	renamed.ID = "aaaaaaaa-0000-4000-8000-000000000001"
	if _, err := core.Open(sw.k1, testOrg, testDevice, &core.SealedItem{File: renamed.SealedFile, Wrap: sw.f.wraps[id+"/"+testDevice]}); err == nil {
		t.Fatal("a file under another id opened")
	}
	// Recipients: only the pinned key whose fingerprint the API agrees with.
	for _, dev := range []string{sealDev2, sealDev3, sealDev4} {
		if sw.f.wraps[id+"/"+dev] != nil {
			t.Errorf("wrapped for %s", dev)
		}
	}
	for _, want := range []string{"Wrapped for 1 device(s): edge-1.", "edge-2: key changed", "edge-3: no pinned key", "edge-4: agent not capable",
		"fleet prod (5 devices): fleet not following the key set default", "sealed hash " + fl.hash[:16]} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	// Nothing secret leaves in a readable form or reaches the terminal.
	b64 := base64.StdEncoding.EncodeToString([]byte(sealPlain))
	for _, s := range append(sw.f.uploads, out, e) {
		if strings.Contains(s, strings.TrimSpace(sealPlain)) || strings.Contains(s, b64[:20]) {
			t.Fatalf("plaintext sent or printed: %s", s)
		}
	}
	// The kept content key: 0600, key then hash, and it wraps a key that opens.
	kp := sealKeyPath(sw.keys, testOrg, id)
	fi, err := os.Stat(kp)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("content key file: %v %v", fi, err)
	}
	if _, err := os.Stat(kp + ".pending"); !os.IsNotExist(err) {
		t.Fatalf("pending content key left: %v", err)
	}
	ck, h, err := readSealKey(sw.keys, testOrg, id)
	if err != nil || hex.EncodeToString(h[:]) != fl.hash {
		t.Fatalf("kept key: %v hash %x", err, h)
	}
	for _, s := range []string{out, e} {
		if strings.Contains(s, hex.EncodeToString(ck)) || strings.Contains(s, base64.StdEncoding.EncodeToString(ck)) {
			t.Fatal("content key printed")
		}
	}
	k5 := newSealKey(t)
	w, err := core.Wrap(k5.Public(), testOrg, sealDev5, id, h, ck)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := core.Open(k5, testOrg, sealDev5, &core.SealedItem{File: fl.SealedFile, Wrap: w}); err != nil || string(got) != sealPlain {
		t.Fatalf("kept key does not open the file: %v", err)
	}
}

func TestSecretPutReplacesUnderTheSameIDAndKeepsKeyOnFailure(t *testing.T) {
	sw := newSealWorld(t)
	path := "/admrl/secrets/app.env"
	if code, out, e := sw.put(t, writePlain(t, "one\n"), "--path", path, "--device", testDevice); code != 0 {
		t.Fatalf("put: %d %s %s", code, out, e)
	}
	id := sw.onlyFileID(t)
	if sw.f.files[id].scope != "device" || sw.f.wraps[id+"/"+testDevice] == nil {
		t.Fatalf("device scope: %+v", sw.f.files[id])
	}
	kp := sealKeyPath(sw.keys, testOrg, id)
	before, _ := os.ReadFile(kp)
	if code, out, e := sw.put(t, writePlain(t, "two\n"), "--path", path, "--device", testDevice); code != 0 {
		t.Fatalf("replace: %d %s %s", code, out, e)
	}
	if sw.onlyFileID(t) != id {
		t.Fatal("the replacement took a new id")
	}
	if got, err := sw.f.open(sw.k1, testOrg, testDevice, id, testDevice); err != nil || string(got) != "two\n" {
		t.Fatalf("replacement: %q %v", got, err)
	}
	second, _ := os.ReadFile(kp)
	if bytes.Equal(before, second) {
		t.Fatal("the content key did not change with the version")
	}
	// A refused upload leaves the kept key of the version the API holds.
	sw.f.failCode, sw.f.failStat = "seal_id_conflict", http.StatusConflict
	code, _, e := sw.put(t, writePlain(t, "three\n"), "--path", path, "--device", testDevice)
	if code != exitConflict || !strings.Contains(e, "seal_id_conflict") || !strings.Contains(e, "run 'admrl secret put' again") {
		t.Fatalf("refused upload: %d %s", code, e)
	}
	if after, _ := os.ReadFile(kp); !bytes.Equal(after, second) {
		t.Fatal("a refused upload replaced the kept content key")
	}
	if _, err := os.Stat(kp + ".pending"); !os.IsNotExist(err) {
		t.Fatalf("pending content key left after a refused upload: %v", err)
	}
	// A device outside the key set's fleets is named, not wrapped.
	sw.f.devices = sw.f.devices[1:]
	sw.f.failCode = ""
	code, out, e := sw.put(t, writePlain(t, "four\n"), "--path", path, "--device", testDevice)
	if code != 0 || !strings.Contains(out, testDevice+": fleet not following the key set default") || sw.f.wraps[id+"/"+testDevice] != nil {
		t.Fatalf("not following: %d %s %s", code, out, e)
	}
}

func TestSecretPutUsage(t *testing.T) {
	sw := newSealWorld(t)
	plain := writePlain(t, "x")
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{plain, "--path", "/a"}, "--configuration NAME or --device NAME"},
		{[]string{plain, "--path", "/a", "--device", "d", "--configuration", "c"}, "one of them"},
		{[]string{plain, "--device", "d"}, "--path"},
		{[]string{plain, "--path", "/a", "--device", "d", "--mode", "0666"}, "group or world writable"},
		{[]string{plain, "--path", "/a", "--device", "d", "--mode", "4600"}, "setuid"},
		{[]string{plain, "--path", "/a", "--device", "d", "--mode", "0o600"}, "octal"},
		{[]string{plain, "--path", "/a", "--device", "d", "--uid", "-1"}, "--uid"},
	} {
		if code, _, e := sw.put(t, tc.args...); code != exitUsage || !strings.Contains(e, tc.want) {
			t.Errorf("%v: %d %s", tc.args, code, e)
		}
	}
	big := writePlain(t, strings.Repeat("x", core.MaxSealedContent+1))
	if code, _, e := sw.put(t, big, "--path", "/a", "--device", testDevice); code != 1 || !strings.Contains(e, "larger than") {
		t.Errorf("large file: %d %s", code, e)
	}
	if len(sw.f.uploads) != 0 {
		t.Fatal("uploaded on a usage error")
	}
}

func TestSecretSyncWrapsOnlyPinnedMatchingKeys(t *testing.T) {
	sw := newSealWorld(t)
	path := "/admrl/secrets/app.env"
	if code, out, e := sw.put(t, writePlain(t, sealPlain), "--path", path, "--configuration", testCfg); code != 0 {
		t.Fatalf("put: %d %s %s", code, out, e)
	}
	id := sw.onlyFileID(t)
	hash := sw.f.files[id].hash
	k5 := newSealKey(t)
	sw.f.addDevice(sealDev5, "edge-5", true, fpOf(k5))
	pinSealKey(t, sw.keys, sealDev5, k5.Public())
	// A stale content key and a file with none.
	stale := "bbbbbbbb-0000-4000-8000-000000000001"
	if err := os.WriteFile(sealKeyPath(sw.keys, testOrg, stale), make([]byte, sealKeyFileSize), 0o600); err != nil {
		t.Fatal(err)
	}
	sw.f.missing = []sealMissingJSON{
		{FileID: id, Scope: "configuration", ScopeID: testCfg, Path: path, Hash: hash, DeviceID: sealDev5, KeyFP: fpOf(k5)},
		{FileID: id, Scope: "configuration", ScopeID: testCfg, Path: path, Hash: hash, DeviceID: sealDev2, KeyFP: sw.f.storedFP[sealDev2]},
		{FileID: id, Scope: "configuration", ScopeID: testCfg, Path: path, Hash: hash, DeviceID: sealDev3, KeyFP: fpOf(sw.k3)},
		{FileID: "cccccccc-0000-4000-8000-000000000001", Scope: "configuration", ScopeID: testCfg, Path: "/admrl/secrets/b", Hash: hash, DeviceID: testDevice, KeyFP: fpOf(sw.k1)},
		{FileID: stale, Scope: "configuration", ScopeID: testCfg, Path: "/admrl/secrets/c", Hash: hash, DeviceID: testDevice, KeyFP: fpOf(sw.k1)},
		{FileID: "../../evil", Scope: "configuration", ScopeID: testCfg, Path: "/x", Hash: hash, DeviceID: testDevice, KeyFP: fpOf(sw.k1)},
	}
	code, out, e := cli(t, "secret", "sync", "--keys", sw.keys)
	if code != 0 {
		t.Fatalf("sync: %d %s %s", code, out, e)
	}
	if len(sw.f.puts) != 1 || len(sw.f.puts[0]) != 1 || sw.f.puts[0][0].DeviceID != sealDev5 || sw.f.puts[0][0].Hash != hash || sw.f.puts[0][0].FileID != id {
		t.Fatalf("wraps sent: %+v", sw.f.puts)
	}
	if got, err := sw.f.open(k5, testOrg, sealDev5, id, sealDev5); err != nil || string(got) != sealPlain {
		t.Fatalf("new device open: %q %v", got, err)
	}
	for _, want := range []string{"Wrapped 1 (stored 1)", sealDev2 + " " + path + ": key differs", sealDev3 + " " + path + ": no pinned key",
		"/admrl/secrets/b: no content key on this machine: run 'admrl secret put FILE --path /admrl/secrets/b'",
		"/admrl/secrets/c: the content key on this machine is for another version", "/x: the API listed it in a form"} {
		if !strings.Contains(out, want) {
			t.Errorf("sync output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out+e, strings.TrimSpace(sealPlain)) {
		t.Fatal("plaintext printed")
	}
	// Nothing to do.
	sw.f.missing = nil
	if code, out, _ := cli(t, "secret", "sync", "--keys", sw.keys); code != 0 || !strings.Contains(out, "Nothing to wrap") || len(sw.f.puts) != 1 {
		t.Fatalf("empty sync: %d %s", code, out)
	}
}

func TestSecretWrapBatches(t *testing.T) {
	if testing.Short() {
		t.Skip("1001 wraps")
	}
	sw := newSealWorld(t)
	sw.f.devices, sw.f.storedFP = nil, map[string]string{}
	k := newSealKey(t)
	var devs []string
	for i := range maxWrapsPerRequest + 1 {
		dev := fmt.Sprintf("dddddddd-0000-4000-8000-%012d", i)
		devs = append(devs, dev)
		sw.f.addDevice(dev, "", true, fpOf(k))
		pinSealKey(t, sw.keys, dev, k.Public())
	}
	code, out, e := sw.put(t, writePlain(t, sealPlain), "--path", "/admrl/secrets/app.env", "--configuration", testCfg, "--json")
	if code != 0 {
		t.Fatalf("put: %d %s %s", code, out, e)
	}
	id := sw.onlyFileID(t)
	var up beUpload
	if err := decodeStrictJSON([]byte(sw.f.uploads[0]), &up); err != nil || len(up.Sealed.Wraps) != maxWrapsPerRequest {
		t.Fatalf("upload wraps: %v", err)
	}
	if len(sw.f.puts) != 1 || len(sw.f.puts[0]) != 1 {
		t.Fatalf("rest of the wraps: %d batches", len(sw.f.puts))
	}
	if got, err := sw.f.open(k, testOrg, devs[maxWrapsPerRequest], id, devs[maxWrapsPerRequest]); err != nil || string(got) != sealPlain {
		t.Fatalf("last device: %v", err)
	}
	sw.f.puts = nil
	for _, dev := range devs {
		sw.f.missing = append(sw.f.missing, sealMissingJSON{FileID: id, Path: "/admrl/secrets/app.env", Hash: sw.f.files[id].hash, DeviceID: dev, KeyFP: fpOf(k)})
	}
	if code, out, e := cli(t, "secret", "sync", "--keys", sw.keys, "--json"); code != 0 || !strings.Contains(out, `"stored": 1001`) {
		t.Fatalf("sync: %d %.300s %s", code, out, e)
	}
	if len(sw.f.puts) != 2 || len(sw.f.puts[0]) != maxWrapsPerRequest || len(sw.f.puts[1]) != 1 {
		t.Fatalf("sync batches: %d", len(sw.f.puts))
	}
}

func TestSecretErrorsSayWhatToDo(t *testing.T) {
	sw := newSealWorld(t)
	plain := writePlain(t, sealPlain)
	for code, hint := range sealRefusals {
		status := map[string]int{"control_sealed_required": 409, "seal_hash_mismatch": 400, "seal_wrap_invalid": 400, "seal_device_out_of_scope": 400,
			"seal_device_not_found": 404, "seal_file_not_found": 404, "seal_id_conflict": 409, "seal_key_changed": 409, "seal_stale": 409}[code]
		if status == 0 {
			t.Fatalf("no status for %s", code)
		}
		sw.f.failCode, sw.f.failStat = code, status
		got, _, e := sw.put(t, plain, "--path", "/admrl/secrets/app.env", "--configuration", testCfg)
		want := exitError
		if status == http.StatusConflict {
			want = exitConflict
		}
		if got != want || !strings.Contains(e, "("+code+"): "+hint[:30]) {
			t.Errorf("%s: exit %d, want %d: %s", code, got, want, e)
		}
	}
	for status, want := range map[int]string{402: "does not offer customer-held control to this organisation yet", 503: "not available on this server"} {
		sw.f.failCode, sw.f.failStat = "other", status
		if got, _, e := sw.put(t, plain, "--path", "/admrl/secrets/app.env", "--configuration", testCfg); got != 1 || !strings.Contains(e, want) {
			t.Errorf("%d: %d %s", status, got, e)
		}
	}
	// A clear upload anywhere in this CLI meets the same pointer.
	err := docAPIError(&api.Error{Status: 409, Message: "upload the file sealed", Data: map[string]any{"error_code": "control_sealed_required"}}, "upload app.env")
	if exitCode(err) != exitConflict || !strings.Contains(err.Error(), "admrl secret put FILE --path PATH") {
		t.Fatalf("clear upload refusal: %v", err)
	}
	// The key set's devices: no key set is said in words.
	sw.f.failCode = ""
	sw.f.d.json("GET /v1/control/sets/default/devices", 404, map[string]any{"message": "Not found"})
	if got, _, e := sw.put(t, plain, "--path", "/a/b", "--configuration", testCfg); got != 1 || !strings.Contains(e, "no key set for") {
		t.Fatalf("no key set: %d %s", got, e)
	}
}

func TestSecretListAndRemove(t *testing.T) {
	sw := newSealWorld(t)
	if code, out, e := sw.put(t, writePlain(t, sealPlain), "--path", "/admrl/secrets/app.env", "--configuration", testCfg); code != 0 {
		t.Fatalf("put: %d %s %s", code, out, e)
	}
	id := sw.onlyFileID(t)
	hash := sw.f.files[id].hash
	code, out, e := cli(t, "secret", "ls", "--configuration", testCfg)
	if code != 0 || !strings.Contains(out, "/admrl/secrets/app.env") || !strings.Contains(out, "sealed") || !strings.Contains(out, hash[:16]) {
		t.Fatalf("ls: %d %s %s", code, out, e)
	}
	sw.f.d.json("GET /v1/devices/"+testDevice+"/secret-files", 200, map[string]any{"success": true, "msg": "Secret files retrieved", "data": map[string]any{"enabled": true,
		"files": []map[string]any{{"id": "eeeeeeee-0000-4000-8000-000000000001", "path": "/admrl/secrets/own", "mode": "0600", "sha256": "abcdef0123456789abcdef", "sealed": false,
			"apply": map[string]any{"state": "applied"}}},
		"inherited": []map[string]any{{"id": id, "path": "/admrl/secrets/app.env", "mode": "0600", "sha256": "", "sealed": true, "sealed_hash": hash,
			"apply": map[string]any{"state": "awaiting_seal", "error": "waits for a wrap"}}}}})
	code, out, e = cli(t, "secret", "ls", "--device", testDevice)
	for _, want := range []string{"clear", "abcdef0123456789", "applied", "sealed", hash[:16], "awaiting_seal: waits for a wrap", "configuration"} {
		if code != 0 || !strings.Contains(out, want) {
			t.Errorf("device ls lacks %q: %d %s %s", want, code, out, e)
		}
	}
	if code, _, e := cli(t, "secret", "rm", "/admrl/secrets/app.env", "--device", testDevice); code != 1 || !strings.Contains(e, "comes from the device's configuration") {
		t.Fatalf("rm inherited: %d %s", code, e)
	}
	code, out, e = cli(t, "secret", "rm", "/admrl/secrets/app.env", "--configuration", testCfg, "--keys", sw.keys)
	if code != 0 || len(sw.f.deleted) != 1 || sw.f.deleted[0] != id || !strings.Contains(out, "content key on this machine is removed") {
		t.Fatalf("rm: %d %s %s", code, out, e)
	}
	if _, err := os.Stat(sealKeyPath(sw.keys, testOrg, id)); !os.IsNotExist(err) {
		t.Fatalf("content key left: %v", err)
	}
	if code, _, e := cli(t, "secret", "rm", "/nope", "--configuration", testCfg, "--keys", sw.keys); code != 1 || !strings.Contains(e, "no secret file /nope") {
		t.Fatalf("rm missing: %d %s", code, e)
	}
}

func TestReadSealKeyRefusesOpenFiles(t *testing.T) {
	keys := sealKeysDir(t)
	id := "aaaaaaaa-0000-4000-8000-000000000001"
	p := sealKeyPath(keys, testOrg, id)
	if _, _, err := readSealKey(keys, testOrg, id); !errors.Is(err, errNoContentKey) {
		t.Fatalf("missing: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, make([]byte, sealKeyFileSize-1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readSealKey(keys, testOrg, id); err == nil || !strings.Contains(err.Error(), "damaged") {
		t.Fatalf("short: %v", err)
	}
	if err := os.WriteFile(p, make([]byte, sealKeyFileSize), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readSealKey(keys, testOrg, id); err == nil && runtime.GOOS != "windows" {
		t.Fatal("a world-readable content key was read")
	}
}

func TestApproveShowsSealedRefs(t *testing.T) {
	d := &decoded{}
	hash := strings.Repeat("ab", 32)
	describeBundle(d, &desired.Bundle{SecretRefs: []desired.SecretRef{
		{ID: "a", Path: "/admrl/secrets/app.env", Mode: 0o600, Sealed: hash},
		{ID: "b", Path: "/admrl/secrets/clear", SHA256: strings.Repeat("cd", 32)},
	}})
	all := strings.Join(d.lines, "\n")
	if !strings.Contains(all, "secret file /admrl/secrets/app.env (sealed "+hash[:16]) || !strings.Contains(all, "secret file /admrl/secrets/clear (sha256 cdcdcdcdcdcdcdcd") {
		t.Fatalf("lines:\n%s", all)
	}
	// The trust outline names the seal key with the fingerprint the API shows.
	k := newSealKey(t)
	rep, _ := cborDet.Marshal(map[string]any{core.SealKeyField: k.Public()})
	view, err := core.TrustView(rep)
	if err != nil {
		t.Fatal(err)
	}
	fp := sha256.Sum256(k.Public())
	if got := strings.Join(trustEntries(view), "\n"); !strings.Contains(got, "device seal key (opens the secret files sealed for it) sha256 "+hex.EncodeToString(fp[:8])) {
		t.Fatalf("trust entries: %s", got)
	}
}

// Every secret command is in the README and resolves its documented form.
func TestSecretCommandsDocumented(t *testing.T) {
	readme, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	e := &Env{stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
	g, _, err := e.newRoot().Find([]string{"secret"})
	if err != nil || len(g.Commands()) != 4 {
		t.Fatalf("secret group: %v", err)
	}
	for _, c := range g.Commands() {
		if !strings.Contains(string(readme), "`"+c.CommandPath()) {
			t.Errorf("README does not document %q", c.CommandPath())
		}
	}
	for _, args := range [][]string{
		{"secret", "put", "f", "--path", "/a", "--configuration", "web", "--name", "pilot", "--mode", "0400", "--uid", "1", "--gid", "2", "--json", "--keys", "k"},
		{"secret", "sync", "--name", "pilot", "--json"},
		{"secret", "ls", "--device", "edge-1", "--json"},
		{"secret", "rm", "/a", "--configuration", "web", "--name", "pilot"},
	} {
		c, rest, err := e.newRoot().Find(args)
		if err != nil || c.CommandPath() != "admrl secret "+args[1] {
			t.Errorf("%v: %v %v", args, c, err)
			continue
		}
		if err := c.ParseFlags(rest); err != nil {
			t.Errorf("%v: %v", args, err)
		}
	}
}
