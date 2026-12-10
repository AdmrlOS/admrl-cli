package cli

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/qdynamicsco/admrl-core/api/desired"
)

// A desired-state bundle that carries DevicePolicy key 9 (bootloader, set by
// the backend for a fleet that asked for admiral-boot) must decode, show the
// setting in the outline and be signable. The bundle is built from raw CBOR
// maps with the wire keys (bundle 7 system, system 7 policy, policy 9
// bootloader, bootloader 1 kind and 2 finalize), so the test does not depend
// on the vendored Go types and fails on a vendor tree older than v0.1.23,
// where the strict decoder refuses the unknown key.
func TestApproveBundleWithBootloaderPolicy(t *testing.T) {
	raw := mustCBOR(t, map[uint64]any{
		1: 5,
		7: map[uint64]any{7: map[uint64]any{9: map[uint64]any{1: "admiral-boot", 2: true}}},
	})
	view, err := desired.ApprovalView(raw)
	if err != nil {
		t.Fatal(err)
	}
	af := newApproveFake(t)
	a := newMachine(t)
	keySet(t, 1, a)
	v := af.add("config", "desired", kindBundle, view, testDevice)

	code, out, e := a.approve("", "show", v.ID)
	if code != 0 {
		t.Fatalf("show: exit %d %s %s", code, out, e)
	}
	hasAll(t, "show", out, `policy bootloader.finalize=true`, `policy bootloader.kind="admiral-boot"`)

	code, out, _ = a.approve("", "show", v.ID, "--json")
	var j itemJSON
	if err := json.Unmarshal([]byte(out), &j); code != 0 || err != nil || !j.Signable {
		t.Fatalf("json: %d %v %+v", code, err, j)
	}
	if !strings.Contains(strings.Join(j.Description, "\n"), `policy bootloader.kind="admiral-boot"`) {
		t.Errorf("outline lacks the bootloader line: %q", j.Description)
	}

	code, out, e = a.approve("yes\n", "sign", "--all", "--ttl", "20m")
	if code != 0 || af.item(v.ID).State != "approved" {
		t.Fatalf("sign: %d %s %s state %s", code, out, e, af.item(v.ID).State)
	}
}
