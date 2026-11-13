//go:build linux

package onboard

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// The layer carries snapd's state and profiles (apparmor.service of the
// restored OS includes /var/lib/snapd/apparmor/snap-confine) and the
// installed snaps, download cache and partial downloads.
func TestCaptureKeepsSnapdState(t *testing.T) {
	root := captureFixture(t)
	mkTree(t, root, map[string]string{
		"etc/apparmor.d/usr.lib.snapd.snap-confine.real":       "#include \"/var/lib/snapd/apparmor/snap-confine\"\n",
		"var/lib/snapd/state.json":                             "{\"data\":{\"seeded\":true}}",
		"var/lib/snapd/apparmor/snap-confine/cgroup-v2":        "# generated\n",
		"var/lib/snapd/apparmor/profiles/snap.lxd.lxc":         "profile snap.lxd.lxc {}\n",
		"var/lib/snapd/seccomp/bpf/snap.lxd.lxc.bin2":          "bpf",
		"var/lib/snapd/snaps/core22_1380.snap":                 "hsqs squashfs",
		"var/lib/snapd/seed/snaps/core22_1380.snap":            "hsqs seed",
		"var/lib/snapd/cache/9f8e7d":                           "hsqs cached download",
		"var/lib/snapd/snaps/partial/lxd_29351.snap.partial":   "half a download",
		"etc/systemd/system/snap-core22-1380.mount":            "[Mount]\nWhat=/var/lib/snapd/snaps/core22_1380.snap\n",
		"var/lib/snapd/assertions/asserts-v0/model/16/generic": "assertion",
	})
	withProc(t, fixtureMountinfo(root), "Filename Type Size Used Priority\n")
	const ref = "admrl.local/pre-admiral:edge-07-20261105"
	f, err := os.Create(filepath.Join(t.TempDir(), "capture.tar"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := NewLayerWriter().Write(context.Background(), f, testKit(t, ref), CaptureOptions{Root: root, Hostname: "edge-07", Exclude: []string{"/srv/nfs"}}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(f.Name())
	hdrs, data, _ := layerEntries(t, parseArchive(t, b))
	for _, n := range []string{"var/lib/snapd/state.json", "var/lib/snapd/apparmor/snap-confine/cgroup-v2", "var/lib/snapd/apparmor/profiles/snap.lxd.lxc",
		"var/lib/snapd/seccomp/bpf/snap.lxd.lxc.bin2", "var/lib/snapd/snaps/core22_1380.snap", "var/lib/snapd/seed/snaps/core22_1380.snap",
		"var/lib/snapd/assertions/asserts-v0/model/16/generic", "etc/apparmor.d/usr.lib.snapd.snap-confine.real",
		"var/lib/snapd/cache/", "var/lib/snapd/snaps/partial/"} {
		if _, ok := hdrs[n]; !ok {
			t.Errorf("layer lacks %s", n)
		}
	}
	if string(data["var/lib/snapd/state.json"]) != "{\"data\":{\"seeded\":true}}" {
		t.Errorf("state.json = %q", data["var/lib/snapd/state.json"])
	}
	for _, n := range []string{"var/lib/snapd/cache/9f8e7d", "var/lib/snapd/snaps/partial/lxd_29351.snap.partial"} {
		if _, ok := hdrs[n]; !ok {
			t.Errorf("layer lacks %s", n)
		}
	}
}
