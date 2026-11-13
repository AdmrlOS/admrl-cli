package onboard

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestCaptureRulesDecide(t *testing.T) {
	r := newCaptureRules(CaptureOptions{Include: []string{"/var/lib/docker/volumes", "/mnt/data/"}, Exclude: []string{"/srv/cache", " "}})
	cases := map[string]selection{
		"/etc":                           selInclude,
		"/proc":                          selExclude,
		"/proc/1":                        selExclude,
		"/tmp":                           selExclude,
		"/boot":                          selInclude,
		"/boot/efi":                      selExclude,
		"/var/lib/docker":                selInclude,
		"/var/lib/docker/image":          selInclude,
		"/var/lib/docker/volumes":        selInclude,
		"/var/lib/docker/volumes/db/x":   selInclude,
		"/mnt":                           selInclude,
		"/mnt/data":                      selInclude,
		"/mnt/other":                     selInclude,
		"/srv/cache":                     selExclude,
		"/srv/cache/a":                   selExclude,
		"/srv/cached":                    selInclude,
		"/.pre-admiral":                  selExclude,
		DefaultStageDir + "/capture.tar": selExclude,
	}
	for p, want := range cases {
		if got := r.decide(p); got != want {
			t.Errorf("decide(%s) = %d, want %d", p, got, want)
		}
	}
}

func TestPlanMounts(t *testing.T) {
	mi := strings.Join([]string{
		"22 1 8:2 / /cap rw,relatime shared:1 - ext4 /dev/sda2 rw",
		"23 22 8:3 / /cap/home rw shared:2 - xfs /dev/sda3 rw",
		"24 22 0:5 / /cap/proc rw - proc proc rw",
		"25 22 0:40 / /cap/srv/nfs rw - nfs4 10.0.0.5:/x rw",
		"26 22 8:2 /etc /cap/srv/etc-bind rw - ext4 /dev/sda2 rw",
		"27 22 8:3 / /cap/home2 rw - xfs /dev/sda3 rw",
		"28 22 8:4 / /cap/var/lib/docker rw - ext4 /dev/sda4 rw",
		"29 22 0:50 /@data /cap/data rw - btrfs /dev/sdb1 rw",
		"30 22 0:50 /@logs /cap/var/log rw - btrfs /dev/sdb1 rw",
		"31 1 8:9 / /elsewhere rw - ext4 /dev/sdc rw",
		"32 22 0:60 / /cap/snap/core/1 ro - squashfs /dev/loop0 ro",
		"33 22 0:61 / /cap/with\\040space rw - ext4 /dev/sdd1 rw",
		"bad line",
	}, "\n")
	plan := planMounts(parseMountinfo([]byte(mi)), "/cap", newCaptureRules(CaptureOptions{}))
	want := map[string]bool{"/": true, "/home": true, "/proc": false, "/srv/nfs": false, "/srv/etc-bind": false,
		"/home2": false, "/var/lib/docker": true, "/data": true, "/var/log": true, "/snap/core/1": false, "/with space": true}
	got := map[string]bool{}
	for p, m := range plan {
		got[p] = m.Walk
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("plan %v\nwant %v", got, want)
	}
	if plan["/home"].FSType != "xfs" {
		t.Fatalf("%+v", plan["/home"])
	}
	// The real root: points map unchanged.
	rp := planMounts(parseMountinfo([]byte("22 1 8:2 / / rw - ext4 /dev/sda2 rw\n23 22 0:5 / /proc rw - proc proc rw\n")), "/", newCaptureRules(CaptureOptions{}))
	if !rp["/"].Walk || rp["/proc"].Walk {
		t.Fatalf("%+v", rp)
	}
}

func TestSysPath(t *testing.T) {
	for _, c := range [][3]string{{"/", "/etc", "/etc"}, {"/cap", "/cap", "/"}, {"/cap", "/cap/etc/x", "/etc/x"}, {"/cap", "/capx", ""}, {"/cap/", "/other", ""}} {
		if got := sysPath(c[0], c[1]); got != c[2] {
			t.Errorf("sysPath(%s, %s) = %q, want %q", c[0], c[1], got, c[2])
		}
	}
}

func TestParseSwapFiles(t *testing.T) {
	sw := "Filename\t\t\t\tType\t\tSize\tUsed\tPriority\n/swap.img                               file\t\t2097148\t0\t-2\n/dev/sda5 partition 1 0 -3\n/cap/var/swap\\040file file 1 0 -4\n"
	if got := parseSwapFiles([]byte(sw), "/"); !got["/swap.img"] || len(got) != 2 {
		t.Fatalf("%v", got)
	}
	if got := parseSwapFiles([]byte(sw), "/cap"); !got["/var/swap file"] || len(got) != 1 {
		t.Fatalf("%v", got)
	}
}

func TestIsNvidiaUserspace(t *testing.T) {
	yes := []string{"/usr/lib/x86_64-linux-gnu/libnvidia-ml.so.550.54", "/usr/lib/libcuda.so.1", "/lib64/libnvidia-glcore.so", "/usr/bin/nvidia-smi", "/sbin/nvidia-modprobe"}
	no := []string{"/usr/lib/modules/6.8/kernel/libnvidia.ko", "/usr/lib/firmware/nvidia/libnvidia-x", "/opt/app/libcudart.so", "/home/u/nvidia-notes",
		"/usr/bin/sub/nvidia-x", "/usr/lib/x86_64-linux-gnu/libc.so.6", "/usr/share/libnvidia"}
	for _, p := range yes {
		if !isNvidiaUserspace(p) {
			t.Errorf("%s not matched", p)
		}
	}
	for _, p := range no {
		if isNvidiaUserspace(p) {
			t.Errorf("%s matched", p)
		}
	}
}

// mkTree writes files (content) and symlinks ("->target") under root.
func mkTree(t *testing.T, root string, entries map[string]string) {
	t.Helper()
	for p, v := range entries {
		abs := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
			t.Fatal(err)
		}
		switch {
		case strings.HasPrefix(v, "->"):
			if err := os.Symlink(strings.TrimPrefix(v, "->"), abs); err != nil {
				t.Fatal(err)
			}
		case v == "/":
			if err := os.MkdirAll(abs, 0o755); err != nil {
				t.Fatal(err)
			}
		default:
			if err := os.WriteFile(abs, []byte(v), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestDetectSystemdAndResolve(t *testing.T) {
	root := t.TempDir()
	mkTree(t, root, map[string]string{
		"usr/lib/systemd/systemd": "ELF",
		"usr/sbin/init":           "->../lib/systemd/systemd",
		"sbin":                    "->usr/sbin",
		"lib":                     "->usr/lib",
		"etc/os-release":          "->../usr/lib/os-release",
		"usr/lib/os-release":      "NAME=\"Ubuntu\"\nPRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\n",
		"loop/a":                  "->b",
		"loop/b":                  "->a",
		"abs/link":                "->/usr/lib/os-release",
		"esc/up":                  "->../../../../usr/lib/os-release",
	})
	if !DetectSystemd(root) {
		t.Fatal("merged-usr systemd not detected")
	}
	for p, want := range map[string]string{"/sbin/init": "/usr/lib/systemd/systemd", "/abs/link": "/usr/lib/os-release", "/esc/up": "/usr/lib/os-release", "/lib/missing": "/usr/lib/missing"} {
		if got, err := resolveInRoot(root, p); err != nil || got != want {
			t.Errorf("resolve %s = %s %v, want %s", p, got, err, want)
		}
	}
	if _, err := resolveInRoot(root, "/loop/a"); err == nil {
		t.Fatal("symlink loop resolved")
	}
	b, err := readInRoot(root, "/etc/os-release", 1<<10)
	if err != nil || parsePrettyName(b) != "Ubuntu 24.04.1 LTS" {
		t.Fatalf("%q %v", b, err)
	}
	if _, err := readInRoot(root, "/usr", 10); err == nil {
		t.Fatal("read a directory")
	}

	sysv := t.TempDir()
	mkTree(t, sysv, map[string]string{"sbin/init": "ELF", "bin/busybox": "ELF"})
	if DetectSystemd(sysv) || DetectSystemd(t.TempDir()) {
		t.Fatal("systemd detected without it")
	}
	dangling := t.TempDir()
	mkTree(t, dangling, map[string]string{"sbin/init": "->/lib/systemd/systemd"})
	if DetectSystemd(dangling) {
		t.Fatal("dangling init detected as systemd")
	}
}

func TestParseEnvironment(t *testing.T) {
	got := parseEnvironment([]byte("# comment\nPATH=\"/usr/local/sbin:/usr/bin\"\nexport LANG=C.UTF-8\n bad key=1\nEMPTY=\nQ='x y'\ncontainer=lxc\nnoequals\n"))
	want := []string{"EMPTY=", "LANG=C.UTF-8", "PATH=/usr/local/sbin:/usr/bin", "Q=x y", "container=admrl"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%q", got)
	}
	if got := parseEnvironment(nil); !reflect.DeepEqual(got, []string{"container=admrl"}) {
		t.Fatalf("%q", got)
	}
	if parsePrettyName([]byte("ID=x\n")) != "" || parsePrettyName([]byte("PRETTY_NAME=Plain\n")) != "Plain" {
		t.Fatal("pretty name")
	}
}

func TestImageConfigNoSystemd(t *testing.T) {
	m := captureMeta{Arch: "arm64", Created: time.Unix(0, 0), Env: []string{"container=admrl"}, HistoryMsg: "x"}
	b, err := m.imageConfig("sha256:" + strings.Repeat("0", 64))
	if err != nil {
		t.Fatal(err)
	}
	var c imageConfigFile
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	if strings.Join(c.Config.Entrypoint, "|") != "/bin/sh|-c|exec sleep infinity" || c.Config.StopSignal != "" || c.Architecture != "arm64" ||
		len(c.Config.Labels) != 1 || c.Config.Labels[LabelCapturedAt] == "" {
		t.Fatalf("%s", b)
	}
}

func TestUnitsToMask(t *testing.T) {
	root := t.TempDir()
	mkTree(t, root, map[string]string{
		"lib": "->usr/lib",
		"usr/lib/systemd/system/systemd-udevd.service":              "x",
		"usr/lib/systemd/system/systemd-udevd-kernel.socket":        "x",
		"usr/lib/systemd/system/ssh.service":                        "x",
		"usr/lib/systemd/system/getty@.service":                     "x",
		"usr/lib/systemd/system/cloud-init-local.service":           "x",
		"usr/lib/systemd/system/snapd.service.d/x.conf":             "x",
		"usr/lib/systemd/system/plymouth-start.service":             "x",
		"etc/systemd/system/swapfile.swap":                          "x",
		"etc/systemd/system/multi-user.target.wants/docker.service": "->/lib/systemd/system/docker.service",
		"etc/systemd/system/docker.service":                         "x",
	})
	got := unitsToMask(root, false)
	want := []string{"cloud-init-local.service", "getty@.service", "plymouth-start.service", "swapfile.swap", "systemd-udevd-kernel.socket", "systemd-udevd.service"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%q", got)
	}
	if got := unitsToMask(root, true); len(got) != len(want)-1 {
		t.Fatalf("--tty still masks getty: %q", got)
	}
}

func TestMapCaptureUnpacked(t *testing.T) {
	sha := strings.Repeat("a", 64)
	m := &Map{DiskBytes: 64 * GiB, Session: "s-1", Files: []File{
		{Name: FileInstaller, Size: 10, SHA256: sha, Extents: []Extent{{Offset: MiB, Length: 4096}}},
		{Name: FileCapture, Size: 10, SHA256: sha, Extents: []Extent{{Offset: 2 * MiB, Length: 4096}}},
		{Name: FileKit, Size: 10, SHA256: sha, Extents: []Extent{{Offset: 3 * MiB, Length: 4096}}}}}
	if _, err := m.Encode(); err == nil || !strings.Contains(err.Error(), "capture_unpacked_bytes") {
		t.Fatalf("capture without capture_unpacked_bytes: %v", err)
	}
	m.CaptureUnpackedBytes = 77
	b, err := m.Encode()
	if err != nil || !strings.Contains(string(b), "\nsession s-1\ncapture_unpacked_bytes 77\nfile installer ") {
		t.Fatalf("%v %q", err, b[:120])
	}
	back, err := ParseMap(b)
	if err != nil || back.CaptureUnpackedBytes != 77 {
		t.Fatalf("%v %+v", err, back)
	}
	m.Files = m.Files[:1]
	if _, err := m.Encode(); err == nil {
		t.Fatal("capture_unpacked_bytes without a capture accepted")
	}
	bad := strings.Replace(string(b), "capture_unpacked_bytes 77", "capture_unpacked_bytes 07", 1)
	if _, err := ParseMap([]byte(bad)); err == nil {
		t.Fatal("non-canonical number accepted")
	}
}

func TestCheckMainRoom(t *testing.T) {
	r := &Report{Target: &Disk{Path: "/dev/sda", Bytes: 64 * GiB}}
	if p := CheckMainRoom(r, AdmiralHeadBytes, 20*GiB, 12*GiB); len(p) != 0 {
		t.Fatalf("%v", p)
	}
	if p := CheckMainRoom(r, AdmiralHeadBytes, 50*GiB, 30*GiB); len(p) != 1 || !strings.Contains(p[0], "--stage") {
		t.Fatalf("%v", p)
	}
	// --stage: the archive is elsewhere, main must still hold the unpacked capture.
	r.StageDisk = &Disk{Bytes: GiB}
	if p := CheckMainRoom(r, AdmiralHeadBytes, 50*GiB, 30*GiB); len(p) != 0 || CheckMainRoom(nil, 0, 1, 1) != nil {
		t.Fatalf("%v", p)
	}
	if p := CheckMainRoom(r, AdmiralHeadBytes, 60*GiB, 30*GiB); len(p) != 1 || !strings.Contains(p[0], "--exclude") || strings.Contains(p[0], "--stage") {
		t.Fatalf("%v", p)
	}
	if CaptureUnpackedEstimate(100*GiB) != 105*GiB {
		t.Fatal(CaptureUnpackedEstimate(100 * GiB))
	}
}

// Container images, metadata and volumes are persistent data.
func TestDefaultIncludesContainerStores(t *testing.T) {
	r := newCaptureRules(CaptureOptions{})
	for p, want := range map[string]selection{
		"/var/lib/containers/storage":                       selInclude,
		"/var/lib/containers/storage/overlay/ab/diff":       selInclude,
		"/var/lib/rancher/k3s/agent/containerd/io.x/snap":   selInclude,
		"/var/lib/rancher/k3s/server/db":                    selInclude,
		"/var/lib/kubelet/pods/uid/volumes/kubernetes.io~x": selInclude,
	} {
		if got := r.decide(p); got != want {
			t.Errorf("decide(%s) = %d, want %d", p, got, want)
		}
	}
	if r := newCaptureRules(CaptureOptions{Include: []string{"/var/lib/containers/storage/volumes"}}); r.decide("/var/lib/containers/storage/volumes/db") != selInclude {
		t.Error("--include does not reach a volume of the podman store")
	}
}
