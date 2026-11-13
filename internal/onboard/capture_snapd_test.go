package onboard

import (
	"testing"
)

// The restored OS needs snapd's state, its generated AppArmor and seccomp
// profiles, installed snaps, download cache and partial downloads.
func TestCaptureRulesKeepSnapdState(t *testing.T) {
	r := newCaptureRules(CaptureOptions{})
	cases := map[string]selection{
		"/var/lib/snapd":                                 selInclude,
		"/var/lib/snapd/state.json":                      selInclude,
		"/var/lib/snapd/apparmor/snap-confine":           selInclude,
		"/var/lib/snapd/apparmor/profiles/snap.lxd.lxc":  selInclude,
		"/var/lib/snapd/seccomp/bpf/snap.lxd.lxc.bin2":   selInclude,
		"/var/lib/snapd/snaps/core22_1380.snap":          selInclude,
		"/var/lib/snapd/seed/snaps/core22_1380.snap":     selInclude,
		"/var/lib/snapd/assertions/asserts-v0":           selInclude,
		"/var/lib/snapd/cache":                           selInclude,
		"/var/lib/snapd/cache/0a1b2c":                    selInclude,
		"/var/lib/snapd/snaps/partial":                   selInclude,
		"/var/lib/snapd/snaps/partial/lxd_29351.snap":    selInclude,
		"/var/lib/snapd/snaps/partial-not-a-partial.txt": selInclude,
		"/var/lib/docker":                                selInclude,
		"/var/lib/containerd":                            selInclude,
	}
	for p, want := range cases {
		if got := r.decide(p); got != want {
			t.Errorf("decide(%s) = %d, want %d", p, got, want)
		}
	}
	// --exclude still leaves all of it out.
	if got := newCaptureRules(CaptureOptions{Exclude: []string{"/var/lib/snapd"}}).decide("/var/lib/snapd/state.json"); got != selExclude {
		t.Errorf("--exclude /var/lib/snapd: decide = %d", got)
	}
	for _, x := range DefaultCaptureExcludes {
		if x == "/var/lib/snapd" {
			t.Fatal("/var/lib/snapd is a default exclude again")
		}
	}
}
