package cli

import (
	"strings"
	"testing"
)

const reformatWarn = "warning: aborting this exit after the image is staged will reformat the workload volume of edge-1"

func preflightWith(reformat any) map[string]any {
	p := map[string]any{"mem_total_bytes": 8_000_000_000, "required_bytes": 2_100_000_000, "slot_bytes": 400_000_000,
		"data_used_bytes": 1_200_000_000, "disk_bytes": 500_000_000_000, "target_disk": "/dev/nvme0n1",
		"image_bytes": 1_200_000_000, "image_accept_ranges": true}
	if reformat != nil {
		p["abort_requires_reformat"] = reformat
	}
	return p
}

func TestExitArmWarnsWhenAbortReformats(t *testing.T) {
	for _, tc := range []struct {
		name string
		flag any
		warn bool
	}{{"true", true, true}, {"false", false, false}, {"older device, field absent", nil, false}} {
		t.Run(tc.name, func(t *testing.T) {
			fastPoll(t)
			x := newExitAPI(t, xs("written"))
			x.json("POST "+exitPath, 202, envelope(xs("armed", "preflight", preflightWith(tc.flag))))
			code, out, e := exitCLI(t, "", armArgs()...)
			if code != 0 {
				t.Fatalf("exit %d\n%s\n%s", code, out, e)
			}
			if got := strings.Contains(e, reformatWarn); got != tc.warn {
				t.Errorf("warning present = %v, want %v\nstderr:\n%s", got, tc.warn, e)
			}
			if strings.Contains(out, "reformat") {
				t.Errorf("the warning belongs on stderr, stdout has it:\n%s", out)
			}
		})
	}
}

func TestExitStatusWarnsWhileAbortWouldReformat(t *testing.T) {
	for _, tc := range []struct {
		phase string
		warn  bool
	}{{"armed", true}, {"staging", true}, {"staged", true}, {"verify_failed", true}, {"writing", false}, {"written", false}, {"aborted", false}} {
		t.Run(tc.phase, func(t *testing.T) {
			newExitAPI(t, xs(tc.phase, "preflight", preflightWith(true)))
			code, out, e := exitCLI(t, "", "device", "exit", exitNameArg, "--status")
			if code != 0 {
				t.Fatalf("exit %d\n%s\n%s", code, out, e)
			}
			if got := strings.Contains(e, reformatWarn); got != tc.warn {
				t.Errorf("warning present = %v, want %v\nstderr:\n%s", got, tc.warn, e)
			}
		})
	}
	// Not set: never.
	newExitAPI(t, xs("staged", "preflight", preflightWith(false)))
	if _, _, e := exitCLI(t, "", "device", "exit", exitNameArg, "--status"); strings.Contains(e, "reformat") {
		t.Errorf("warned without the flag:\n%s", e)
	}
	// -o json passes the field through untouched and prints no warning.
	newExitAPI(t, xs("staged", "preflight", preflightWith(true)))
	code, out, e := exitCLI(t, "", "device", "exit", exitNameArg, "--status", "-o", "json")
	if code != 0 || !strings.Contains(out, `"abort_requires_reformat": true`) || strings.Contains(e, "reformat") {
		t.Errorf("-o json: %d\n%s\n%s", code, out, e)
	}
}

func TestExitAbortWarnsBeforeAsking(t *testing.T) {
	x := newExitAPI(t, xs("staged", "preflight", preflightWith(true)))
	// Declined: the warning was still shown first, and nothing was sent.
	code, _, e := exitCLI(t, "n\n", "device", "exit", exitNameArg, "--abort")
	if code != 0 || !strings.Contains(e, "Not changed.") {
		t.Fatalf("%d %s", code, e)
	}
	w, p := strings.Index(e, reformatWarn), strings.Index(e, "Abort the exit of device")
	if w < 0 || p < 0 || w > p {
		t.Errorf("the warning must come before the prompt:\n%s", e)
	}
	if len(x.requests("POST", exitPath+"/abort")) != 0 {
		t.Error("declined abort was sent")
	}
	// Not needed while the image is not being staged yet, or without the flag.
	for _, st := range []map[string]any{xs("staged", "preflight", preflightWith(false)), xs("staged")} {
		newExitAPI(t, st)
		if _, _, e := exitCLI(t, "n\n", "device", "exit", exitNameArg, "--abort"); strings.Contains(e, "reformat") {
			t.Errorf("warned without the flag:\n%s", e)
		}
	}
}

func TestExitHelpMentionsReformat(t *testing.T) {
	_, out, _ := cli(t, "device", "exit", "--help")
	if !strings.Contains(out, "abort_requires_reformat") || !strings.Contains(out, "reformats that") {
		t.Errorf("help lacks the reformat note:\n%s", out)
	}
}
