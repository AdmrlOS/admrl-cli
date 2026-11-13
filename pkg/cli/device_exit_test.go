package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	exitPath    = "/v1/devices/" + testDevice + "/exit"
	exitSHA     = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
	exitSecret  = "tok_SECRET123"
	exitURL     = "https://images.example.com/ubuntu.img.xz?token=" + exitSecret
	exitRedact  = "https://images.example.com/ubuntu.img.xz"
	exitNameArg = "edge-1"
)

// exitAPI fakes the exit routes. GET answers the queued states in order and
// repeats the last one; POSTs answer fixed states.
type exitAPI struct {
	*docAPI
	gets atomic.Int32
}

func xs(phase string, kv ...any) map[string]any {
	m := map[string]any{"phase": phase, "request_id": "req-1", "url_redacted": exitRedact, "sha256": exitSHA,
		"target_disk": "/dev/nvme0n1", "disk_bytes": 500_000_000_000}
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i].(string)] = kv[i+1]
	}
	return m
}

func envelope(data any) map[string]any {
	return map[string]any{"success": true, "message": "ok", "data": data}
}

func newExitAPI(t *testing.T, states ...map[string]any) *exitAPI {
	t.Helper()
	x := &exitAPI{docAPI: newDocAPI(t)}
	x.devicesByName()
	x.json("GET /v1/devices/"+testDevice+"/document", 200, deviceDoc("1", 1, testFleet))
	x.on("GET "+exitPath, func(w http.ResponseWriter, r *http.Request) {
		n := int(x.gets.Add(1)) - 1
		if n >= len(states) {
			n = len(states) - 1
		}
		w.WriteHeader(200)
		_ = json.NewEncoder(w).Encode(envelope(states[n]))
	})
	armed := xs("armed", "preflight", map[string]any{"mem_total_bytes": 8_000_000_000, "required_bytes": 2_100_000_000,
		"slot_bytes": 400_000_000, "data_used_bytes": 1_200_000_000, "disk_bytes": 500_000_000_000,
		"target_disk": "/dev/nvme0n1", "image_bytes": 1_200_000_000, "image_accept_ranges": true})
	x.json("POST "+exitPath, 202, envelope(armed))
	x.json("POST "+exitPath+"/confirm", 200, envelope(xs("writing")))
	x.json("POST "+exitPath+"/abort", 200, envelope(xs("aborted")))
	x.json("POST "+exitPath+"/retry", 200, envelope(xs("staging")))
	return x
}

func (x *exitAPI) errorOn(key string, status int, code, msg string) {
	x.json(key, status, map[string]any{"error": code, "message": msg})
}

func fastPoll(t *testing.T) {
	t.Helper()
	old, oldMax, oldWait, oldRetry := exitPollEvery, exitPollMaxErrors, exitAbortWait, exitRetryWait
	exitPollEvery = time.Millisecond
	t.Cleanup(func() {
		exitPollEvery, exitPollMaxErrors, exitAbortWait, exitRetryWait = old, oldMax, oldWait, oldRetry
	})
}

func exitCLI(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	fastPoll(t)
	var out, errb bytes.Buffer
	code := run(args, io.NopCloser(strings.NewReader(stdin)), &out, &errb)
	return code, out.String(), errb.String()
}

func armArgs(extra ...string) []string {
	return append([]string{"device", "exit", exitNameArg, "--image", exitURL, "--sha256", strings.ToUpper(exitSHA)}, extra...)
}

func noSecret(t *testing.T, outs ...string) {
	t.Helper()
	for _, o := range outs {
		if strings.Contains(o, exitSecret) || strings.Contains(o, "token=") {
			t.Errorf("full image URL leaked:\n%s", o)
		}
	}
}

func TestExitFlagValidation(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"nothing", []string{"device", "exit", "edge-1"}, "choose what to do"},
		{"image without sha", []string{"device", "exit", "edge-1", "--image", exitURL}, "--sha256 is required"},
		{"short sha", []string{"device", "exit", "edge-1", "--image", exitURL, "--sha256", "abc"}, "64 hexadecimal"},
		{"non hex sha", []string{"device", "exit", "edge-1", "--image", exitURL, "--sha256", strings.Repeat("z", 64)}, "64 hexadecimal"},
		{"ftp", []string{"device", "exit", "edge-1", "--image", "ftp://x/y", "--sha256", exitSHA}, "must be an https URL"},
		{"no host", []string{"device", "exit", "edge-1", "--image", "https:///y", "--sha256", exitSHA}, "must be an https URL"},
		{"negative size", append(armArgs(), "--size", "-1"), "--size must not be negative"},
		{"sha without image", []string{"device", "exit", "edge-1", "--confirm", "--sha256", exitSHA}, "--sha256 only applies with --image"},
		{"size without image", []string{"device", "exit", "edge-1", "--status", "--size", "5"}, "--size only applies with --image"},
		{"confirm and abort", []string{"device", "exit", "edge-1", "--confirm", "--abort"}, "--confirm and --abort cannot be combined"},
		{"image and status", append(armArgs(), "--status"), "--image and --status cannot be combined"},
		{"retry and status", []string{"device", "exit", "edge-1", "--retry", "--status"}, "--retry and --status cannot be combined"},
		{"yes with status", []string{"device", "exit", "edge-1", "--status", "--yes"}, "--yes has no effect with --status"},
		{"output without status", []string{"device", "exit", "edge-1", "--abort", "-o", "json"}, "-o only applies with --status"},
		{"bad output", []string{"device", "exit", "edge-1", "--status", "-o", "xml"}, "unknown output format"},
		{"missing device", []string{"device", "exit", "--status"}, "missing <id|name>"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			x := newExitAPI(t, xs("idle"))
			code, out, e := exitCLI(t, "", c.args...)
			if code != 2 || !strings.Contains(e, c.want) {
				t.Fatalf("exit %d, stderr %q, want 2 containing %q", code, e, c.want)
			}
			if len(x.reqs) != 0 {
				t.Errorf("flag error made requests: %+v", x.reqs)
			}
			noSecret(t, out, e)
		})
	}
}

func TestExitArmPromptConfirmWritten(t *testing.T) {
	x := newExitAPI(t,
		xs("armed"),
		xs("staging", "percent", 5.0, "staged_bytes", 60_000_000, "compressed_bytes", 1_200_000_000),
		xs("staging", "percent", 55.0, "staged_bytes", 660_000_000, "compressed_bytes", 1_200_000_000),
		xs("staging", "percent", 100.0, "staged_bytes", 1_200_000_000, "compressed_bytes", 1_200_000_000),
		xs("staged", "decompressed_bytes", 3_400_000_000, "compression", "xz"),
		xs("writing", "percent", 40.0, "written_bytes", 1_360_000_000, "decompressed_bytes", 3_400_000_000),
		xs("written", "target_disk", "/dev/nvme0n1"),
	)
	code, out, e := exitCLI(t, "edge-1\n", armArgs("--size", "3400000000")...)
	if code != 0 {
		t.Fatalf("exit %d\nstdout:\n%s\nstderr:\n%s", code, out, e)
	}
	b := bodyJSON(t, x.one("POST", exitPath).Body)
	if b["image_url"] != exitURL || b["sha256"] != exitSHA || b["yes"] != false || b["size"] != float64(3_400_000_000) {
		t.Errorf("arm body = %v", b)
	}
	assertCommon(t, x.one("POST", exitPath))
	if n := len(x.requests("POST", exitPath+"/confirm")); n != 1 {
		t.Errorf("confirm POSTs = %d, want 1", n)
	}
	for _, want := range []string{
		"Exit armed for edge-1 (request req-1)", exitRedact, "Image size:  1.2 GB download, resumable",
		"Target disk: /dev/nvme0n1, 500 GB", "Memory:      2.1 GB needed, 8.0 GB available",
		"Armed:", "Staging:", "Staged:", "Writing:", "staging   55.0%", "Written.",
		"Admiral removes the device",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout missing %q:\n%s", want, out)
		}
	}
	if !strings.Contains(e, "Type the device name to erase it: ") {
		t.Errorf("no prompt on stderr: %q", e)
	}
	noSecret(t, out, e)
	if strings.ContainsAny(out, "\r\x1b") {
		t.Errorf("non-terminal output has control characters: %q", out)
	}
	// 10% buckets, not one line per poll.
	if n := strings.Count(out, "  staging "); n != 3 {
		t.Errorf("staging progress lines = %d, want 3 (5%%, 55%%, 100%%):\n%s", n, out)
	}
}

func TestExitPromptUsesDeviceNameWhenGivenID(t *testing.T) {
	x := newExitAPI(t, xs("staged"), xs("written"))
	args := []string{"device", "exit", testDevice, "--image", exitURL, "--sha256", exitSHA}
	if code, out, e := exitCLI(t, "edge-1\n", args...); code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, out, e)
	}
	if len(x.requests("POST", exitPath+"/confirm")) != 1 {
		t.Error("typing the device name did not confirm")
	}
	// Typing the id is not the name.
	y := newExitAPI(t, xs("staged"))
	if code, _, e := exitCLI(t, testDevice+"\n", args...); code != 1 || !strings.Contains(e, "Not confirmed") {
		t.Fatalf("id typed: %d %s", code, e)
	}
	if len(y.requests("POST", exitPath+"/confirm")) != 0 {
		t.Error("confirmed with the wrong text")
	}
}

func TestExitWrongNameOrNoAnswerDoesNotConfirm(t *testing.T) {
	for name, in := range map[string]string{"wrong": "edge-2\n", "empty": "\n", "eof": ""} {
		t.Run(name, func(t *testing.T) {
			x := newExitAPI(t, xs("staged"))
			code, out, e := exitCLI(t, in, armArgs()...)
			if code != 1 {
				t.Fatalf("exit %d, want 1\n%s\n%s", code, out, e)
			}
			for _, want := range []string{"Not confirmed", "nothing has been erased", "admrl device exit edge-1 --confirm", "admrl device exit edge-1 --abort"} {
				if !strings.Contains(e, want) {
					t.Errorf("stderr missing %q:\n%s", want, e)
				}
			}
			if len(x.requests("POST", exitPath+"/confirm")) != 0 {
				t.Error("confirm was sent")
			}
		})
	}
}

func TestExitYesSkipsPrompt(t *testing.T) {
	// The backend did not mark the exit auto-confirm: the CLI confirms once.
	x := newExitAPI(t, xs("staged"), xs("staged"), xs("writing"), xs("written"))
	code, out, e := exitCLI(t, "", armArgs("--yes")...)
	if code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, out, e)
	}
	if b := bodyJSON(t, x.one("POST", exitPath).Body); b["yes"] != true {
		t.Errorf("arm body = %v", b)
	}
	if n := len(x.requests("POST", exitPath+"/confirm")); n != 1 {
		t.Errorf("confirm POSTs = %d, want 1 (a second staged poll must not confirm again)", n)
	}
	if strings.Contains(e, "Type the device name") {
		t.Error("--yes prompted")
	}

	// The device confirms from its marker: the CLI only follows.
	y := newExitAPI(t, xs("staged", "auto_confirm", true), xs("writing"), xs("written"))
	if code, _, e := exitCLI(t, "", armArgs("--yes")...); code != 0 {
		t.Fatalf("auto: exit %d\n%s", code, e)
	}
	if n := len(y.requests("POST", exitPath+"/confirm")); n != 0 {
		t.Errorf("auto-confirm exit: CLI sent %d confirms", n)
	}
}

func TestExitVerifyFailed(t *testing.T) {
	x := newExitAPI(t, xs("staging"), xs("verify_failed", "error", "sha256 mismatch: got 00ff"))
	code, out, e := exitCLI(t, "", armArgs()...)
	if code != 1 {
		t.Fatalf("exit %d, want 1\n%s", code, e)
	}
	for _, want := range []string{"failed verification", "sha256 mismatch: got 00ff", "Nothing has been written",
		"admrl device exit edge-1 --retry", "admrl device exit edge-1 --abort"} {
		if !strings.Contains(e, want) {
			t.Errorf("stderr missing %q:\n%s", want, e)
		}
	}
	if len(x.requests("POST", exitPath+"/confirm"))+len(x.requests("POST", exitPath+"/abort")) != 0 {
		t.Error("verify_failed must wait for the operator, not act")
	}
	noSecret(t, out, e)
}

func TestExitWriteFailed(t *testing.T) {
	newExitAPI(t, xs("staged", "auto_confirm", true), xs("writing"),
		xs("write_failed", "error", "write /dev/nvme0n1: input/output error", "error_offset", 123456789))
	code, _, e := exitCLI(t, "", armArgs("--yes")...)
	if code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	for _, want := range []string{"the write failed on edge-1", "input/output error", "offset 123456789", "USB reflash"} {
		if !strings.Contains(e, want) {
			t.Errorf("stderr missing %q:\n%s", want, e)
		}
	}
}

func TestExitAbortedByAnotherOperator(t *testing.T) {
	newExitAPI(t, xs("staging"), xs("aborted"))
	code, _, e := exitCLI(t, "", armArgs()...)
	if code != 1 || !strings.Contains(e, "was aborted") {
		t.Fatalf("exit %d, stderr %q", code, e)
	}
}

func TestExitArmRefusals(t *testing.T) {
	cases := []struct {
		name         string
		status       int
		code, msg    string
		wantExit     int
		wantContains string
	}{
		{"unsupported", 409, "exit_unsupported", "agent too old", 1, "this device cannot exit yet"},
		{"device offline", 409, "device_offline", "", 1, "the device is offline"},
		{"insufficient memory", 409, "insufficient_memory", "needs 2.1 GB, has 1.0 GB", 1, "needs 2.1 GB, has 1.0 GB"},
		{"image unreachable", 422, "image_unreachable", "HEAD returned 404", 1, "HEAD returned 404"},
		{"image too large", 422, "image_too_large", "image needs 9 GB", 1, "image needs 9 GB"},
		{"invalid", 400, "invalid", "sha256: not hex", 2, "sha256: not hex"},
		{"busy", 409, "busy", "a memory test is running", 3, "a memory test is running"},
		{"wrong phase", 409, "wrong_phase", "exit is staging", 3, "--status"},
		{"permission", 403, "", "", 1, "permission denied"},
		{"server", 502, "internal", "device error", 1, "arm exit"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			x := newExitAPI(t, xs("idle"))
			body := map[string]any{"message": c.msg}
			if c.code != "" {
				body["error"] = c.code
			}
			x.json("POST "+exitPath, c.status, body)
			code, out, e := exitCLI(t, "", armArgs()...)
			if code != c.wantExit || !strings.Contains(e, c.wantContains) {
				t.Fatalf("exit %d (want %d), stderr %q (want %q)", code, c.wantExit, e, c.wantContains)
			}
			if x.gets.Load() != 0 {
				t.Error("polled after a refused arm")
			}
			noSecret(t, out, e)
		})
	}
}

func TestExitRemovedDeviceAfterWriteIsSuccess(t *testing.T) {
	x := newExitAPI(t, xs("writing"))
	n := atomic.Int32{}
	x.on("GET "+exitPath, func(w http.ResponseWriter, r *http.Request) {
		if n.Add(1) < 3 {
			w.WriteHeader(200)
			_ = json.NewEncoder(w).Encode(envelope(xs("writing", "percent", 99.0)))
			return
		}
		w.WriteHeader(404)
		_, _ = io.WriteString(w, `{"message":"Device not found"}`)
	})
	code, out, e := exitCLI(t, "", armArgs("--yes")...)
	if code != 0 || !strings.Contains(out, "no longer registered") {
		t.Fatalf("exit %d\n%s\n%s", code, out, e)
	}

	// A 404 before the write started is an error, not a success.
	y := newExitAPI(t, xs("staging"))
	y.on("GET "+exitPath, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(404)
		_, _ = io.WriteString(w, `{"message":"Device not found"}`)
	})
	if code, _, e := exitCLI(t, "", armArgs("--yes")...); code != 1 || !strings.Contains(e, "not found") {
		t.Fatalf("404 before writing: %d %s", code, e)
	}
}

func TestExitTransientPollErrors(t *testing.T) {
	x := newExitAPI(t, xs("armed"))
	n := atomic.Int32{}
	x.on("GET "+exitPath, func(w http.ResponseWriter, r *http.Request) {
		switch n.Add(1) {
		case 1, 2:
			w.WriteHeader(503)
			_, _ = io.WriteString(w, `{"error":"device_offline"}`)
		case 3:
			w.WriteHeader(409)
			_, _ = io.WriteString(w, `{"error":"device_offline"}`)
		default:
			w.WriteHeader(200)
			_ = json.NewEncoder(w).Encode(envelope(xs("written")))
		}
	})
	code, out, e := exitCLI(t, "", armArgs("--yes")...)
	if code != 0 || !strings.Contains(out, "Written.") {
		t.Fatalf("exit %d\n%s\n%s", code, out, e)
	}
	if c := strings.Count(e, "lost contact"); c != 1 {
		t.Errorf("lost-contact notice printed %d times, want 1:\n%s", c, e)
	}

	// A device that never comes back ends the command.
	y := newExitAPI(t, xs("armed"))
	y.errorOn("GET "+exitPath, 503, "device_offline", "")
	exitPollMaxErrors = 2
	code, _, e = exitCLI(t, "", armArgs("--yes")...)
	if code != 1 || !strings.Contains(e, "offline") {
		t.Fatalf("persistent failure: %d %s", code, e)
	}
}

func row(k, v string) string { return fmt.Sprintf("  %-14s%s", k+":", v) }

func TestExitStatus(t *testing.T) {
	x := newExitAPI(t, xs("staging", "percent", 42.5, "staged_bytes", 510_000_000, "compressed_bytes", 1_200_000_000, "attempts", 1,
		"requested_by", "dan@example.com", "requested_at", "2026-11-04T10:00:00Z"))
	code, out, e := exitCLI(t, "", "device", "exit", exitNameArg, "--status")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, e)
	}
	for _, want := range []string{"Device exit: edge-1", row("Phase", "staging (42.5%)"), row("Image", exitRedact),
		row("Target disk", "/dev/nvme0n1, 500 GB"), row("Staged", "510 MB of 1.2 GB"), row("Attempts", "1 of 3"), "dan@example.com", "--abort"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	if len(x.requests("POST", exitPath)) != 0 {
		t.Error("--status must only read")
	}

	// -o json passes the backend document through, new fields included.
	y := newExitAPI(t, xs("verify_failed", "error", "boom", "future_field", 7))
	code, out, _ = exitCLI(t, "", "device", "exit", exitNameArg, "--status", "-o", "json")
	var m map[string]any
	if code != 0 || json.Unmarshal([]byte(out), &m) != nil || m["future_field"] != float64(7) || m["phase"] != "verify_failed" {
		t.Fatalf("-o json: %d %q", code, out)
	}
	_ = y

	// Failure phases still exit 0 with --status.
	newExitAPI(t, xs("write_failed", "error", "io", "error_offset", 9))
	code, out, _ = exitCLI(t, "", "device", "exit", exitNameArg, "--status")
	if code != 0 || !strings.Contains(out, "USB reflash") || !strings.Contains(out, row("Error offset", "9")) {
		t.Fatalf("write_failed status: %d\n%s", code, out)
	}

	newExitAPI(t, xs("idle"))
	if code, out, _ = exitCLI(t, "", "device", "exit", exitNameArg, "--status"); code != 0 || !strings.Contains(out, "No exit in progress on edge-1.") {
		t.Fatalf("idle: %d %q", code, out)
	}
}

func TestExitAbort(t *testing.T) {
	x := newExitAPI(t, xs("aborted"))
	// Declined: nothing sent.
	if code, _, e := exitCLI(t, "n\n", "device", "exit", exitNameArg, "--abort"); code != 0 || !strings.Contains(e, "Not changed.") {
		t.Fatalf("declined: %d %s", code, e)
	}
	if len(x.requests("POST", exitPath+"/abort")) != 0 {
		t.Fatal("declined abort was sent")
	}
	for _, args := range [][]string{{"--abort", "--yes"}} {
		code, out, e := exitCLI(t, "", append([]string{"device", "exit", exitNameArg}, args...)...)
		if code != 0 || !strings.Contains(out, "Exit cancelled") {
			t.Fatalf("%d\n%s\n%s", code, out, e)
		}
	}
	if len(x.requests("POST", exitPath+"/abort")) != 1 {
		t.Errorf("abort POSTs = %d", len(x.requests("POST", exitPath+"/abort")))
	}
	assertCommon(t, x.one("POST", exitPath+"/abort"))

	// Confirmed at the prompt, then followed until the device reports aborted.
	y := newExitAPI(t, xs("staged"), xs("aborted"))
	y.json("POST "+exitPath+"/abort", 200, envelope(xs("staged")))
	if code, out, _ := exitCLI(t, "y\n", "device", "exit", exitNameArg, "--abort"); code != 0 || !strings.Contains(out, "Exit cancelled") {
		t.Fatalf("followed abort: %d %s", code, out)
	}
	if y.gets.Load() == 0 {
		t.Error("abort did not follow")
	}
	if len(y.requests("POST", exitPath+"/confirm")) != 0 {
		t.Error("abort followed a staged state into a confirm")
	}

	// Past the write: the backend says wrong_phase.
	z := newExitAPI(t, xs("writing"))
	z.errorOn("POST "+exitPath+"/abort", 409, "wrong_phase", "the write has started")
	if code, _, e := exitCLI(t, "", "device", "exit", exitNameArg, "--abort", "--yes"); code != 3 || !strings.Contains(e, "the write has started") {
		t.Fatalf("wrong phase: %d %s", code, e)
	}

	// The device never reports back: stop waiting, abort was accepted.
	w := newExitAPI(t, xs("staging"))
	w.json("POST "+exitPath+"/abort", 200, envelope(xs("staging")))
	exitAbortWait = 20 * time.Millisecond
	if code, out, _ := exitCLI(t, "", "device", "exit", exitNameArg, "--abort", "--yes"); code != 0 || !strings.Contains(out, "has not reported the abort yet") {
		t.Fatalf("slow abort: %d %s", code, out)
	}
}

func TestExitConfirmCommand(t *testing.T) {
	// Not staged: refuse without asking or sending.
	x := newExitAPI(t, xs("staging"))
	code, _, e := exitCLI(t, "edge-1\n", "device", "exit", exitNameArg, "--confirm")
	if code != 3 || !strings.Contains(e, "not waiting for confirmation (phase: staging)") {
		t.Fatalf("not staged: %d %s", code, e)
	}
	if len(x.requests("POST", exitPath+"/confirm")) != 0 {
		t.Fatal("confirm sent while not staged")
	}

	// Staged: type the name, then follow the write to the end.
	y := newExitAPI(t, xs("staged", "decompressed_bytes", 3_400_000_000), xs("writing", "percent", 50.0, "written_bytes", 1_700_000_000, "decompressed_bytes", 3_400_000_000), xs("written"))
	code, out, e := exitCLI(t, "edge-1\n", "device", "exit", exitNameArg, "--confirm")
	if code != 0 || !strings.Contains(out, "Written.") || !strings.Contains(out, "erases the whole disk of edge-1") {
		t.Fatalf("confirm: %d\n%s\n%s", code, out, e)
	}
	assertCommon(t, y.one("POST", exitPath+"/confirm"))

	// Wrong name: nothing sent.
	z := newExitAPI(t, xs("staged"))
	if code, _, e := exitCLI(t, "yes\n", "device", "exit", exitNameArg, "--confirm"); code != 1 || !strings.Contains(e, "Not confirmed") {
		t.Fatalf("wrong name: %d %s", code, e)
	}
	if len(z.requests("POST", exitPath+"/confirm")) != 0 {
		t.Error("confirmed with a wrong name")
	}

	// --yes skips the name.
	newExitAPI(t, xs("staged"), xs("written"))
	if code, out, _ := exitCLI(t, "", "device", "exit", exitNameArg, "--confirm", "--yes"); code != 0 || !strings.Contains(out, "Written.") {
		t.Fatalf("--confirm --yes: %d %s", code, out)
	}
}

func TestExitRetry(t *testing.T) {
	x := newExitAPI(t, xs("staging", "percent", 50.0), xs("staged"), xs("written"))
	// --yes only skips the retry question: the erase still asks for the name.
	code, out, e := exitCLI(t, "edge-1\n", "device", "exit", exitNameArg, "--retry", "--yes")
	if code != 0 || !strings.Contains(out, "Written.") || !strings.Contains(e, "Type the device name") {
		t.Fatalf("retry: %d\n%s\n%s", code, out, e)
	}
	assertCommon(t, x.one("POST", exitPath+"/retry"))

	// Declined.
	y := newExitAPI(t, xs("staging"))
	if code, _, e := exitCLI(t, "", "device", "exit", exitNameArg, "--retry"); code != 0 || !strings.Contains(e, "Not changed.") {
		t.Fatalf("declined retry: %d %s", code, e)
	}
	if len(y.requests("POST", exitPath+"/retry")) != 0 {
		t.Error("declined retry was sent")
	}

	// Not in verify_failed.
	z := newExitAPI(t, xs("staging"))
	z.errorOn("POST "+exitPath+"/retry", 409, "wrong_phase", "retry is only valid after a failed verification")
	if code, _, e := exitCLI(t, "", "device", "exit", exitNameArg, "--retry", "--yes"); code != 3 || !strings.Contains(e, "failed verification") {
		t.Fatalf("wrong phase: %d %s", code, e)
	}
}

// TestExitCtrlCDetaches cancels the command context while it polls: it must
// say the device continues, send nothing destructive and exit 130.
func TestExitCtrlCDetaches(t *testing.T) {
	fastPoll(t)
	x := newExitAPI(t, xs("staging", "percent", 10.0))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	x.on("GET "+exitPath, func(w http.ResponseWriter, r *http.Request) {
		if x.gets.Add(1) == 3 {
			cancel()
		}
		w.WriteHeader(200)
		_ = json.NewEncoder(w).Encode(envelope(xs("staging", "percent", 10.0)))
	})
	var out, errb bytes.Buffer
	e := &Env{stdin: io.NopCloser(strings.NewReader("")), stdout: &out, stderr: &errb, now: time.Now, ctx: ctx}
	err := e.execute(ctx, armArgs("--yes"))
	if exitCode(err) != 130 {
		t.Fatalf("exit code %d (err %v), want 130", exitCode(err), err)
	}
	for _, want := range []string{"Detached. The device continues", "never aborts", "admrl device exit edge-1 --status"} {
		if !strings.Contains(errb.String(), want) {
			t.Errorf("stderr missing %q:\n%s", want, errb.String())
		}
	}
	if n := len(x.requests("POST", exitPath+"/abort")) + len(x.requests("POST", exitPath+"/confirm")); n != 0 {
		t.Errorf("detach sent %d abort/confirm requests", n)
	}
	noSecret(t, out.String(), errb.String())
}

// TestExitCtrlCAtPrompt: Ctrl-C while the name prompt waits for input.
func TestExitCtrlCAtPrompt(t *testing.T) {
	fastPoll(t)
	x := newExitAPI(t, xs("staged"))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pr, pw := io.Pipe()
	defer pw.Close()
	var out, errb bytes.Buffer
	e := &Env{stdin: pr, stdout: &out, stderr: &syncWriter{w: &errb, onWrite: func(s string) {
		if strings.Contains(s, "Type the device name") {
			cancel()
		}
	}}, now: time.Now, ctx: ctx}
	done := make(chan error, 1)
	go func() { done <- e.execute(ctx, armArgs()) }()
	select {
	case err := <-done:
		if exitCode(err) != 130 {
			t.Fatalf("exit code %d (err %v), want 130", exitCode(err), err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("prompt did not return on cancel")
	}
	if len(x.requests("POST", exitPath+"/confirm")) != 0 {
		t.Error("confirm sent on Ctrl-C")
	}
}

type syncWriter struct {
	w       io.Writer
	onWrite func(string)
}

func (s *syncWriter) Write(p []byte) (int, error) {
	n, err := s.w.Write(p)
	s.onWrite(string(p))
	return n, err
}

// TestExitCtrlCDuringArm: the arm request itself is interrupted.
func TestExitCtrlCDuringArm(t *testing.T) {
	fastPoll(t)
	x := newExitAPI(t, xs("armed"))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	x.on("POST "+exitPath, func(w http.ResponseWriter, r *http.Request) {
		cancel()
		<-r.Context().Done()
	})
	var out, errb bytes.Buffer
	e := &Env{stdin: io.NopCloser(strings.NewReader("")), stdout: &out, stderr: &errb, now: time.Now, ctx: ctx}
	err := e.execute(ctx, armArgs())
	if exitCode(err) != 130 || !strings.Contains(errb.String(), "may already have reached the device") {
		t.Fatalf("%d %v\n%s", exitCode(err), err, errb.String())
	}
}

// TestExitTerminalProgress: on a terminal the progress is one updating line.
func TestExitTerminalProgress(t *testing.T) {
	var out bytes.Buffer
	e := &Env{stdout: &out, stderr: io.Discard}
	r := &exitRun{e: e, tty: true, bucket: -1, arg: "edge-1"}
	r.note(&exitState{Phase: exitStaging, Percent: 10, StagedBytes: 100, CompressedBytes: 1000})
	r.note(&exitState{Phase: exitStaging, Percent: 20, StagedBytes: 200, CompressedBytes: 1000})
	r.note(&exitState{Phase: exitStaged})
	got := out.String()
	if n := strings.Count(got, "\r\x1b[K"); n != 2 {
		t.Errorf("updating-line rewrites = %d, want 2: %q", n, got)
	}
	if strings.Count(got, "\n") != 3 { // staging header, progress line finished, staged header
		t.Errorf("newlines = %d: %q", strings.Count(got, "\n"), got)
	}
	if !strings.Contains(got, " 20.0%") {
		t.Errorf("last progress missing: %q", got)
	}

	// Percent absent: computed from the byte counts, and clamped.
	out.Reset()
	r = &exitRun{e: e, tty: false, bucket: -1}
	r.note(&exitState{Phase: exitWriting, WrittenBytes: 500, DecompressedBytes: 1000})
	r.note(&exitState{Phase: exitWriting, WrittenBytes: 2000, DecompressedBytes: 1000, Percent: 150})
	if !strings.Contains(out.String(), "50.0%") || !strings.Contains(out.String(), "100.0%") {
		t.Errorf("computed percent: %q", out.String())
	}
}

func TestExitHelpStatesTheRisks(t *testing.T) {
	code, out, _ := cli(t, "device", "exit", "--help")
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	for _, want := range []string{"ERASES THE WHOLE DISK", "workload stops at that exit reboot", "data on the workload volume is lost",
		"Until the write starts you can abort", "USB reflash", "Early access"} {
		if !strings.Contains(out, want) {
			t.Errorf("help missing %q", want)
		}
	}
	if !strings.Contains(out, "back into AdmiralOS") {
		t.Error("help does not say abort returns the device to AdmiralOS")
	}
}

// TestExitRetryIgnoresStaleFailure reproduces the lab bug: after --retry the
// backend still answered the old verify_failed state (same request, same
// updated_at) for a moment although the device was back in staging. The CLI
// printed that old error and quit. It must wait for something newer.
func TestExitRetryIgnoresStaleFailure(t *testing.T) {
	failed := func(at string, attempts int) map[string]any {
		return xs("verify_failed", "error", "sha256 mismatch: got 00ff", "updated_at", at, "attempts", attempts)
	}
	retryArgs := []string{"device", "exit", exitNameArg, "--retry", "--yes"}

	t.Run("old failure then staging then staged", func(t *testing.T) {
		x := newExitAPI(t,
			failed("2026-11-04T10:00:00Z", 1), // before the retry
			failed("2026-11-04T10:00:00Z", 1), // first poll: still the old failure
			failed("2026-11-04T10:00:00Z", 1),
			xs("staging", "percent", 40.0, "staged_bytes", 480, "compressed_bytes", 1200, "updated_at", "2026-11-04T10:01:00Z", "attempts", 2),
			xs("staging", "percent", 100.0, "staged_bytes", 1200, "compressed_bytes", 1200, "updated_at", "2026-11-04T10:02:00Z", "attempts", 2),
			xs("staged", "updated_at", "2026-11-04T10:03:00Z", "attempts", 2),
			xs("written"),
		)
		x.json("POST "+exitPath+"/retry", 200, envelope(failed("2026-11-04T10:00:00Z", 1))) // the retry answer is the old state too
		code, out, e := exitCLI(t, "edge-1\n", retryArgs...)
		if code != 0 {
			t.Fatalf("exit %d\nstdout:\n%s\nstderr:\n%s", code, out, e)
		}
		if strings.Contains(e, "failed verification") || strings.Contains(out, "Verify failed") || strings.Contains(e, "sha256 mismatch") {
			t.Errorf("stale failure was reported:\n%s\n%s", out, e)
		}
		for _, want := range []string{"Retry accepted for edge-1", "Staging:", "Staged:", "verifying (this can take several minutes for xz images)", "Written."} {
			if !strings.Contains(out, want) {
				t.Errorf("stdout missing %q:\n%s", want, out)
			}
		}
		if i, j := strings.Index(out, "Retry accepted"), strings.Index(out, "Staging:"); i < 0 || j < i {
			t.Errorf("retry acknowledgement must come before staging:\n%s", out)
		}
	})

	t.Run("a newer failure is real", func(t *testing.T) {
		newExitAPI(t,
			failed("2026-11-04T10:00:00Z", 1),
			failed("2026-11-04T10:00:00Z", 1),
			failed("2026-11-04T10:05:00Z", 2), // newer updated_at and attempt
		).json("POST "+exitPath+"/retry", 200, envelope(failed("2026-11-04T10:00:00Z", 1)))
		code, _, e := exitCLI(t, "", retryArgs...)
		if code != 1 || !strings.Contains(e, "failed verification") || !strings.Contains(e, "sha256 mismatch") {
			t.Fatalf("new failure: exit %d, stderr %q", code, e)
		}
	})

	t.Run("a failure that never moves is reported after the wait", func(t *testing.T) {
		newExitAPI(t, failed("2026-11-04T10:00:00Z", 1))
		exitCLI(t, "", "device", "exit", exitNameArg, "--status") // installs fastPoll
		exitRetryWait = 20 * time.Millisecond
		code, _, e := exitCLI(t, "", retryArgs...)
		if code != 1 || !strings.Contains(e, "failed verification") {
			t.Fatalf("stuck failure: exit %d, stderr %q", code, e)
		}
	})
}

// TestExitAbortNormalModeDoesNotSayRestarting reproduces the lab bug: a
// device that is only armed (not yet in exit mode) deletes its marker on
// abort and does not restart, but the CLI said it was restarting.
func TestExitAbortNormalModeDoesNotSayRestarting(t *testing.T) {
	abortArgs := []string{"device", "exit", exitNameArg, "--abort", "--yes"}

	t.Run("armed: no restart", func(t *testing.T) {
		x := newExitAPI(t, xs("armed"), xs("armed"), xs("aborted"))
		x.json("POST "+exitPath+"/abort", 200, envelope(xs("armed")))
		code, out, e := exitCLI(t, "", abortArgs...)
		if code != 0 {
			t.Fatalf("exit %d\n%s\n%s", code, out, e)
		}
		if strings.Contains(out, "restarting") || strings.Contains(out, "Armed:") {
			t.Errorf("normal-mode abort talks about restarting:\n%s", out)
		}
		for _, want := range []string{"Exit cancelled: edge-1", "keeps running AdmiralOS"} {
			if !strings.Contains(out, want) {
				t.Errorf("stdout missing %q:\n%s", want, out)
			}
		}
	})

	for _, phase := range []string{"staging", "verify_failed", "staged"} {
		t.Run("exit mode "+phase+": restarts", func(t *testing.T) {
			x := newExitAPI(t, xs(phase), xs(phase), xs("aborted"))
			x.json("POST "+exitPath+"/abort", 200, envelope(xs(phase)))
			code, out, e := exitCLI(t, "", abortArgs...)
			if code != 0 || !strings.Contains(out, "Exit cancelled: edge-1 is restarting into AdmiralOS") {
				t.Fatalf("exit %d\n%s\n%s", code, out, e)
			}
		})
	}

	t.Run("armed then idle", func(t *testing.T) {
		x := newExitAPI(t, xs("armed"), xs("idle"))
		x.json("POST "+exitPath+"/abort", 200, envelope(xs("armed")))
		code, out, _ := exitCLI(t, "", abortArgs...)
		if code != 0 || !strings.Contains(out, "keeps running AdmiralOS") || strings.Contains(out, "restarting") {
			t.Fatalf("exit %d\n%s", code, out)
		}
	})

	t.Run("phase before the abort unknown: claims nothing", func(t *testing.T) {
		x := newExitAPI(t, xs("aborted"))
		n := atomic.Int32{}
		x.on("GET "+exitPath, func(w http.ResponseWriter, r *http.Request) {
			if n.Add(1) == 1 {
				w.WriteHeader(503)
				_, _ = io.WriteString(w, `{"error":"device_offline"}`)
				return
			}
			w.WriteHeader(200)
			_ = json.NewEncoder(w).Encode(envelope(xs("aborted")))
		})
		code, out, _ := exitCLI(t, "", abortArgs...)
		if code != 0 || !strings.Contains(out, "Exit cancelled") || strings.Contains(out, "restarting") {
			t.Fatalf("exit %d\n%s", code, out)
		}
	})
}

// TestExitVerifyingHint: after the last byte the device verifies for minutes
// at staging 100%; say so once.
func TestExitVerifyingHint(t *testing.T) {
	full := func(at string) map[string]any {
		return xs("staging", "percent", 100.0, "staged_bytes", 1200, "compressed_bytes", 1200, "updated_at", at)
	}
	newExitAPI(t,
		xs("armed"),
		xs("staging", "percent", 50.0, "staged_bytes", 600, "compressed_bytes", 1200),
		full("a"), full("b"), full("c"),
		xs("staged"), xs("written"),
	)
	code, out, e := exitCLI(t, "edge-1\n", armArgs()...)
	if code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, out, e)
	}
	if n := strings.Count(out, "verifying (this can take several minutes for xz images)"); n != 1 {
		t.Errorf("verifying hint printed %d times, want 1:\n%s", n, out)
	}
	if strings.Index(out, "verifying") < strings.Index(out, "100.0%") {
		t.Errorf("hint before the download finished:\n%s", out)
	}

	// Not before the download is complete, and not when the size is unknown.
	var buf bytes.Buffer
	r := &exitRun{e: &Env{stdout: &buf, stderr: io.Discard}, bucket: -1}
	r.note(&exitState{Phase: exitStaging, StagedBytes: 600, CompressedBytes: 1200})
	r.note(&exitState{Phase: exitStaging, StagedBytes: 0, CompressedBytes: 0})
	if strings.Contains(buf.String(), "verifying") {
		t.Errorf("early hint: %q", buf.String())
	}

	// On a terminal it sits on its own line below the progress line, once,
	// and comes back for a second staging pass (after --retry).
	buf.Reset()
	r = &exitRun{e: &Env{stdout: &buf, stderr: io.Discard}, tty: true, bucket: -1}
	done := &exitState{Phase: exitStaging, Percent: 100, StagedBytes: 1200, CompressedBytes: 1200}
	r.note(done)
	r.note(done)
	r.note(&exitState{Phase: exitVerifyFailed})
	r.note(done)
	if n := strings.Count(buf.String(), "verifying"); n != 2 {
		t.Errorf("tty hints = %d, want 2 (one per staging pass): %q", n, buf.String())
	}
}
