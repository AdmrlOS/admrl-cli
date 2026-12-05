package cli

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/rescue"
	"github.com/qdynamicsco/admrl-cli/internal/devsync"
	"github.com/qdynamicsco/admrl-cli/internal/execclient/exectest"
	"github.com/qdynamicsco/admrl-cli/internal/execproto"
	"github.com/qdynamicsco/admrl-cli/pkg/ewtrust"
	"github.com/qdynamicsco/admrl-cli/pkg/rescuelan"
)

const heldItem = "0c5e4b1a-1f2d-4e5f-8a9b-0000000000aa"

// heldFast makes the held wait poll every few milliseconds.
func heldFast(t *testing.T) {
	oldPoll, oldMax := heldSessionPoll, heldSessionMax
	heldSessionPoll = 5 * time.Millisecond
	t.Cleanup(func() { heldSessionPoll, heldSessionMax = oldPoll, oldMax })
}

// heldOpenReply is the backend's 202 for a held session open.
func heldOpenReply(w http.ResponseWriter) {
	reply(w, 202, "Held for organisation approval", map[string]any{"pending_approval": map[string]any{"id": heldItem, "control": testOrg + ":ops", "class": "session"}})
}

const heldWithdrawn = "session item " + heldItem + " withdrawn"

// heldWithdrawLine is what is said when the withdraw did not succeed.
const heldWithdrawLine = "session item " + heldItem + " stays pending until its grant ends; withdraw it with 'admrl approve withdraw " + heldItem + " --name ops'"

// withdrawRoute answers the withdraw of the held item with status (200:
// withdrawn) and counts the calls.
func withdrawRoute(d *docAPI, status int) *atomic.Int32 {
	var n atomic.Int32
	d.on("POST /v1/control/sets/ops/pending/"+heldItem+"/withdraw", func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		if r.Header.Get("X-Organization-ID") != testOrg {
			reply(w, 400, "org missing", nil)
			return
		}
		if status != 200 {
			reply(w, status, "no", nil)
			return
		}
		reply(w, 200, "Withdrawn", map[string]any{"id": heldItem, "state": "withdrawn"})
	})
	return &n
}

func errReply(status int, data map[string]any) func(http.ResponseWriter) {
	return func(w http.ResponseWriter) { reply(w, status, "refused", data) }
}

func echoExec(out string) func(execproto.StartRequest, io.ReadWriter) {
	return func(_ execproto.StartRequest, rw io.ReadWriter) {
		exectest.Started(rw, false)
		_ = execproto.Write(rw, execproto.TypeStdout, []byte(out))
		exectest.Exit(rw, 0, 0)
	}
}

// filesUnder lists the files under dir with their sizes.
func filesUnder(t *testing.T, dir string) []string {
	var out []string
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			fi, _ := d.Info()
			out = append(out, p+" "+fi.ModTime().String())
		}
		return nil
	})
	return out
}

// A held session waits in the process: one stderr line names the item and
// the approve command, the same request is sent again with pending_id and
// the same client and NATS keys (a 202 means still waiting), and the session
// opens on the first 200. Nothing is written to disk while it waits (the
// client key lives in memory only).
func TestHeldSessionWaitsAndOpens(t *testing.T) {
	heldFast(t)
	f := newExecFixture(t, echoExec("out\n"))
	cfg := os.Getenv("ADMRL_CONFIG_DIR")
	var before, during []string
	f.hold(func(w http.ResponseWriter) { before = filesUnder(t, cfg); heldOpenReply(w) },
		heldOpenReply,
		func(w http.ResponseWriter) { during = filesUnder(t, cfg); heldOpenReply(w) })
	var out lockedBuf
	code, errs := runWith(t, emptyStdin(), &out, "exec", "edge-1", "--relay", "--", "ls")
	if code != 0 || out.String() != "out\n" {
		t.Fatalf("code=%d out=%q err=%q", code, out.String(), errs)
	}
	line := "admrl: held for the organisation's approval: session item " + heldItem + "; approve it with 'admrl approve sign " + heldItem + " --name ops'; waiting (Ctrl-C stops)\n"
	if strings.Count(errs, line) != 1 || strings.Count(errs, "held for") != 1 {
		t.Fatalf("stderr %q", errs)
	}
	bs := f.bodies()
	if len(bs) != 4 {
		t.Fatalf("%d open requests", len(bs))
	}
	if _, ok := bs[0]["pending_id"]; ok {
		t.Error("first open carries pending_id")
	}
	for i, b := range bs[1:] {
		if b["pending_id"] != heldItem {
			t.Errorf("resume %d: pending_id %v", i+1, b["pending_id"])
		}
		for _, k := range []string{"pub_key", "client_pub", "nats_pub", "device_id"} {
			if !equalJSON(b[k], bs[0][k]) {
				t.Errorf("resume %d: %s changed", i+1, k)
			}
		}
	}
	if !slices.Equal(before, during) {
		t.Errorf("files written while held:\n%v\n%v", before, during)
	}
}

func equalJSON(a, b any) bool {
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	return string(ja) == string(jb)
}

// A backend without held sessions: one request without pending_id, a 200
// session answer handled as before.
func TestSessionOpenUnheldUnchanged(t *testing.T) {
	heldFast(t)
	f := newExecFixture(t, echoExec("ok"))
	var out lockedBuf
	code, errs := runWith(t, emptyStdin(), &out, "exec", "edge-1", "--relay", "--", "ls")
	if code != 0 || out.String() != "ok" || errs != "" {
		t.Fatalf("code=%d out=%q err=%q", code, out.String(), errs)
	}
	bs := f.bodies()
	if len(bs) != 1 {
		t.Fatalf("%d open requests", len(bs))
	}
	if _, ok := bs[0]["pending_id"]; ok {
		t.Error("pending_id sent without a held item")
	}
}

// --no-wait ends at once with exit 8 and says why; one request only.
func TestHeldSessionNoWait(t *testing.T) {
	heldFast(t)
	f := newExecFixture(t, echoExec("x"))
	f.hold(heldOpenReply)
	// The withdraw fails (403): the withdraw command is printed instead.
	refused := withdrawRoute(f.api, 403)
	code, errs := runWith(t, emptyStdin(), io.Discard, "exec", "edge-1", "--relay", "--no-wait", "--", "ls")
	if code != exitHeldSession || !strings.Contains(errs, "--no-wait: not waiting") || !strings.Contains(errs, heldWithdrawLine) || refused.Load() != 1 {
		t.Fatalf("code=%d err=%q withdraws=%d", code, errs, refused.Load())
	}
	if n := len(f.bodies()); n != 1 {
		t.Fatalf("%d open requests", n)
	}
	// The process that gives up withdraws its own item.
	f.hold(heldOpenReply)
	withdrawn := withdrawRoute(f.api, 200)
	code, errs = runWith(t, emptyStdin(), io.Discard, "exec", "edge-1", "--relay", "--no-wait", "--", "ls")
	if code != exitHeldSession || !strings.Contains(errs, heldWithdrawn) || strings.Contains(errs, "approve withdraw") || withdrawn.Load() != 1 {
		t.Fatalf("code=%d err=%q withdraws=%d", code, errs, withdrawn.Load())
	}
	// The same for the files route (cp), whose session waits the same way.
	f.api.on("POST /v1/cli/files/session", func(w http.ResponseWriter, _ *http.Request) { heldOpenReply(w) })
	src := filepath.Join(t.TempDir(), "a.conf")
	_ = os.WriteFile(src, []byte("x"), 0o600)
	code, _, errs = runIn(t, "cp", src, testDevice+":data", "--relay", "--no-wait")
	if code != exitHeldSession || !strings.Contains(errs, heldWithdrawn) || withdrawn.Load() != 2 {
		t.Fatalf("cp: code=%d err=%q withdraws=%d", code, errs, withdrawn.Load())
	}
	if n := len(f.api.requests("POST", "/v1/cli/files/session")); n != 1 {
		t.Fatalf("cp: %d session requests", n)
	}
}

// Every way a held session ends is said in words and nothing is sent again.
func TestHeldSessionEnds(t *testing.T) {
	heldFast(t)
	type tc struct {
		name    string
		answers []func(http.ResponseWriter)
		code    int
		want    string
	}
	cases := []tc{
		{"not found", []func(http.ResponseWriter){heldOpenReply, errReply(404, map[string]any{"error_code": "pending_not_found"})}, 1,
			"the API holds no session item " + heldItem + " of this device for you"},
		{"refused", []func(http.ResponseWriter){heldOpenReply, errReply(409, map[string]any{"error_code": "device_refused_approval", "reason": "expired"})}, exitRefused,
			"the device refused the organisation approval it was sent with: " + refusalText("expired")},
		{"queue full", []func(http.ResponseWriter){errReply(503, map[string]any{"error_code": "pending_queue_full"})}, 0,
			"queue of items waiting for approval is full"},
		{"check unavailable", []func(http.ResponseWriter){errReply(503, map[string]any{"error_code": "approval_check_unavailable"})}, 0,
			"the organisation approval check is unavailable"},
		// A gate code makes a 503 on a resume an answer, not "unreachable".
		{"check unavailable on a resume", []func(http.ResponseWriter){heldOpenReply, errReply(503, map[string]any{"error_code": "approval_check_unavailable"})}, 0,
			"the organisation approval check is unavailable"},
	}
	for state, why := range heldStates {
		cases = append(cases, tc{"closed " + state, []func(http.ResponseWriter){heldOpenReply, heldOpenReply,
			errReply(409, map[string]any{"error_code": "pending_not_open", "state": state})}, 1, "session item " + heldItem + " can no longer open: " + why})
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newExecFixture(t, func(execproto.StartRequest, io.ReadWriter) { t.Error("session started") })
			withdraws := withdrawRoute(f.api, 200)
			defer func() {
				if n := withdraws.Load(); n != 0 {
					t.Errorf("withdrew %d times after a 404, 409 or 503 end", n)
				}
			}()
			f.hold(c.answers...)
			code, errs := runWith(t, emptyStdin(), io.Discard, "exec", "edge-1", "--relay", "--", "ls")
			if (c.code != 0 && code != c.code) || code == 0 || !strings.Contains(errs, c.want) {
				t.Fatalf("code=%d err=%q", code, errs)
			}
			if n := len(f.bodies()); n != len(c.answers) {
				t.Fatalf("%d open requests for %d answers", n, len(c.answers))
			}
		})
	}
}

// The wait ends with the grant's lifetime.
func TestHeldSessionLifetime(t *testing.T) {
	heldFast(t)
	heldSessionMax = 40 * time.Millisecond
	f := newExecFixture(t, func(execproto.StartRequest, io.ReadWriter) { t.Error("session started") })
	for range 500 {
		f.hold(heldOpenReply)
	}
	withdraws := withdrawRoute(f.api, 200)
	code, errs := runWith(t, emptyStdin(), io.Discard, "exec", "edge-1", "--relay", "--", "ls")
	if code != 1 || !strings.Contains(errs, "session item "+heldItem+" was not approved within 40ms, the longest a session grant lives") ||
		!strings.Contains(errs, "("+heldWithdrawn+")") || withdraws.Load() != 1 {
		t.Fatalf("code=%d err=%q", code, errs)
	}
}

// Ctrl-C stops the wait (130) and says how to withdraw the item.
func TestHeldSessionInterrupted(t *testing.T) {
	heldFast(t)
	f := newExecFixture(t, func(execproto.StartRequest, io.ReadWriter) { t.Error("session started") })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f.hold(heldOpenReply, func(w http.ResponseWriter) { cancel(); heldOpenReply(w) })
	var errb lockedBuf
	e := &Env{stdin: emptyStdin(), stdout: io.Discard, stderr: &errb, now: time.Now}
	if err := e.needStore(); err != nil {
		t.Fatal(err)
	}
	e.ctx = ctx
	err := e.execute(ctx, []string{"exec", "edge-1", "--relay", "--", "ls"})
	if exitCode(err) != 130 || !strings.Contains(errb.String(), "stopped waiting: "+heldWithdrawLine) {
		t.Fatalf("err=%v code=%d stderr=%q", err, exitCode(err), errb.String())
	}
	// With the withdraw route: Ctrl-C still withdraws (its own short timeout,
	// not the cancelled context).
	withdraws := withdrawRoute(f.api, 200)
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	f.hold(heldOpenReply, func(w http.ResponseWriter) { cancel2(); heldOpenReply(w) })
	errb = lockedBuf{}
	e.ctx = ctx2
	err = e.execute(ctx2, []string{"exec", "edge-1", "--relay", "--", "ls"})
	if exitCode(err) != 130 || !strings.Contains(errb.String(), "stopped waiting: "+heldWithdrawn+"\n") || withdraws.Load() != 1 {
		t.Fatalf("err=%v code=%d stderr=%q withdraws=%d", err, exitCode(err), errb.String(), withdraws.Load())
	}
}

// dropConn closes the connection without an answer.
func dropConn(w http.ResponseWriter) {
	if hj, ok := w.(http.Hijacker); ok {
		if c, _, err := hj.Hijack(); err == nil {
			c.Close()
			return
		}
	}
	panic(http.ErrAbortHandler)
}

const noAnswerLine = "the API gave no answer about session item " + heldItem

// A resume the API did not decide (no answer, 502, 503 without a gate
// code, 504) is still waiting: said once, same schedule, no withdraw; the
// session opens once the API answers again.
func TestHeldSessionSurvivesNoAnswer(t *testing.T) {
	heldFast(t)
	f := newExecFixture(t, echoExec("out\n"))
	withdraws := withdrawRoute(f.api, 200)
	f.hold(heldOpenReply, dropConn, errReply(502, nil), errReply(503, map[string]any{"error_code": "maintenance"}), errReply(504, nil), dropConn, heldOpenReply)
	var out lockedBuf
	code, errs := runWith(t, emptyStdin(), &out, "exec", "edge-1", "--relay", "--", "ls")
	if code != 0 || out.String() != "out\n" || strings.Count(errs, noAnswerLine) != 1 || withdraws.Load() != 0 {
		t.Fatalf("code=%d out=%q err=%q withdraws=%d", code, out.String(), errs, withdraws.Load())
	}
	for i, b := range f.bodies()[1:] {
		if b["pending_id"] != heldItem {
			t.Errorf("resume %d: pending_id %v", i+1, b["pending_id"])
		}
	}

	// No answer at all, alone (the transport path).
	f.hold(heldOpenReply, dropConn, dropConn)
	out = lockedBuf{}
	code, errs = runWith(t, emptyStdin(), &out, "exec", "edge-1", "--relay", "--", "ls")
	if code != 0 || strings.Count(errs, noAnswerLine) != 1 || withdraws.Load() != 0 {
		t.Fatalf("transport: code=%d err=%q", code, errs)
	}

	// The deadline still ends a wait the API never answers.
	heldSessionMax = 40 * time.Millisecond
	f.hold(heldOpenReply)
	for range 500 {
		f.hold(errReply(502, nil))
	}
	code, errs = runWith(t, emptyStdin(), io.Discard, "exec", "edge-1", "--relay", "--", "ls")
	if code != 1 || !strings.Contains(errs, "was not approved within 40ms") || !strings.Contains(errs, heldWithdrawn) || withdraws.Load() != 1 {
		t.Fatalf("deadline: code=%d err=%q", code, errs)
	}

	// The SDK path the same.
	heldSessionMax = time.Hour
	g := newEWFixture(t)
	gw := withdrawRoute(g.api, 200)
	g.hold(heldOpenReply, errReply(502, nil), dropConn, errReply(503, nil), heldOpenReply)
	out = lockedBuf{}
	code, errs = runWith(t, io.NopCloser(strings.NewReader("hello")), &out, "edgewire", "stdio", "edge-1", "web")
	if code != 0 || out.String() != "hello" || strings.Count(errs, noAnswerLine) != 1 || gw.Load() != 0 {
		t.Fatalf("edgewire: code=%d out=%q err=%q", code, out.String(), errs)
	}
}

// Another failure while waiting (here a 500) ends the wait as before and
// withdraws the item this process can no longer resume.
func TestHeldSessionOtherFailureWithdraws(t *testing.T) {
	heldFast(t)
	f := newExecFixture(t, func(execproto.StartRequest, io.ReadWriter) { t.Error("session started") })
	withdraws := withdrawRoute(f.api, 200)
	f.hold(heldOpenReply, errReply(500, map[string]any{"error_code": "internal"}))
	code, errs := runWith(t, emptyStdin(), io.Discard, "exec", "edge-1", "--relay", "--", "ls")
	if code == 0 || !strings.Contains(errs, "gave up waiting: "+heldWithdrawn) || withdraws.Load() != 1 {
		t.Fatalf("code=%d err=%q withdraws=%d", code, errs, withdraws.Load())
	}
}

// Resumes go every heldSessionPoll for heldSessionFastFor, then every
// heldSessionSlowPoll.
func TestHeldSessionPollSchedule(t *testing.T) {
	if heldSessionPoll != 3*time.Second || heldSessionFastFor != time.Minute || heldSessionSlowPoll != 15*time.Second {
		t.Fatalf("defaults %s %s %s", heldSessionPoll, heldSessionFastFor, heldSessionSlowPoll)
	}
	if heldPollAfter(0) != 3*time.Second || heldPollAfter(59*time.Second) != 3*time.Second || heldPollAfter(time.Minute) != 15*time.Second {
		t.Fatal("schedule")
	}
	heldFast(t)
	oldFast, oldSlow := heldSessionFastFor, heldSessionSlowPoll
	t.Cleanup(func() { heldSessionFastFor, heldSessionSlowPoll = oldFast, oldSlow })
	// In the wait itself: 5ms polls for 60ms, then one every 10s: a wait of
	// 400ms sends about a dozen resumes, not about 80.
	heldSessionPoll, heldSessionFastFor, heldSessionSlowPoll = 5*time.Millisecond, 60*time.Millisecond, 10*time.Second
	f := newExecFixture(t, func(execproto.StartRequest, io.ReadWriter) { t.Error("session started") })
	for range 500 {
		f.hold(heldOpenReply)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	e := &Env{stdin: emptyStdin(), stdout: io.Discard, stderr: &lockedBuf{}, now: time.Now}
	if err := e.needStore(); err != nil {
		t.Fatal(err)
	}
	e.ctx = ctx
	_ = e.execute(ctx, []string{"exec", "edge-1", "--relay", "--", "ls"})
	if n := len(f.bodies()); n < 3 || n > 16 {
		t.Fatalf("%d open requests in 400ms", n)
	}
}

// The developer session transport ends its redial loop on a held end.
func TestHeldSessionDevFatal(t *testing.T) {
	heldFast(t)
	f := newEWFixture(t)
	n := 0
	f.api.on("POST /v1/cli/dev/session", func(w http.ResponseWriter, _ *http.Request) {
		n++
		if n == 1 {
			heldOpenReply(w)
			return
		}
		reply(w, 404, "gone", map[string]any{"error_code": "pending_not_found"})
	})
	var errb lockedBuf
	e := &Env{stdin: emptyStdin(), stdout: io.Discard, stderr: &errb, now: time.Now}
	if err := e.needStore(); err != nil {
		t.Fatal(err)
	}
	tr := e.newDevTransport(context.Background(), &devFlags{relay: true}, testDevice, "dev")
	_, err := tr.dial(context.Background())
	var fatal *devsync.FatalError
	if !errors.As(err, &fatal) || !strings.Contains(err.Error(), "holds no session item") {
		t.Fatalf("dev dial: %v", err)
	}
	if n != 2 {
		t.Fatalf("dev: %d session requests", n)
	}
	// The foreground start shows the daemon's held line from its log.
	log := filepath.Join(t.TempDir(), "daemon.log")
	_ = os.WriteFile(log, []byte("old: held for the organisation's approval: x\n"), 0o600)
	fi, _ := os.Stat(log)
	lf, _ := os.OpenFile(log, os.O_APPEND|os.O_WRONLY, 0o600)
	_, _ = lf.WriteString("admrl: held for the organisation's approval: session item " + heldItem + "; approve it\nmore\n")
	lf.Close()
	if got := heldLogLine(log, fi.Size()); got != "admrl: held for the organisation's approval: session item "+heldItem+"; approve it" {
		t.Fatalf("held log line %q", got)
	}
	if heldLogLine(log, 1<<20) != "" {
		t.Fatal("a line before the offset")
	}
}

// The EdgeWire SDK path: the held answer is waited for below the SDK, the
// resumes carry pending_id and the SDK's own keys, and the stream works.
func TestEdgewireHeldSession(t *testing.T) {
	heldFast(t)
	f := newEWFixture(t)
	f.hold(heldOpenReply, heldOpenReply)
	var out lockedBuf
	code, errs := runWith(t, io.NopCloser(strings.NewReader("hello")), &out, "edgewire", "stdio", "edge-1", "web")
	if code != 0 || out.String() != "hello" || strings.Count(errs, "held for the organisation's approval: session item "+heldItem) != 1 {
		t.Fatalf("code=%d out=%q err=%q", code, out.String(), errs)
	}
	bs := f.bodies()
	if len(bs) != 3 || bs[1]["pending_id"] != heldItem || bs[2]["pending_id"] != heldItem {
		t.Fatalf("bodies %v", bs)
	}
	if _, ok := bs[0]["pending_id"]; ok {
		t.Error("first open carries pending_id")
	}
	for _, k := range []string{"client_pub", "nats_pub", "client_ice", "targets"} {
		if !equalJSON(bs[2][k], bs[0][k]) {
			t.Errorf("%s changed", k)
		}
	}

	// --no-wait: exit 8, one request.
	f2 := newEWFixture(t)
	f2.hold(heldOpenReply)
	withdraws := withdrawRoute(f2.api, 200)
	code, errs = runWith(t, emptyStdin(), io.Discard, "edgewire", "stdio", "edge-1", "web", "--no-wait")
	if code != exitHeldSession || !strings.Contains(errs, heldWithdrawn) || withdraws.Load() != 1 {
		t.Fatalf("no-wait: code=%d err=%q", code, errs)
	}
	if n := len(f2.bodies()); n != 1 {
		t.Fatalf("no-wait: %d requests", n)
	}

	// A closed item is said in words, not as the SDK's error.
	f3 := newEWFixture(t)
	f3.hold(heldOpenReply, errReply(409, map[string]any{"error_code": "pending_not_open", "state": "expired"}))
	code, errs = runWith(t, emptyStdin(), io.Discard, "edgewire", "stdio", "edge-1", "web")
	if code != 1 || !strings.Contains(errs, "can no longer open: "+heldStates["expired"]) {
		t.Fatalf("closed: code=%d err=%q", code, errs)
	}
}

// The automatic rescue LAN issue refused because the fleet enforces
// customer-held control: the command is unchanged, the CLI says once that
// it stays on the cloud, and stored credentials of the device are dropped.
func TestExecAutoIssueControlEnforced(t *testing.T) {
	f := newEWFixture(t)
	w := newLANWorld(t, f.api.srv.URL, f.trustEntries(t))
	f.api.on("POST /v1/cli/rescue/lan/credentials", w.IssueHandler(nil))
	f.rescueLAN.Store(true)
	w.IssueStatus, w.IssueCode = 409, "control_enforced"
	code, out, errOut := runIn(t, "exec", testDevice, "--relay", "--", "ls")
	if code != 3 || out != "out\n" || strings.Count(errOut, "its fleet enforces customer-held control and its devices refuse LAN sessions") != 1 {
		t.Fatalf("%d %q %q", code, out, errOut)
	}
	// A credential stored before the fleet enforced is dropped.
	w.IssueStatus, w.IssueCode = 0, ""
	old := rescuelan.IssueEvery
	rescuelan.IssueEvery = time.Millisecond
	t.Cleanup(func() { rescuelan.IssueEvery = old })
	time.Sleep(5 * time.Millisecond)
	if code, out, errOut := runIn(t, "exec", testDevice, "--relay", "--", "ls"); code != 3 {
		t.Fatalf("%d %q %q", code, out, errOut)
	}
	ch, _ := ewtrust.LoadTrust()
	want := rescuelan.Want{Org: testOrg, Device: testDevice, App: rescue.ApplicationWorkloadExec}
	if w.store.Find(want, ch, time.Now()) == nil {
		t.Fatal("credential not stored")
	}
	var errb lockedBuf
	e := &Env{stdin: emptyStdin(), stdout: io.Discard, stderr: &errb, now: time.Now}
	e.lanEnforcedAuto(w.store, want, ch)
	if w.store.Find(want, ch, time.Now()) != nil || !strings.Contains(errb.String(), "keeps no LAN credential for it") {
		t.Fatalf("credential kept: %q", errb.String())
	}
}

// LAN credentials the fleet refuses: asked for by the user, the refusal is
// said in words.
func TestLANControlEnforced(t *testing.T) {
	d := newDocAPI(t)
	d.devicesByName()
	d.json("POST /v1/cli/rescue/lan/credentials", 409, map[string]any{"msg": "enforced", "data": map[string]any{"error_code": "control_enforced"}})
	code, _, errs := runIn(t, "rescue", "lan", "issue", "--device", testDevice, "--app", "exec")
	if code != 1 || !strings.Contains(errs, "the fleet enforces customer-held control: its devices refuse LAN sessions") {
		t.Fatalf("code=%d err=%q", code, errs)
	}
}
