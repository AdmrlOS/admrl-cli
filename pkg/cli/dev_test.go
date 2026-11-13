package cli

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/qdynamicsco/admrl-cli/internal/devsync"
	"github.com/qdynamicsco/admrl-cli/internal/devsync/wire"
	"github.com/qdynamicsco/admrl-cli/internal/execproto"
)

// devEnv isolates the config, cache and socket directories of one test.
func devEnv(t *testing.T) {
	t.Helper()
	sockDir, err := os.MkdirTemp("", "dvc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(sockDir) })
	cache := t.TempDir()
	t.Setenv("ADMRL_CONFIG_DIR", t.TempDir())
	t.Setenv("XDG_RUNTIME_DIR", sockDir)
	t.Setenv("XDG_CACHE_HOME", cache)
	t.Setenv("HOME", cache)
	t.Setenv("LocalAppData", cache)
}

// fakeDaemon answers the daemon socket protocol for one device.
type fakeDaemon struct {
	t      *testing.T
	reqs   chan devsync.Request
	runOut string
	runRC  int
	fail   *devsync.Reply
}

func startFakeDaemon(t *testing.T, device string) *fakeDaemon {
	t.Helper()
	l, err := devsync.Listen(devsync.SocketPath(device))
	if err != nil {
		t.Skipf("unix sockets unavailable: %v", err)
	}
	t.Cleanup(func() { l.Close() })
	d := &fakeDaemon{t: t, reqs: make(chan devsync.Request, 8), runOut: "ran", runRC: 0}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go d.serve(c)
		}
	}()
	return d
}

func (d *fakeDaemon) serve(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	line, err := br.ReadBytes('\n')
	if err != nil {
		return
	}
	var req devsync.Request
	_ = json.Unmarshal(line, &req)
	d.reqs <- req
	enc := json.NewEncoder(c)
	if d.fail != nil {
		_ = enc.Encode(*d.fail)
		return
	}
	switch req.Op {
	case "status":
		_ = enc.Encode(devsync.Reply{Done: true, Status: &devsync.Status{Device: "fridge", Session: "dv_1", Connected: true, Synced: true, Daemon: true,
			Expires: time.Unix(2000000000, 0), Mounts: []devsync.MountStatus{{Local: "/src", Dest: "/opt", Files: 3}}}})
	case "sync":
		_ = enc.Encode(devsync.Reply{Event: &devsync.Event{Event: "applied", Mount: "/opt", Files: 2, Bytes: 10}})
		_ = enc.Encode(devsync.Reply{Done: true})
	case "end":
		_ = enc.Encode(devsync.Reply{Done: true, Event: &devsync.Event{Event: "ended", Reason: "user"}})
	case "watch":
		_ = enc.Encode(devsync.Reply{Event: &devsync.Event{Event: "applied", Files: 1}})
		_, _ = br.ReadByte() // until the client leaves
	case "run":
		_ = enc.Encode(devsync.Reply{Done: true})
		_ = execproto.Write(c, execproto.TypeStdout, []byte(d.runOut))
		ex, _ := json.Marshal(execproto.Exit{Code: d.runRC})
		_ = execproto.Write(c, execproto.TypeExit, ex)
	}
}

func TestMountSpecs(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "f")
	_ = os.WriteFile(file, nil, 0o600)
	for _, tc := range []struct {
		args []string
		ok   bool
	}{
		{[]string{dir + ":/opt/app"}, true},
		{[]string{dir + ":/opt/app/"}, true},
		{[]string{dir + ":/opt/a", dir + ":/opt/b"}, true},
		{[]string{dir + ":/opt/a", dir + ":/opt/a"}, false},
		{[]string{dir + ":opt"}, false},
		{[]string{dir + ":/"}, false},
		{[]string{dir}, false},
		{[]string{dir + ":"}, false},
		{[]string{file + ":/x"}, false},
		{[]string{filepath.Join(dir, "none") + ":/x"}, false},
		{nil, false},
	} {
		got, err := mountSpecs(tc.args)
		if (err == nil) != tc.ok {
			t.Errorf("%v: err=%v", tc.args, err)
		}
		if tc.ok && tc.args[0] == dir+":/opt/app/" && got[0].Dest != "/opt/app" {
			t.Errorf("trailing slash kept: %v", got)
		}
	}
	if runtime.GOOS == "windows" {
		if m, err := mountSpecs([]string{`C:\` + "x:/y"}); err == nil {
			t.Logf("windows drive parsed: %v", m)
		}
	}
}

func TestParseStartAndPolicy(t *testing.T) {
	dir := t.TempDir()
	e := &Env{stderr: &bytes.Buffer{}, stdout: &bytes.Buffer{}}
	for _, tc := range []struct {
		args   []string
		policy string
		err    bool
	}{
		{[]string{"fridge", dir + ":/opt"}, "on-change", false},
		{[]string{"fridge", dir + ":/opt", "--image", "reg/x:1"}, "never", false},
		{[]string{"fridge", dir + ":/opt", "--restart", "signal=hup"}, "signal:HUP", false},
		{[]string{"fridge", dir + ":/opt", "--restart", "never", "--image", "i"}, "never", false},
		{[]string{"fridge", dir + ":/opt", "--restart", "bogus"}, "", true},
		{[]string{"fridge"}, "", true},
		{[]string{"fridge", dir + ":/opt", "--relay", "--direct"}, "", true},
		{[]string{"fridge", dir + ":/opt", "--ttl", "xyz"}, "", true},
	} {
		f, err := e.parseStart("dev start", tc.args)
		if (err != nil) != tc.err {
			t.Errorf("%v: %v", tc.args, err)
			continue
		}
		if err == nil && f.restartPolicy() != tc.policy {
			t.Errorf("%v: policy %q want %q", tc.args, f.restartPolicy(), tc.policy)
		}
	}
	if capLife(0, 0) != 0 || capLife(0, 60) != 60 || capLife(30, 0) != 30 || capLife(30, 60) != 30 || capLife(90, 60) != 60 {
		t.Fatal("capLife")
	}
	if ceilSeconds(1500*time.Millisecond) != 2 || ceilSeconds(4*time.Hour) != 14400 || ceilSeconds(0) != 0 {
		t.Fatal("ceilSeconds")
	}
}

func TestDevExitAndDaemonFailure(t *testing.T) {
	if devExit(nil) != nil {
		t.Fatal("nil")
	}
	for _, tc := range []struct {
		err  error
		code int
	}{
		{&devsync.RemoteError{Code: wire.CodeBusy}, 3}, {&devsync.RemoteError{Code: wire.CodeExpired}, 4},
		{errors.New("x"), 1}, {&devsync.ReplyError{Msg: "m", Exit: 3}, 3},
	} {
		if got := exitCode(devExit(tc.err)); got != tc.code {
			t.Errorf("%v: exit %d want %d", tc.err, got, tc.code)
		}
	}
	dir := t.TempDir()
	if err := daemonFailure(dir); err == nil || !strings.Contains(err.Error(), "daemon.log") {
		t.Fatalf("no err file: %v", err)
	}
	_ = os.WriteFile(filepath.Join(dir, "daemon.err"), []byte("device refused (busy): held by dan\nexit=3"), 0o600)
	err := daemonFailure(dir)
	if exitCode(err) != 3 || !strings.Contains(err.Error(), "held by dan") || strings.Contains(err.Error(), "exit=") {
		t.Fatalf("%v (%d)", err, exitCode(err))
	}
	if !fatalEnd(&devsync.EndedError{Reason: "x"}) || !fatalEnd(&devsync.RemoteError{Code: "expired"}) || fatalEnd(errors.New("x")) || fatalEnd(nil) {
		t.Fatal("fatalEnd")
	}
}

func TestDevUsageErrors(t *testing.T) {
	devEnv(t)
	for _, args := range [][]string{
		{"dev", "bogus"}, {"dev", "start"}, {"dev", "start", "d"}, {"dev", "run"}, {"dev", "run", "a", "b"}, {"dev", "sync"},
		{"dev", "end", "d", "--apply", "--no-apply"}, {"dev", "watch"}, {"dev", "status", "a", "b"}, {"dev", "run", "d", "--signal", "!!", "--", "x"},
		{"dev", "run", "d", "--env", "novalue", "--", "x"}, {"cp"}, {"cp", "a"}, {"cp", "a", "nodest"}, {"cp", "a", "dev:vol/../x"},
	} {
		if code, msg := runWith(t, emptyStdin(), &bytes.Buffer{}, args...); code != 2 {
			t.Errorf("%v: exit %d (%s)", args, code, msg)
		}
	}
}

func TestDevNoSession(t *testing.T) {
	devEnv(t)
	for _, args := range [][]string{{"dev", "sync", "fridge"}, {"dev", "end", "fridge"}, {"dev", "run", "fridge", "--", "ls"}, {"dev", "watch", "fridge"}} {
		var out bytes.Buffer
		code, msg := runWith(t, emptyStdin(), &out, args...)
		if code == 0 || !strings.Contains(msg, "no developer session") {
			t.Errorf("%v: code %d msg %q", args, code, msg)
		}
	}
	var out bytes.Buffer
	if code, _ := runWith(t, emptyStdin(), &out, "dev", "status"); code != 0 {
		t.Fatal("status with no sessions")
	}
	if code, msg := runWith(t, emptyStdin(), &out, "dev", "status", "fridge"); code != 1 || !strings.Contains(msg, "no developer session") {
		t.Fatalf("status of unknown device: %d %s", code, msg)
	}
}

func TestDevStatusFromSessionFile(t *testing.T) {
	devEnv(t)
	dir, err := devsync.StateDir("fridge")
	if err != nil {
		t.Fatal(err)
	}
	sf := &devsync.SessionFile{Device: "fridge", Session: "dv_9", Mounts: []devsync.MountSpec{{Local: "/src", Dest: "/opt"}}}
	if err := sf.Save(dir); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	code, msg := runWith(t, emptyStdin(), &out, "dev", "status", "fridge", "--json")
	var st devsync.Status
	if code != 0 || json.Unmarshal(out.Bytes(), &st) != nil || st.Session != "dv_9" || st.Daemon || len(st.Mounts) != 1 {
		t.Fatalf("code %d out %q msg %q", code, out.String(), msg)
	}
	out.Reset()
	if code, msg := runWith(t, emptyStdin(), &out, "dev", "status"); code != 0 || !strings.Contains(msg, "dv_9") || !strings.Contains(msg, "no daemon") {
		t.Fatalf("list: %d %q", code, msg)
	}
}

func TestDevCommandsThroughDaemonSocket(t *testing.T) {
	devEnv(t)
	d := startFakeDaemon(t, "fridge")
	var out bytes.Buffer

	code, msg := runWith(t, emptyStdin(), &out, "dev", "status", "fridge", "--json")
	var st devsync.Status
	if code != 0 || json.Unmarshal(out.Bytes(), &st) != nil || !st.Daemon || st.Mounts[0].Files != 3 {
		t.Fatalf("status %d %q %q", code, out.String(), msg)
	}
	out.Reset()
	if code, msg = runWith(t, emptyStdin(), &out, "dev", "status", "fridge"); code != 0 || !strings.Contains(msg, "watching") || !strings.Contains(msg, "/src -> /opt (3 files)") {
		t.Fatalf("human status %d %q", code, msg)
	}
	out.Reset()
	if code, msg = runWith(t, emptyStdin(), &out, "dev", "sync", "fridge", "--json"); code != 0 || !strings.Contains(out.String(), `"event":"applied"`) {
		t.Fatalf("sync %d %q %q", code, out.String(), msg)
	}
	out.Reset()
	if code, msg = runWith(t, emptyStdin(), &out, "dev", "sync", "fridge"); code != 0 || !strings.Contains(msg, "synced 2 file(s), 10 byte(s)") {
		t.Fatalf("human sync %d %q", code, msg)
	}
	out.Reset()
	if code, msg = runWith(t, emptyStdin(), &out, "dev", "run", "fridge", "--json", "--restart", "--signal", "hup", "--cwd", "/opt", "--env", "A=b", "--", "go", "test"); code != 0 {
		t.Fatalf("run %d %q", code, msg)
	}
	if !strings.Contains(msg, "ran") || !strings.Contains(out.String(), `"event":"exit"`) {
		t.Fatalf("json run: stdout %q stderr %q", out.String(), msg)
	}
	var req devsync.Request
	for req.Op != "run" {
		req = <-d.reqs
	}
	if req.Run == nil || strings.Join(req.Run.Cmd, " ") != "go test" || !req.Run.Restart || req.Run.Cwd != "/opt" || req.Run.Env["A"] != "b" || req.Restart != "signal:HUP" || req.NoSync {
		t.Fatalf("run request %+v / %+v", req, req.Run)
	}
	out.Reset()
	d.runRC = 5
	if code, _ = runWith(t, emptyStdin(), &out, "dev", "run", "fridge", "--no-sync", "--", "false"); code != 5 || out.String() != "ran" {
		t.Fatalf("exit passthrough: %d %q", code, out.String())
	}
	out.Reset()
	if code, msg = runWith(t, emptyStdin(), &out, "dev", "end", "fridge", "--no-apply"); code != 0 || !strings.Contains(msg, "session ended (user)") {
		t.Fatalf("end %d %q", code, msg)
	}
	for req.Op != "end" {
		req = <-d.reqs
	}
	if req.ApplyParked {
		t.Fatal("--no-apply must not release the parked configuration")
	}
	out.Reset()
	d.fail = &devsync.Reply{Done: true, Err: "device refused (busy): held by dan", Exit: 3}
	if code, msg = runWith(t, emptyStdin(), &out, "dev", "sync", "fridge"); code != 3 || !strings.Contains(msg, "held by dan") {
		t.Fatalf("busy %d %q", code, msg)
	}
	if code, _ = runWith(t, emptyStdin(), &out, "dev", "run", "fridge", "--", "x"); code != 3 {
		t.Fatalf("run busy exit %d", code)
	}
	d.fail = &devsync.Reply{Done: true, Err: "expired", Exit: 4}
	if code, _ = runWith(t, emptyStdin(), &out, "dev", "run", "fridge", "--", "x"); code != 4 {
		t.Fatalf("run expired exit %d", code)
	}
	d.fail = &devsync.Reply{Done: true, Err: "device refused (transition): maintenance"}
	if code, _ = runWith(t, emptyStdin(), &out, "dev", "run", "fridge", "--", "x"); code != 125 {
		t.Fatalf("run machinery exit %d", code)
	}
}

func TestDevStartRefusesBadTreeAndRunningDaemon(t *testing.T) {
	devEnv(t)
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "NUL"), []byte("x"), 0o600)
	if runtime.GOOS != "windows" {
		var out bytes.Buffer
		if code, msg := runWith(t, emptyStdin(), &out, "dev", "start", "fridge", dir+":/opt"); code != 1 || !strings.Contains(msg, "reserved") {
			t.Fatalf("reserved name: %d %q", code, msg)
		}
	}
	startFakeDaemon(t, "fridge")
	good := t.TempDir()
	var out bytes.Buffer
	if code, msg := runWith(t, emptyStdin(), &out, "dev", "start", "fridge", good+":/opt"); code != 1 || !strings.Contains(msg, "already running") {
		t.Fatalf("running daemon: %d %q", code, msg)
	}
}

func TestCpDestination(t *testing.T) {
	for in, want := range map[string][]string{
		"fridge:data":            {"fridge", "data", ""},
		"fridge:data/etc/app":    {"fridge", "data", "/etc/app"},
		"3fa85f64-5717:vol.1/x/": {"3fa85f64-5717", "vol.1", "/x/"},
		`C:\Users\x`:             nil,
		"./local/file":           nil,
		"/abs/path:x":            nil,
		"noColon":                nil,
	} {
		m := cpDest.FindStringSubmatch(in)
		if want == nil {
			if m != nil {
				t.Errorf("%q parsed as destination %v", in, m)
			}
			continue
		}
		if m == nil || m[1] != want[0] || m[2] != want[1] || m[3] != want[2] {
			t.Errorf("%q -> %v want %v", in, m, want)
		}
	}
}

func TestCpRefusesBeforeConnecting(t *testing.T) {
	devEnv(t)
	dir := t.TempDir()
	var out bytes.Buffer
	if code, msg := runWith(t, emptyStdin(), &out, "cp", filepath.Join(dir, "missing"), "fridge:data"); code != 1 || msg == "" {
		t.Fatalf("missing source: %d %q", code, msg)
	}
	empty := filepath.Join(dir, "empty")
	_ = os.Mkdir(empty, 0o700)
	if code, msg := runWith(t, emptyStdin(), &out, "cp", empty, "fridge:data"); code != 1 || !strings.Contains(msg, "nothing to upload") {
		t.Fatalf("empty dir: %d %q", code, msg)
	}
	big := filepath.Join(dir, "big")
	_ = os.WriteFile(big, make([]byte, 100), 0o600)
	if code, msg := runWith(t, emptyStdin(), &out, "cp", "--max-file-size", "10", big, "fridge:data"); code != 1 || !strings.Contains(msg, "exceeds") {
		t.Fatalf("big file: %d %q", code, msg)
	}
}

func TestForgetIfExpired(t *testing.T) {
	devEnv(t)
	dir, err := devsync.StateDir("fridge")
	if err != nil {
		t.Fatal(err)
	}
	sf := &devsync.SessionFile{Device: "fridge", Session: "dv_stale", Mounts: []devsync.MountSpec{{Local: "/src", Dest: "/opt"}}}
	if err := sf.Save(dir); err != nil {
		t.Fatal(err)
	}
	other := errors.New("boom")
	if got := forgetIfExpired(dir, "fridge", other); got != other {
		t.Fatal("other errors pass through")
	}
	if _, err := devsync.LoadSession(dir); err != nil {
		t.Fatal("a non-expired error must keep the session file")
	}
	err = forgetIfExpired(dir, "fridge", &devsync.RemoteError{Code: wire.CodeExpired, Message: "gone"})
	if err == nil || devsync.ExitCode(err) != devsync.ExitExpired || !strings.Contains(err.Error(), "dev start fridge") {
		t.Fatalf("%v", err)
	}
	if _, err := devsync.LoadSession(dir); !os.IsNotExist(err) {
		t.Fatalf("session.json must be removed: %v", err)
	}
	if devExit(err).(*exitErr).code != 4 {
		t.Fatal("exit 4")
	}
}

func TestDevEndAndRunOnExpiredDaemonReply(t *testing.T) {
	devEnv(t)
	dir, _ := devsync.StateDir("fridge")
	_ = (&devsync.SessionFile{Device: "fridge", Session: "dv_x", Mounts: []devsync.MountSpec{{Local: "/src", Dest: "/opt"}}}).Save(dir)
	d := startFakeDaemon(t, "fridge")
	d.fail = &devsync.Reply{Done: true, Err: "device refused: expired", Exit: devsync.ExitExpired}
	var out bytes.Buffer
	if code, _ := runWith(t, emptyStdin(), &out, "dev", "end", "fridge"); code != 4 {
		t.Fatalf("end: exit %d", code)
	}
	if _, err := devsync.LoadSession(dir); !os.IsNotExist(err) {
		t.Fatal("dev end must forget an expired session")
	}
	if code, _ := runWith(t, emptyStdin(), &out, "dev", "run", "fridge", "--", "ls"); code != 4 {
		t.Fatalf("run: exit %d", code)
	}
	d.fail = &devsync.Reply{Done: true, Err: "the device could not apply 1 change(s)", Exit: 125}
	if code, msg := runWith(t, emptyStdin(), &out, "dev", "run", "fridge", "--", "ls"); code != 125 || !strings.Contains(msg, "could not apply") {
		t.Fatalf("run with apply errors: exit %d %q", code, msg)
	}
	d.fail = &devsync.Reply{Done: true, Err: "the device could not apply 1 change(s)", Exit: 1}
	if code, _ := runWith(t, emptyStdin(), &out, "dev", "sync", "fridge"); code != 1 {
		t.Fatalf("sync with apply errors: exit %d", code)
	}
}

func TestStartFlagsKeepAndUsage(t *testing.T) {
	devEnv(t)
	e := &Env{stderr: &bytes.Buffer{}, stdout: &bytes.Buffer{}}
	f, err := e.parseStart("dev start", []string{"--keep", "fridge", t.TempDir() + ":/opt"})
	if err != nil || !f.keep {
		t.Fatalf("%v %+v", err, f)
	}
	_, help, _ := cli(t, "dev", "start", "--help")
	for _, want := range []string{"--keep", "NFC", "Hangul", "Empty directories", "125"} {
		if !strings.Contains(help, want) {
			t.Errorf("dev start help lacks %q", want)
		}
	}
}
