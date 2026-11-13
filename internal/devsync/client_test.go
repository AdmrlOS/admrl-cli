package devsync

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/qdynamicsco/admrl-cli/internal/devsync/wire"
	"github.com/qdynamicsco/admrl-cli/internal/execclient"
	"github.com/qdynamicsco/admrl-cli/internal/execproto"
)

const mnt = "/opt/app"

func testCtx(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func newClient(t *testing.T, d *fakeDevice, hello wire.Hello) *Client {
	if hello.Mode == "" {
		hello.Mode = wire.ModeDev
	}
	if hello.Mounts == nil {
		hello.Mounts = []wire.HelloMount{{Dest: mnt}}
	}
	c := NewClient(Config{Dial: d.dial, Hello: hello})
	t.Cleanup(c.Close)
	return c
}

func tree(t *testing.T, files map[string]string) (*Tree, string) {
	root := t.TempDir()
	for p, c := range files {
		write(t, root, p, c)
	}
	tr, err := BuildTree(root, "", WalkOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return tr, root
}

func TestHelloReadyAndSync(t *testing.T) {
	d := newFakeDevice(t)
	c := newClient(t, d, wire.Hello{UserHint: "dan", TTLSeconds: 60, Restart: wire.RestartOnChange})
	rd, err := c.Connect(testCtx(t))
	if err != nil || rd.DeviceID != "dev1" || len(d.hello) != 1 || d.hello[0].UserHint != "dan" || d.hello[0].Restart != "on-change" {
		t.Fatalf("connect %+v %v %+v", rd, err, d.hello)
	}
	tr, root := tree(t, map[string]string{"a.txt": "alpha", "dir/b.txt": "bravo", "empty": ""})
	res, err := c.Sync(testCtx(t), mnt, tr, "")
	if err != nil {
		t.Fatal(err)
	}
	if res.Needed != 2 || res.Files != 3 || len(d.store) != 2 || len(d.applies) != 1 || len(d.applies[0].Ops) != 3 {
		t.Fatalf("first sync %+v applies=%d store=%d", res, len(d.applies), len(d.store))
	}
	for _, o := range d.applies[0].Ops {
		if o.Op != wire.OpPut || (o.Path == "empty" && o.Hash != wire.EmptyFileSHA256) {
			t.Fatalf("op %+v", o)
		}
	}
	// Same tree again on the same link: nothing on the wire.
	n := d.needCount
	if res, err = c.Sync(testCtx(t), mnt, tr, ""); err != nil || !res.Skipped || d.needCount != n {
		t.Fatalf("second sync %+v %v", res, err)
	}
	// Edit one file, delete a dir, add a file: delta of 1 put + 1 recursive delete + 1 put.
	write(t, root, "a.txt", "ALPHA")
	if err := os.RemoveAll(root + "/dir"); err != nil {
		t.Fatal(err)
	}
	write(t, root, "new.txt", "new")
	tr2, err := BuildTree(root, "", WalkOptions{})
	if err != nil {
		t.Fatal(err)
	}
	res, err = c.Sync(testCtx(t), mnt, tr2, wire.RestartSignal("hup"))
	if err != nil {
		t.Fatal(err)
	}
	ap := d.applies[len(d.applies)-1]
	got := map[string]wire.Op{}
	for _, o := range ap.Ops {
		got[o.Op+" "+o.Path] = o
	}
	if len(ap.Ops) != 3 || !got["delete dir"].Recursive || got["put a.txt"].Hash == "" || got["put new.txt"].Hash == "" || ap.Restart != "signal:HUP" {
		t.Fatalf("delta %+v", ap)
	}
	if ap.Ops[0].Op != wire.OpDelete {
		t.Fatal("deletes must come first")
	}
	// Only the changed blobs travelled.
	if res.Needed != 2 {
		t.Fatalf("need %d", res.Needed)
	}
}

func TestSyncResponses(t *testing.T) {
	appliedErr := &wire.Applied{Errors: []wire.OpError{{Path: "a.txt", Code: wire.CodeSymlinkEscape, Msg: "x"}}}
	for _, tc := range []struct {
		name      string
		need      func(string, []string) ([]string, *wire.Error)
		apply     func(wire.Apply, int) (*wire.Applied, *wire.Error)
		wantErr   string
		wantExit  int
		wantErrs  int
		wantTries int // MANIFEST count
	}{
		{name: "plain", wantTries: 1},
		{name: "nothing needed", need: func(string, []string) ([]string, *wire.Error) { return nil, nil }, wantErr: "missing_blob", wantExit: 1, wantTries: 2},
		{name: "applied with errors", apply: func(a wire.Apply, n int) (*wire.Applied, *wire.Error) {
			x := *appliedErr
			x.Mount, x.Batch = a.Mount, a.Batch
			return &x, nil
		}, wantErrs: 1, wantTries: 1},
		{name: "enospc", apply: func(wire.Apply, int) (*wire.Applied, *wire.Error) {
			return nil, &wire.Error{Code: wire.CodeENOSPC, Message: "disk full"}
		}, wantErr: "enospc", wantExit: 1, wantTries: 1},
		{name: "denied at need", need: func(string, []string) ([]string, *wire.Error) {
			return nil, &wire.Error{Code: wire.CodeDenied}
		}, wantErr: "denied", wantExit: 1, wantTries: 1},
		{name: "expired", need: func(string, []string) ([]string, *wire.Error) {
			return nil, &wire.Error{Code: wire.CodeExpired}
		}, wantErr: "expired", wantExit: ExitExpired, wantTries: 1},
		{name: "missing blob once then ok", apply: func(a wire.Apply, n int) (*wire.Applied, *wire.Error) {
			if n == 1 {
				return nil, &wire.Error{Code: wire.CodeMissingBlob}
			}
			return &wire.Applied{Mount: a.Mount, Batch: a.Batch, Files: 1}, nil
		}, wantTries: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := newFakeDevice(t)
			d.needReply, d.applyReply = tc.need, tc.apply
			c := newClient(t, d, wire.Hello{})
			if _, err := c.Connect(testCtx(t)); err != nil {
				t.Fatal(err)
			}
			tr, _ := tree(t, map[string]string{"a.txt": "alpha"})
			res, err := c.Sync(testCtx(t), mnt, tr, "")
			if tc.wantErr != "" {
				var re *RemoteError
				if !errors.As(err, &re) || re.Code != tc.wantErr || ExitCode(err) != tc.wantExit {
					t.Fatalf("err %v exit %d", err, ExitCode(err))
				}
				return
			}
			if err != nil || len(res.Errors) != tc.wantErrs || len(d.manifests) != tc.wantTries {
				t.Fatalf("res %+v err %v manifests=%d want %d", res, err, len(d.manifests), tc.wantTries)
			}
		})
	}
}

func TestPartialApplyDoesNotAdvanceBaseline(t *testing.T) {
	d := newFakeDevice(t)
	fail := true
	d.applyReply = func(a wire.Apply, n int) (*wire.Applied, *wire.Error) {
		if fail {
			return &wire.Applied{Mount: a.Mount, Batch: a.Batch, Errors: []wire.OpError{{Path: "a.txt", Code: wire.CodeENOSPC}}}, nil
		}
		return nil, nil
	}
	var persisted int
	c := NewClient(Config{Dial: d.dial, Hello: wire.Hello{Mode: wire.ModeDev, Mounts: []wire.HelloMount{{Dest: mnt}}},
		OnApplied: func(string, string, []wire.Entry) { persisted++ }})
	defer c.Close()
	if _, err := c.Connect(testCtx(t)); err != nil {
		t.Fatal(err)
	}
	tr, _ := tree(t, map[string]string{"a.txt": "alpha"})
	if res, _ := c.Sync(testCtx(t), mnt, tr, ""); len(res.Errors) != 1 || persisted != 0 {
		t.Fatal("errors must be reported and the baseline kept")
	}
	fail = false
	if res, err := c.Sync(testCtx(t), mnt, tr, ""); err != nil || res.Skipped || persisted != 1 {
		t.Fatalf("retry must apply again: %+v %v", res, err)
	}
}

func TestHelloRefusals(t *testing.T) {
	for _, tc := range []struct {
		code string
		exit int
	}{
		{wire.CodeBusy, ExitBusy}, {wire.CodeExpired, ExitExpired}, {wire.CodeInvalidMount, 1}, {wire.CodeVolumeConflict, 1}, {wire.CodeTransition, 1}, {wire.CodeDenied, 1},
	} {
		d := newFakeDevice(t)
		d.ready = func(wire.Hello) (wire.Ready, *wire.Error) {
			return wire.Ready{}, &wire.Error{Code: tc.code, Message: "holder dan"}
		}
		c := newClient(t, d, wire.Hello{})
		_, err := c.Connect(testCtx(t))
		var re *RemoteError
		if !errors.As(err, &re) || re.Code != tc.code || ExitCode(err) != tc.exit || !strings.Contains(err.Error(), "holder dan") {
			t.Errorf("%s: %v exit=%d", tc.code, err, ExitCode(err))
		}
	}
	d := newFakeDevice(t)
	d.dialErr = errors.New("no route")
	if _, err := newClient(t, d, wire.Hello{}).Connect(testCtx(t)); err == nil || ExitCode(err) != 1 {
		t.Fatal("dial error")
	}
	if ExitCode(&EndedError{Reason: "expired"}) != ExitExpired || ExitCode(&EndedError{Reason: "user"}) != 1 {
		t.Fatal("ended exit")
	}
	if (&RemoteError{Code: "x"}).Error() == "" || (&EndedError{Reason: "r"}).Error() == "" {
		t.Fatal("messages")
	}
}

func TestReconnectResendsManifest(t *testing.T) {
	d := newFakeDevice(t)
	c := newClient(t, d, wire.Hello{})
	if _, err := c.Connect(testCtx(t)); err != nil {
		t.Fatal(err)
	}
	tr, _ := tree(t, map[string]string{"a.txt": "alpha", "b.txt": "bravo"})
	if _, err := c.Sync(testCtx(t), mnt, tr, ""); err != nil {
		t.Fatal(err)
	}
	if c.Session() != "dv_fake" {
		t.Fatal("session id from READY")
	}
	lost := c.Lost()
	d.conns[0].Close() // link loss
	select {
	case <-lost:
	case <-time.After(5 * time.Second):
		t.Fatal("loss not noticed")
	}
	if _, err := c.Sync(testCtx(t), mnt, tr, ""); err == nil {
		t.Fatal("sync on a dead link must fail")
	}
	rd, err := c.Connect(testCtx(t))
	if err != nil || len(rd.Manifests) != 1 {
		t.Fatalf("reconnect %+v %v", rd, err)
	}
	napplies := len(d.applies)
	res, err := c.Sync(testCtx(t), mnt, tr, "")
	if err != nil || len(d.manifests) != 2 || !res.Skipped || len(d.applies) != napplies {
		t.Fatalf("manifest must be resent, apply skipped: %+v %v manifests=%d", res, err, len(d.manifests))
	}
	if len(d.hello) != 2 || d.hello[1].Session != "dv_fake" {
		t.Fatalf("HELLO on every connection, carrying the session id: %+v", d.hello)
	}
}

func TestUnknownBaselineUploadsWithoutDeletes(t *testing.T) {
	d := newFakeDevice(t)
	d.applied[mnt] = []wire.Entry{{Path: "stale.txt", Kind: wire.KindFile, SHA256: "zz"}}
	c := newClient(t, d, wire.Hello{})
	if _, err := c.Connect(testCtx(t)); err != nil {
		t.Fatal(err)
	}
	tr, _ := tree(t, map[string]string{"a.txt": "alpha"})
	if _, err := c.Sync(testCtx(t), mnt, tr, ""); err != nil {
		t.Fatal(err)
	}
	if ops := d.applies[0].Ops; len(ops) != 1 || ops[0].Op != wire.OpPut {
		t.Fatalf("ops %+v", ops)
	}
	// With the persisted baseline the stale file is deleted.
	d2 := newFakeDevice(t)
	stale := []wire.Entry{{Path: "stale.txt", Kind: wire.KindFile, SHA256: "zz"}}
	d2.applied[mnt] = stale
	c2 := NewClient(Config{Dial: d2.dial, Hello: wire.Hello{Mounts: []wire.HelloMount{{Dest: mnt}}},
		Baseline: func(m, h string) ([]wire.Entry, bool) {
			return stale, m == mnt && h == wire.ManifestHash(stale)
		}})
	defer c2.Close()
	if _, err := c2.Connect(testCtx(t)); err != nil {
		t.Fatal(err)
	}
	if _, err := c2.Sync(testCtx(t), mnt, tr, ""); err != nil {
		t.Fatal(err)
	}
	if ops := d2.applies[0].Ops; len(ops) != 2 || ops[0].Op != wire.OpDelete || ops[0].Path != "stale.txt" {
		t.Fatalf("ops %+v", ops)
	}
}

func TestLargeManifestAndBatches(t *testing.T) {
	d := newFakeDevice(t)
	c := newClient(t, d, wire.Hello{})
	if _, err := c.Connect(testCtx(t)); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	long := strings.Repeat("d", 200)
	for i := 0; i < 1200; i++ {
		files[fmt.Sprintf("%s/%s/f%04d", long, long[:100], i)] = "x"
	}
	tr, _ := tree(t, files)
	res, err := c.Sync(testCtx(t), mnt, tr, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(d.manifests) != 1 || len(d.manifests[0].Entries) != 1200 {
		t.Fatalf("assembled manifest has %d entries", len(d.manifests[0].Entries))
	}
	if len(d.applies) < 2 || res.Files != 1200 {
		t.Fatalf("expected the ops split over several APPLY frames, got %d (files %d)", len(d.applies), res.Files)
	}
	if parts := splitManifest(nil); len(parts) != 1 || len(parts[0]) != 0 {
		t.Fatal("an empty tree is still a manifest")
	}
}

func TestBlobLargerThanPiece(t *testing.T) {
	d := newFakeDevice(t)
	c := newClient(t, d, wire.Hello{})
	if _, err := c.Connect(testCtx(t)); err != nil {
		t.Fatal(err)
	}
	big := string(bytes.Repeat([]byte("0123456789abcdef"), wire.BlobPiece/16*3)) // exactly 3 pieces
	tr, _ := tree(t, map[string]string{"big": big, "big2": big + "tail"})
	if _, err := c.Sync(testCtx(t), mnt, tr, ""); err != nil {
		t.Fatal(err)
	}
	for _, e := range tr.Entries {
		if string(d.store[e.SHA256]) != map[string]string{"big": big, "big2": big + "tail"}[e.Path] {
			t.Fatalf("%s stored wrongly", e.Path)
		}
	}
}

func TestFileChangedWhileSyncing(t *testing.T) {
	d := newFakeDevice(t)
	c := newClient(t, d, wire.Hello{})
	if _, err := c.Connect(testCtx(t)); err != nil {
		t.Fatal(err)
	}
	tr, root := tree(t, map[string]string{"a.txt": "alpha"})
	write(t, root, "a.txt", "ALPHA") // same size, different content
	_, err := c.Sync(testCtx(t), mnt, tr, "")
	if !errors.Is(err, ErrChanged) {
		t.Fatalf("got %v", err)
	}
	if err := os.Remove(root + "/a.txt"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Sync(testCtx(t), mnt, tr, ""); !errors.Is(err, ErrChanged) {
		t.Fatalf("vanished file: %v", err)
	}
}

func TestRenewAndEnd(t *testing.T) {
	d := newFakeDevice(t)
	var evs []Event
	var mu sync.Mutex
	c := NewClient(Config{Dial: d.dial, Hello: wire.Hello{Mode: wire.ModeDev}, Events: func(e Event) { mu.Lock(); evs = append(evs, e); mu.Unlock() }})
	if _, err := c.Renew(testCtx(t)); !errors.Is(err, ErrLost) {
		t.Fatal("renew before connect")
	}
	if _, err := c.End(testCtx(t), false); !errors.Is(err, ErrLost) {
		t.Fatal("end before connect")
	}
	if c.Lost() != nil {
		t.Fatal("Lost before connect")
	}
	if _, err := c.Connect(testCtx(t)); err != nil {
		t.Fatal(err)
	}
	exp, err := c.Renew(testCtx(t))
	if err != nil || exp.Unix() != 2000003600 || d.renews != 1 {
		t.Fatalf("renew %v %v", exp, err)
	}
	reason, err := c.End(testCtx(t), true)
	if err != nil || reason != "user" || len(d.ended) != 1 || !d.ended[0].ApplyParked {
		t.Fatalf("end %q %v %+v", reason, err, d.ended)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(evs) < 2 || evs[0].Event != "ready" || evs[1].Event != "renewed" {
		t.Fatalf("events %+v", evs)
	}
}

func TestRunExitMapping(t *testing.T) {
	for _, tc := range []struct {
		name    string
		handler func(wire.Run, func(byte, any))
		code    int
		out     string
		errCode string
	}{
		{name: "exit 0 with started", code: 0, out: "hello",
			handler: func(r wire.Run, f func(byte, any)) {
				f(execproto.TypeStarted, execproto.Started{V: 1})
				f(execproto.TypeStdout, []byte("hello"))
				f(execproto.TypeExit, execproto.Exit{})
			}},
		{name: "exit 3 no started frame", code: 3, out: "x",
			handler: func(r wire.Run, f func(byte, any)) {
				f(execproto.TypeStdout, []byte("x"))
				f(execproto.TypeExit, execproto.Exit{Code: 3})
			}},
		{name: "signal 9", code: 137,
			handler: func(r wire.Run, f func(byte, any)) { f(execproto.TypeExit, execproto.Exit{Signal: 9}) }},
		{name: "no shell", code: execclient.CodeNoShell, errCode: execproto.CodeNoShell,
			handler: func(r wire.Run, f func(byte, any)) {
				f(execproto.TypeError, execproto.Error{Code: execproto.CodeNoShell})
			}},
		{name: "transition", code: execclient.CodeFailure, errCode: "transition",
			handler: func(r wire.Run, f func(byte, any)) {
				f(execproto.TypeStarted, execproto.Started{V: 1})
				f(execproto.TypeError, execproto.Error{Code: "transition"})
			}},
		{name: "denied", code: execclient.CodeFailure, errCode: "denied",
			handler: func(r wire.Run, f func(byte, any)) {
				f(execproto.TypeError, execproto.Error{Code: "denied"})
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := newFakeDevice(t)
			d.runHandler = func(r wire.Run, s io.ReadWriteCloser) {
				defer s.Close()
				tc.handler(r, func(typ byte, v any) { execFrame(s, typ, v) })
			}
			c := newClient(t, d, wire.Hello{})
			if _, err := c.Connect(testCtx(t)); err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			res, err := c.Run(testCtx(t), wire.Run{Cmd: []string{"go", "test"}, Cwd: "/opt/app", Env: map[string]string{"A": "b"}, Restart: true},
				execclient.Params{Stdout: &out, Stderr: &out})
			if got := execclient.ExitCode(res, err); got != tc.code {
				t.Fatalf("exit %d (err %v) want %d", got, err, tc.code)
			}
			var re *execclient.RemoteError
			if tc.errCode != "" && (!errors.As(err, &re) || re.Code() != tc.errCode) {
				t.Fatalf("err %v", err)
			}
			if out.String() != tc.out {
				t.Fatalf("out %q", out.String())
			}
			r := d.runs[0]
			if r.Cwd != "/opt/app" || r.Env["A"] != "b" || !r.Restart || len(r.Cmd) != 2 {
				t.Fatalf("RUN payload %+v", r)
			}
		})
	}
}

func TestRunWithoutConnection(t *testing.T) {
	c := NewClient(Config{})
	if _, err := c.Run(context.Background(), wire.Run{}, execclient.Params{}); !errors.Is(err, ErrLost) {
		t.Fatal(err)
	}
	if _, err := c.Sync(context.Background(), mnt, &Tree{}, ""); !errors.Is(err, ErrLost) {
		t.Fatal(err)
	}
}

func TestBackoff(t *testing.T) {
	want := []time.Duration{1, 2, 4, 8, 16, 30, 30, 30}
	for i, w := range want {
		if got := Backoff(i); got != w*time.Second {
			t.Errorf("Backoff(%d)=%v", i, got)
		}
	}
}

func TestDiff(t *testing.T) {
	f := func(p, h string) wire.Entry { return wire.Entry{Path: p, Kind: wire.KindFile, SHA256: h, Size: 1} }
	l := func(p, tg string) wire.Entry { return wire.Entry{Path: p, Kind: wire.KindSymlink, Target: tg} }
	for _, tc := range []struct {
		name     string
		old, cur []wire.Entry
		want     []string
	}{
		{"same", []wire.Entry{f("a", "1")}, []wire.Entry{f("a", "1")}, nil},
		{"new file", nil, []wire.Entry{f("a", "1")}, []string{"put a"}},
		{"modified", []wire.Entry{f("a", "1")}, []wire.Entry{f("a", "2")}, []string{"put a"}},
		{"deleted file", []wire.Entry{f("a", "1"), f("b", "2")}, []wire.Entry{f("b", "2")}, []string{"delete a"}},
		{"dir rename", []wire.Entry{f("d/x", "1"), f("d/y/z", "2")}, []wire.Entry{f("e/x", "1"), f("e/y/z", "2")},
			[]string{"delete d/", "put e/x", "put e/y/z"}},
		{"partial dir delete", []wire.Entry{f("d/x", "1"), f("d/y/z", "2")}, []wire.Entry{f("d/x", "1")}, []string{"delete d/y/"}},
		{"file becomes dir", []wire.Entry{f("a", "1")}, []wire.Entry{f("a/b", "1")}, []string{"delete a", "put a/b"}},
		{"dir becomes file", []wire.Entry{f("a/b", "1")}, []wire.Entry{f("a", "1")}, []string{"delete a/", "put a"}},
		{"symlink", []wire.Entry{l("s", "a")}, []wire.Entry{l("s", "b")}, []string{"symlink s"}},
	} {
		var got []string
		for _, o := range Diff(tc.old, tc.cur) {
			s := o.Op + " " + o.Path
			if o.Recursive {
				s += "/"
			}
			got = append(got, s)
		}
		if strings.Join(got, ";") != strings.Join(tc.want, ";") {
			t.Errorf("%s: got %v want %v", tc.name, got, tc.want)
		}
	}
}
