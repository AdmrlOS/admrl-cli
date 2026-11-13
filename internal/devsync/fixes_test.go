package devsync

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/qdynamicsco/admrl-cli/internal/devsync/wire"
)

// --- C1: multi-frame NEED (H1) ---

func TestSyncCollectsNeedUntilLast(t *testing.T) {
	d := newFakeDevice(t)
	d.needChunk = 900
	c := newClient(t, d, wire.Hello{})
	if _, err := c.Connect(testCtx(t)); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for i := 0; i < 2500; i++ {
		files[fmt.Sprintf("d%02d/f%04d.txt", i%50, i)] = fmt.Sprintf("distinct content %d", i)
	}
	tr, _ := tree(t, files)
	res, err := c.Sync(testCtx(t), mnt, tr, "")
	if err != nil {
		t.Fatal(err)
	}
	if res.Needed != 2500 || d.needFrames.Load() != 3 {
		t.Fatalf("needed %d in %d NEED frames, want 2500 in 3", res.Needed, d.needFrames.Load())
	}
	d.mu.Lock()
	stored := len(d.store)
	d.mu.Unlock()
	if stored != 2500 || res.Files != 2500 {
		t.Fatalf("stored %d blobs, applied %d files", stored, res.Files)
	}
}

func TestSyncEmptyLastNeed(t *testing.T) {
	d := newFakeDevice(t)
	c := newClient(t, d, wire.Hello{})
	if _, err := c.Connect(testCtx(t)); err != nil {
		t.Fatal(err)
	}
	tr, _ := tree(t, map[string]string{"a": "x"})
	d.store[tr.Entries[0].SHA256] = []byte("x") // already held: a single empty NEED with Last
	res, err := c.Sync(testCtx(t), mnt, tr, "")
	if err != nil || res.Needed != 0 {
		t.Fatalf("%+v %v", res, err)
	}
}

// --- M1: asynchronous ERROR while sending ---

func TestBlobAbortsOnDeviceErrorAndLinkIsRebuilt(t *testing.T) {
	d := newFakeDevice(t)
	d.blobErrors = true
	c := newClient(t, d, wire.Hello{})
	if _, err := c.Connect(testCtx(t)); err != nil {
		t.Fatal(err)
	}
	big := strings.Repeat("0123456789abcdef", 3<<16) // ~3 MB: about 51 pieces
	tr, _ := tree(t, map[string]string{"big.bin": big})
	_, err := c.Sync(testCtx(t), mnt, tr, "")
	var re *RemoteError
	if !errors.As(err, &re) || re.Code != wire.CodeENOSPC {
		t.Fatalf("want the device's ERROR, got %v", err)
	}
	d.mu.Lock()
	got := d.pieces
	d.mu.Unlock()
	if got >= 50 {
		t.Fatalf("sender did not stop: %d pieces went out", got)
	}
	select {
	case <-c.Lost():
	case <-time.After(5 * time.Second):
		t.Fatal("the link must be closed after a mid-sync ERROR")
	}
	// Reconnect: clean framing, nothing stale left to misread.
	d.mu.Lock()
	d.blobErrors = false
	d.mu.Unlock()
	if _, err := c.Connect(testCtx(t)); err != nil {
		t.Fatal(err)
	}
	if res, err := c.Sync(testCtx(t), mnt, tr, ""); err != nil || res.Files != 1 {
		t.Fatalf("after reconnect: %+v %v", res, err)
	}
}

func TestProtocolErrorClosesLink(t *testing.T) {
	d := newFakeDevice(t)
	d.needReply = func(string, []string) ([]string, *wire.Error) { return []string{strings.Repeat("ab", 32)}, nil }
	c := newClient(t, d, wire.Hello{})
	if _, err := c.Connect(testCtx(t)); err != nil {
		t.Fatal(err)
	}
	tr, _ := tree(t, map[string]string{"a": "x"})
	if _, err := c.Sync(testCtx(t), mnt, tr, ""); err == nil || !strings.Contains(err.Error(), "protocol error") {
		t.Fatalf("want a protocol error, got %v", err)
	}
	if c.Connected() {
		t.Fatal("link must be closed after a protocol error")
	}
}

// --- L1: control deadlines ---

func TestControlDeadlines(t *testing.T) {
	d := newFakeDevice(t)
	c := NewClient(Config{Dial: d.dial, Hello: wire.Hello{Mode: wire.ModeDev, Mounts: []wire.HelloMount{{Dest: mnt}}},
		ControlTimeout: 150 * time.Millisecond, ApplyTimeout: 300 * time.Millisecond})
	t.Cleanup(c.Close)
	if _, err := c.Connect(testCtx(t)); err != nil {
		t.Fatal(err)
	}
	d.mu.Lock()
	d.renewHang = true
	d.mu.Unlock()
	start := time.Now()
	if _, err := c.Renew(testCtx(t)); !errors.Is(err, ErrLost) || time.Since(start) > 3*time.Second {
		t.Fatalf("renew must give up with ErrLost, got %v after %s", err, time.Since(start))
	}
	if c.Connected() {
		t.Fatal("a timed-out control exchange must close the link")
	}
	if _, err := c.Connect(testCtx(t)); err != nil {
		t.Fatal(err)
	}
	d.mu.Lock()
	d.applyHang = true
	d.mu.Unlock()
	tr, _ := tree(t, map[string]string{"a": "x"})
	if _, err := c.Sync(testCtx(t), mnt, tr, ""); !errors.Is(err, ErrLost) {
		t.Fatalf("APPLIED wait must time out, got %v", err)
	}
}

func TestRenewEveryFollowsTTL(t *testing.T) {
	for _, tc := range []struct {
		ttl  int
		want time.Duration
	}{{0, 60 * time.Second}, {90, 30 * time.Second}, {600, 60 * time.Second}, {30, 10 * time.Second}} {
		e := NewEngine(EngineConfig{Dir: t.TempDir(), Hello: wire.Hello{TTLSeconds: tc.ttl}})
		if e.cfg.RenewEvery != tc.want {
			t.Errorf("ttl %d: renew every %s, want %s", tc.ttl, e.cfg.RenewEvery, tc.want)
		}
	}
}

// --- L2: open through the root, compare size and mtime ---

func TestSendBlobChecksIndexedFileOnHandle(t *testing.T) {
	d := newFakeDevice(t)
	c := newClient(t, d, wire.Hello{})
	if _, err := c.Connect(testCtx(t)); err != nil {
		t.Fatal(err)
	}
	tr, root := tree(t, map[string]string{"a.txt": "alpha"})
	write(t, root, "a.txt", "alpha but longer now") // size differs from the index
	_, err := c.Sync(testCtx(t), mnt, tr, "")
	if !errors.Is(err, ErrChanged) {
		t.Fatalf("want ErrChanged, got %v", err)
	}
	if !c.Connected() {
		t.Fatal("nothing was streamed: the link must stay usable")
	}
	d.mu.Lock()
	n := d.pieces
	d.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d pieces sent for a file that no longer matches", n)
	}
}

func TestSendBlobRefusesSymlinkEscapingTheRoot(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges")
	}
	d := newFakeDevice(t)
	c := newClient(t, d, wire.Hello{})
	if _, err := c.Connect(testCtx(t)); err != nil {
		t.Fatal(err)
	}
	tr, root := tree(t, map[string]string{"a.txt": "alpha"})
	outside := write(t, t.TempDir(), "secret", "alpha")
	if err := os.Remove(filepath.Join(root, "a.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "a.txt")); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Sync(testCtx(t), mnt, tr, ""); !errors.Is(err, ErrChanged) {
		t.Fatalf("a file swapped for a link out of the root must not be read: %v", err)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.store) != 0 {
		t.Fatal("content from outside the root was uploaded")
	}
}

func TestChangedDuringStreamDropsLinkAndEngineRecovers(t *testing.T) {
	d := newFakeDevice(t)
	root := t.TempDir()
	write(t, root, "a.txt", "alpha")
	e := NewEngine(EngineConfig{Dir: t.TempDir(), Mounts: []MountSpec{{Local: root, Dest: mnt}}, Dial: d.dial, Hello: wire.Hello{Mode: wire.ModeDev}})
	t.Cleanup(e.Client.Close)
	ctx := testCtx(t)
	if _, err := e.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	tr, err := e.scan(e.cfg.Mounts[0])
	if err != nil {
		t.Fatal(err)
	}
	bad := *tr
	bad.Entries = append([]wire.Entry(nil), tr.Entries...)
	bad.Entries[0].SHA256 = strings.Repeat("0", 64) // the content no longer matches what was indexed
	bad.Hash = wire.ManifestHash(bad.Entries)
	if _, err := e.Client.Sync(ctx, mnt, &bad, ""); !errors.Is(err, ErrChanged) {
		t.Fatalf("want ErrChanged, got %v", err)
	}
	if e.Client.Connected() {
		t.Fatal("the device was sent a bad object: the link must be rebuilt")
	}
	// SyncAll rescans and reconnects on its own.
	if _, err := e.SyncAll(ctx, ""); err != nil {
		t.Fatal(err)
	}
}

// --- M2: per-op errors are a failure ---

func TestApplyErrorsFailSyncAll(t *testing.T) {
	d := newFakeDevice(t)
	fail := true
	d.applyReply = func(a wire.Apply, n int) (*wire.Applied, *wire.Error) {
		if fail {
			return &wire.Applied{Mount: a.Mount, Batch: a.Batch, Errors: []wire.OpError{{Path: "a.txt", Code: wire.CodeENOSPC, Msg: "full"}}}, nil
		}
		return nil, nil
	}
	root := t.TempDir()
	write(t, root, "a.txt", "alpha")
	e := NewEngine(EngineConfig{Dir: t.TempDir(), Mounts: []MountSpec{{Local: root, Dest: mnt}}, Dial: d.dial, Hello: wire.Hello{Mode: wire.ModeDev}})
	t.Cleanup(e.Client.Close)
	ctx := testCtx(t)
	if _, err := e.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	_, err := e.SyncAll(ctx, "")
	var ae *ApplyError
	if !errors.As(err, &ae) || !strings.Contains(err.Error(), "/opt/app/a.txt: enospc full") {
		t.Fatalf("want an ApplyError naming the path, got %v", err)
	}
	if RunExitCode(err) != ExitRunMachinery || ExitCode(err) != 1 {
		t.Fatalf("exit codes: run %d other %d", RunExitCode(err), ExitCode(err))
	}
	st := e.Status("x")
	if st.Synced || st.Error == "" {
		t.Fatalf("a failed apply must not count as synced: %+v", st)
	}
	if e.changed() == nil {
		t.Fatal("last must not advance: the tree still differs from what was synced")
	}
	fail = false
	if _, err := e.SyncAll(ctx, ""); err != nil {
		t.Fatal(err)
	}
	if e.changed() != nil || !e.Status("x").Synced {
		t.Fatal("a clean retry must record the sync")
	}
}

func TestWatchBacksOffAndReportsRepeatedErrorOnce(t *testing.T) {
	d := newFakeDevice(t)
	d.applyReply = func(a wire.Apply, n int) (*wire.Applied, *wire.Error) {
		return &wire.Applied{Mount: a.Mount, Batch: a.Batch, Errors: []wire.OpError{{Path: "a.txt", Code: wire.CodeENOSPC}}}, nil
	}
	root := t.TempDir()
	write(t, root, "a.txt", "alpha")
	var mu sync.Mutex
	var errEvents int
	e := NewEngine(EngineConfig{Dir: t.TempDir(), Mounts: []MountSpec{{Local: root, Dest: mnt}}, Dial: d.dial, Hello: wire.Hello{Mode: wire.ModeDev},
		Poll: 10 * time.Millisecond, Debounce: time.Millisecond, RenewEvery: time.Hour,
		Backoff: func(int) time.Duration { return 200 * time.Millisecond },
		Sink: func(ev Event) {
			if ev.Event == "error" {
				mu.Lock()
				errEvents++
				mu.Unlock()
			}
		}})
	t.Cleanup(e.Client.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 1100*time.Millisecond)
	defer cancel()
	if _, err := e.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	if err := e.Watch(ctx); err != nil {
		t.Fatal(err)
	}
	d.mu.Lock()
	applies := len(d.applies)
	d.mu.Unlock()
	mu.Lock()
	defer mu.Unlock()
	if applies < 2 || applies > 8 {
		t.Fatalf("retries must be paced by the backoff: %d applies in 1.1 s", applies)
	}
	if errEvents != 1 {
		t.Fatalf("an identical error must be reported once, got %d", errEvents)
	}
}

func TestSyncAllReusesTreesFromChanged(t *testing.T) {
	d := newFakeDevice(t)
	root := t.TempDir()
	write(t, root, "a.txt", "alpha")
	e := NewEngine(EngineConfig{Dir: t.TempDir(), Mounts: []MountSpec{{Local: root, Dest: mnt}}, Dial: d.dial, Hello: wire.Hello{Mode: wire.ModeDev}})
	t.Cleanup(e.Client.Close)
	ctx := testCtx(t)
	if _, err := e.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	trees := e.changed()
	if trees == nil {
		t.Fatal("nothing synced yet: expected a change")
	}
	before := e.scans.Load()
	if _, err := e.syncAll(ctx, "", trees); err != nil {
		t.Fatal(err)
	}
	if got := e.scans.Load(); got != before {
		t.Fatalf("syncAll rescanned (%d scans) instead of reusing the tree from changed()", got-before)
	}
}

// --- C2: lost manifest on the device ---

func TestWarnsWhenDeviceLostManifestWeSynced(t *testing.T) {
	d := newFakeDevice(t)
	var mu sync.Mutex
	var warns []string
	cfg := Config{Dial: d.dial, Hello: wire.Hello{Mode: wire.ModeDev, Mounts: []wire.HelloMount{{Dest: mnt}}},
		Synced: func(string) bool { return true },
		Events: func(e Event) {
			if e.Event == "warning" {
				mu.Lock()
				warns = append(warns, e.Message)
				mu.Unlock()
			}
		}}
	c := NewClient(cfg)
	t.Cleanup(c.Close)
	if _, err := c.Connect(testCtx(t)); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(warns) != 1 || !strings.Contains(warns[0], "no manifest") || !strings.Contains(warns[0], "deleting nothing") {
		t.Fatalf("warnings: %q", warns)
	}
	// Fallback unchanged: upload everything, delete nothing.
	tr, _ := tree(t, map[string]string{"a": "x"})
	if _, err := c.Sync(testCtx(t), mnt, tr, ""); err != nil {
		t.Fatal(err)
	}
	for _, o := range d.applies[0].Ops {
		if o.Op == wire.OpDelete {
			t.Fatal("unknown baseline must not delete")
		}
	}
}

// --- C3 / H2: rejoin and stale ids ---

func staleReady(d *fakeDevice) {
	d.ready = func(h wire.Hello) (wire.Ready, *wire.Error) {
		if h.Session == "dv_stale" {
			return wire.Ready{}, &wire.Error{Code: wire.CodeExpired, Message: "session ended"}
		}
		return wire.Ready{Session: h.Session, Expires: time.Unix(2000000000, 0).UTC(), DeviceID: "dev1"}, nil
	}
}

func TestConnectRejoinRetriesOnceWithGrantSID(t *testing.T) {
	d := newFakeDevice(t)
	staleReady(d)
	var evs []Event
	e := NewEngine(EngineConfig{Dir: t.TempDir(), Dial: d.dial, Hello: wire.Hello{Mode: wire.ModeDev, Session: "dv_stale"},
		Sink: func(ev Event) { evs = append(evs, ev) }})
	t.Cleanup(e.Client.Close)
	rd, err := e.ConnectRejoin(testCtx(t), "dv_grant")
	if err != nil || rd.Session != "dv_grant" || e.Client.Session() != "dv_grant" {
		t.Fatalf("%+v %v", rd, err)
	}
	if len(d.hello) != 2 || d.hello[0].Session != "dv_stale" || d.hello[1].Session != "dv_grant" {
		t.Fatalf("HELLOs: %+v", d.hello)
	}
	warned := false
	for _, ev := range evs {
		warned = warned || (ev.Event == "warning" && strings.Contains(ev.Message, "expired"))
	}
	if !warned {
		t.Fatal("the user must be told the stored session was replaced")
	}
}

func TestConnectRejoinKeepsValidStoredSessionAndDoesNotLoop(t *testing.T) {
	d := newFakeDevice(t)
	staleReady(d)
	e := NewEngine(EngineConfig{Dir: t.TempDir(), Dial: d.dial, Hello: wire.Hello{Mode: wire.ModeDev, Session: "dv_live"}})
	t.Cleanup(e.Client.Close)
	if rd, err := e.ConnectRejoin(testCtx(t), "dv_grant"); err != nil || rd.Session != "dv_live" || len(d.hello) != 1 {
		t.Fatalf("a live stored id must rejoin: %+v %v %d", rd, err, len(d.hello))
	}
	// A fresh start that is refused as expired is final: no second try.
	d2 := newFakeDevice(t)
	d2.ready = func(wire.Hello) (wire.Ready, *wire.Error) { return wire.Ready{}, &wire.Error{Code: wire.CodeExpired} }
	e2 := NewEngine(EngineConfig{Dir: t.TempDir(), Dial: d2.dial, Hello: wire.Hello{Mode: wire.ModeDev, Session: "dv_grant"}})
	t.Cleanup(e2.Client.Close)
	_, err := e2.ConnectRejoin(testCtx(t), "dv_grant")
	if ExitCode(err) != ExitExpired || len(d2.hello) != 1 {
		t.Fatalf("%v, %d HELLOs", err, len(d2.hello))
	}
}

func TestStaleIdOnReconnectIsFatalForWatch(t *testing.T) {
	d := newFakeDevice(t)
	root := t.TempDir()
	write(t, root, "a", "x")
	e := NewEngine(EngineConfig{Dir: t.TempDir(), Mounts: []MountSpec{{Local: root, Dest: mnt}}, Dial: d.dial, Hello: wire.Hello{Mode: wire.ModeDev},
		Poll: 10 * time.Millisecond, Backoff: func(int) time.Duration { return time.Millisecond }})
	t.Cleanup(e.Client.Close)
	ctx := testCtx(t)
	if _, err := e.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	d.mu.Lock()
	d.ready = func(wire.Hello) (wire.Ready, *wire.Error) { return wire.Ready{}, &wire.Error{Code: wire.CodeExpired} }
	conns := append([]*fakeConn(nil), d.conns...)
	d.mu.Unlock()
	for _, c := range conns {
		c.Close()
	}
	err := e.Watch(ctx)
	if ExitCode(err) != ExitExpired {
		t.Fatalf("watch must stop with an expired error, got %v", err)
	}
}

// --- L6 ---

func TestAuthGate(t *testing.T) {
	var g AuthGate
	boom := errors.New("401")
	for i := 1; i < MaxAuthFailures; i++ {
		if err := g.Observe(boom, true); err != boom {
			t.Fatalf("attempt %d must pass through, got %v", i, err)
		}
	}
	if err := g.Observe(errors.New("network"), false); err == nil || errors.As(err, new(*FatalError)) {
		t.Fatal("a network error is not an auth failure and must not count")
	}
	err := g.Observe(boom, true)
	var fe *FatalError
	if !errors.As(err, &fe) || !fatal(err) || !strings.Contains(err.Error(), "3 times") {
		t.Fatalf("3rd consecutive auth failure must be fatal: %v", err)
	}
	g = AuthGate{}
	g.Observe(boom, true)
	g.Observe(nil, false)
	g.Observe(boom, true)
	if err := g.Observe(boom, true); errors.As(err, &fe) {
		t.Fatal("a success resets the count")
	}
}

func TestRunExitCodes(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want int
	}{
		{&RemoteError{Code: wire.CodeTransition}, 125},
		{&RemoteError{Code: wire.CodeNoWorkload}, 125},
		{&RemoteError{Code: wire.CodeBusy}, 3},
		{&RemoteError{Code: wire.CodeExpired}, 4},
		{&ApplyError{}, 125},
		{errors.New("other"), 0},
		{&RemoteError{Code: wire.CodeDenied}, 0},
	} {
		if got := RunExitCode(tc.err); got != tc.want {
			t.Errorf("%v: %d want %d", tc.err, got, tc.want)
		}
	}
}

// --- NFC (L4) ---

func TestNFCRefusals(t *testing.T) {
	for _, tc := range []struct {
		name, in string
		bad      bool
	}{
		{"ascii", "plain.txt", false},
		{"latin decomposed composes", "cafe\u0301", false},
		{"greek", "\u03b1\u0301", false},
		{"cyrillic", "\u0438\u0306", false},
		{"kana voiced", "\u304b\u3099", false},
		{"hangul LVT", "\u1112\u1161\u11ab", false},
		{"han", "\u6f22\u5b57", false},
		{"no precomposed form", "q\u0303", true},
		{"devanagari nukta", "\u0915\u093c", true},
		{"thai mark", "\u0e01\u0e34", true},
		{"stray kana mark", "\u3042\u3099", true},
		{"angstrom sign", "\u212b", true},
		{"ohm sign", "\u2126", true},
		{"cjk compatibility ideograph", "\uf900", true},
		{"lone jamo", "\u1100", true},
		{"jamo tail without syllable", "a\u11a8", true},
	} {
		got := nfcProblem(NFC(tc.in))
		if (got != "") != tc.bad {
			t.Errorf("%s (%+q): problem %q, want bad=%v", tc.name, tc.in, got, tc.bad)
		}
	}
}

func TestBuildTreeRefusesUnsupportedNormalisationNamingThePath(t *testing.T) {
	root := t.TempDir()
	write(t, root, "ok/a.txt", "a")
	write(t, root, "dir/q\u0303.txt", "x")
	_, err := BuildTree(root, "", WalkOptions{})
	var re *RefusedError
	if !errors.As(err, &re) || len(re.Problems) != 1 || !strings.Contains(re.Problems[0], "dir/q\u0303.txt") || !strings.Contains(re.Problems[0], "combining mark") {
		t.Fatalf("%v", err)
	}
}

// --- L5: empty directories ---

func TestEmptyDirectoriesAreInTheManifest(t *testing.T) {
	root := t.TempDir()
	write(t, root, "a.txt", "a")
	if err := os.MkdirAll(filepath.Join(root, "logs", "old"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "data"), 0o755); err != nil {
		t.Fatal(err)
	}
	write(t, root, "data/x", "x")
	tr, err := BuildTree(root, "", WalkOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var dirs []string
	for _, e := range tr.Entries {
		if e.Kind == wire.KindDir {
			dirs = append(dirs, e.Path)
		}
	}
	if len(dirs) != 1 || dirs[0] != "logs/old" {
		t.Fatalf("directory entries %v, want only the empty leaf logs/old", dirs)
	}
	without := wire.ManifestHash(append([]wire.Entry(nil), tr.Entries[:0]...))
	_ = without
	var noDir []wire.Entry
	for _, e := range tr.Entries {
		if e.Kind != wire.KindDir {
			noDir = append(noDir, e)
		}
	}
	if wire.ManifestHash(noDir) == tr.Hash {
		t.Fatal("empty directories must be part of the manifest hash")
	}
}

func TestDiffDirectories(t *testing.T) {
	d := func(p string) wire.Entry { return wire.Entry{Path: p, Kind: wire.KindDir} }
	f := func(p string) wire.Entry { return wire.Entry{Path: p, Kind: wire.KindFile, SHA256: "h", Size: 1} }
	has := func(ops []wire.Op, op, p string, rec bool) bool {
		for _, o := range ops {
			if o.Op == op && o.Path == p && o.Recursive == rec {
				return true
			}
		}
		return false
	}
	if ops := Diff([]wire.Entry{f("a")}, []wire.Entry{f("a"), d("e")}); len(ops) != 0 {
		t.Fatalf("a new empty directory travels in the manifest only: %v", ops)
	}
	if ops := Diff([]wire.Entry{f("a"), d("e")}, []wire.Entry{f("a")}); !has(ops, wire.OpDelete, "e", false) {
		t.Fatalf("a removed empty directory is deleted: %v", ops)
	}
	if ops := Diff([]wire.Entry{d("e")}, []wire.Entry{f("e/x")}); has(ops, wire.OpDelete, "e", false) || !has(ops, wire.OpPut, "e/x", false) {
		t.Fatalf("a directory that gained a file is not deleted: %v", ops)
	}
	if ops := Diff([]wire.Entry{f("e")}, []wire.Entry{d("e")}); !has(ops, wire.OpDelete, "e", false) {
		t.Fatalf("file replaced by directory: %v", ops)
	}
	if ops := Diff([]wire.Entry{d("e")}, []wire.Entry{f("e")}); !has(ops, wire.OpDelete, "e", true) {
		t.Fatalf("directory replaced by file: %v", ops)
	}
	if ops := Diff([]wire.Entry{f("e/x"), f("k")}, []wire.Entry{d("e"), f("k")}); !has(ops, wire.OpDelete, "e/x", false) || has(ops, wire.OpDelete, "e", true) {
		t.Fatalf("a directory emptied but kept: %v", ops)
	}
}

func TestDirectoryOnlyChangeStillSendsApply(t *testing.T) {
	d := newFakeDevice(t)
	root := t.TempDir()
	write(t, root, "a.txt", "a")
	e := NewEngine(EngineConfig{Dir: t.TempDir(), Mounts: []MountSpec{{Local: root, Dest: mnt}}, Dial: d.dial, Hello: wire.Hello{Mode: wire.ModeDev}})
	t.Cleanup(e.Client.Close)
	ctx := testCtx(t)
	if _, err := e.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := e.SyncAll(ctx, ""); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "empty"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := e.SyncAll(ctx, ""); err != nil {
		t.Fatal(err)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.applies) != 2 || len(d.applies[1].Ops) != 0 {
		t.Fatalf("an empty APPLY must commit the directory-only manifest: %+v", d.applies)
	}
	last := d.manifests[len(d.manifests)-1].Entries
	if last[len(last)-1].Kind != wire.KindDir && last[0].Kind != wire.KindDir {
		t.Fatalf("manifest %+v", last)
	}
}

func TestDirectoryCaseCollisions(t *testing.T) {
	if runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
		t.Skip("the file system is case-insensitive: cannot create both directories")
	}
	root := t.TempDir()
	write(t, root, "Foo/a", "1")
	write(t, root, "foo/b", "2")
	_, err := BuildTree(root, "", WalkOptions{})
	var re *RefusedError
	if !errors.As(err, &re) || !strings.Contains(re.Problems[0], "collision") {
		t.Fatalf("directories differing only in case must collide: %v", err)
	}
}

func TestCollisionFoldsDirectoryAndFileNames(t *testing.T) {
	dir := t.TempDir()
	f := write(t, dir, "f", "x")
	st, _ := os.Lstat(f)
	rh, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer rh.Close()
	w := &walker{rootH: rh, ignore: &ignoreStore{}, tree: &Tree{Local: map[string]string{}, Src: map[string]Source{}}, folded: map[string]string{}, warned: map[string]bool{},
		opts: WalkOptions{MaxFileSize: 1 << 20, GOOS: "linux"}}
	if w.claim("Foo") { // a directory
		t.Fatal("first claim collides")
	}
	w.add(f, "f", "foo", st) // a file with the same folded name
	if len(w.probs) != 1 {
		t.Fatalf("a file and a directory differing in case must collide: %v", w.probs)
	}
}

// --- L3: caches ---

func TestIgnoreStoreCachesByMtimeAndSize(t *testing.T) {
	dir := t.TempDir()
	gi := write(t, dir, ".gitignore", "*.log\n")
	var s ignoreStore
	a, err := s.read(gi, nil)
	if err != nil || len(a) != 1 {
		t.Fatalf("%v %v", a, err)
	}
	b, _ := s.read(gi, nil)
	if &a[0] != &b[0] {
		t.Fatal("unchanged .gitignore must not be parsed again")
	}
	write(t, dir, ".gitignore", "*.log\n*.tmp\n")
	c, _ := s.read(gi, nil)
	if len(c) != 2 {
		t.Fatalf("a changed .gitignore must be re-read: %v", c)
	}
	if p, err := s.read(filepath.Join(dir, "none"), nil); p != nil || err != nil {
		t.Fatal("absent file")
	}
}

func TestWindowsExecDecisionIsCached(t *testing.T) {
	root := t.TempDir()
	p := write(t, root, "run", "#!x")
	old := time.Now().Add(-time.Hour)
	_ = os.Chtimes(p, old, old)
	c := OpenCache(filepath.Join(t.TempDir(), "x.idx"))
	opts := WalkOptions{Cache: c, GOOS: "windows"}
	tr, err := BuildTree(root, "", opts)
	if err != nil || !tr.Entries[0].Exec {
		t.Fatalf("%v %+v", err, tr)
	}
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
	// Same size and mtime, different head: only the cache can still say exec.
	if err := os.WriteFile(p, []byte("###"), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(p, old, old)
	tr2, err := BuildTree(root, "", opts)
	if err != nil || !tr2.Entries[0].Exec || tr2.Entries[0].SHA256 != tr.Entries[0].SHA256 {
		t.Fatalf("the exec decision must come from the cache with the hash: %v %+v", err, tr2.Entries)
	}
}

// --- M3: socket directory, listener, lock ---

func shortDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "dvs")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

func TestListenSecuresDirectoryAndSocket(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix permission model")
	}
	base := shortDir(t)
	dir := filepath.Join(base, "run")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "d.sock")
	l, err := Listen(sock)
	if err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(dir); fi.Mode().Perm() != 0o700 {
		t.Fatalf("directory mode %v, want 0700", fi.Mode().Perm())
	}
	if fi, _ := os.Stat(sock); fi.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode %v, want 0600", fi.Mode().Perm())
	}
	l.Close()
	if _, err := os.Lstat(sock); !os.IsNotExist(err) {
		t.Fatal("our own socket must be removed on close")
	}
}

func TestListenRefusesUnsafeDirectories(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix permission model")
	}
	base := shortDir(t)
	real := filepath.Join(base, "real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Listen(filepath.Join(link, "d.sock")); err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Fatalf("a symlinked socket directory must be refused: %v", err)
	}
	file := filepath.Join(base, "file")
	_ = os.WriteFile(file, nil, 0o600)
	if _, err := Listen(filepath.Join(file, "d.sock")); err == nil {
		t.Fatal("a file in place of the directory must be refused")
	}
	if err := ensureSocketDir("/"); err == nil {
		t.Fatal("a directory owned by someone else must be refused")
	}
}

func TestListenStaleSocketRules(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix socket file semantics")
	}
	dir := shortDir(t)
	sock := filepath.Join(dir, "d.sock")
	// Something that is not a socket is never removed.
	if err := os.WriteFile(sock, []byte("precious"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Listen(sock); err == nil || !strings.Contains(err.Error(), "not a socket") {
		t.Fatalf("regular file: %v", err)
	}
	if b, _ := os.ReadFile(sock); string(b) != "precious" {
		t.Fatal("file was touched")
	}
	_ = os.Remove(sock)
	// A dead socket is replaced.
	raw, err := net.Listen("unix", sock)
	if err != nil {
		t.Skip(err)
	}
	raw.(*net.UnixListener).SetUnlinkOnClose(false)
	raw.Close()
	l, err := Listen(sock)
	if err != nil {
		t.Fatalf("stale socket: %v", err)
	}
	// Close removes the socket only while it is still ours.
	_ = os.Remove(sock)
	other, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	l.Close()
	if _, err := os.Lstat(sock); err != nil {
		t.Fatal("closing must not remove a successor's socket")
	}
}

func TestAcquireLockIsExclusive(t *testing.T) {
	dir := shortDir(t)
	sock := filepath.Join(dir, "d.sock")
	l1, err := AcquireLock(sock)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AcquireLock(sock); !errors.Is(err, ErrDaemonRunning) {
		t.Fatalf("second holder: %v", err)
	}
	l1.Release()
	l2, err := AcquireLock(sock)
	if err != nil {
		t.Fatalf("after release: %v", err)
	}
	l2.Release()
}

// --- M4: run streams, idle shutdown ---

func idleHarness(t *testing.T, idle time.Duration, keep bool) *harness {
	t.Helper()
	h := &harness{d: newFakeDevice(t), done: make(chan error, 1)}
	h.root = t.TempDir()
	write(t, h.root, "a.txt", "a")
	h.sock = filepath.Join(shortDir(t), "d.sock")
	h.dm = NewDaemon("test", h.sock)
	h.dm.IdleTimeout, h.dm.Keep = idle, keep
	h.eng = NewEngine(EngineConfig{Dir: t.TempDir(), Mounts: []MountSpec{{Local: h.root, Dest: mnt}}, Dial: h.d.dial, Hello: wire.Hello{Mode: wire.ModeDev},
		Poll: 20 * time.Millisecond, RenewEvery: time.Hour, Sink: h.dm.Sink})
	h.dm.Engine = h.eng
	ctx, cancel := context.WithCancel(context.Background())
	h.cancel = cancel
	t.Cleanup(cancel)
	if _, err := h.eng.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := h.eng.SyncAll(ctx, ""); err != nil {
		t.Fatal(err)
	}
	l, err := Listen(h.sock)
	if err != nil {
		t.Skip(err)
	}
	go func() { h.done <- h.dm.Serve(ctx, l) }()
	return h
}

// openRun starts a run through the daemon socket and returns the raw connection.
func openRun(t *testing.T, h *harness) net.Conn {
	t.Helper()
	h.d.mu.Lock()
	h.d.runHandler = func(r wire.Run, s io.ReadWriteCloser) { _, _ = io.Copy(io.Discard, s) } // holds the stream open
	h.d.mu.Unlock()
	c, err := net.Dial("unix", h.sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	if _, err := fmt.Fprintf(c, `{"op":"run","no_sync":true,"run":{"cmd":["sleep","1"]}}`+"\n"); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, err := c.Read(buf); err != nil || !bytes.Contains(buf[:n], []byte(`"done":true`)) {
		t.Fatalf("run reply %q %v", buf, err)
	}
	_ = c.SetReadDeadline(time.Time{})
	return c
}

func TestRunConnectionsClosedWhenDaemonStops(t *testing.T) {
	h := idleHarness(t, 0, false)
	c := openRun(t, h)
	h.cancel()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the run connection must be closed on shutdown, got %v", err)
	}
	select {
	case <-h.done:
	case <-time.After(5 * time.Second):
		t.Fatal("Serve hung on the open run connection")
	}
}

func TestOpenRunStreamKeepsDaemonFromIdling(t *testing.T) {
	h := idleHarness(t, 300*time.Millisecond, false)
	c := openRun(t, h)
	select {
	case <-h.done:
		t.Fatal("the daemon idled out under an open run stream")
	case <-time.After(1200 * time.Millisecond):
	}
	c.Close()
	select {
	case err := <-h.done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("daemon did not idle out after the run ended")
	}
	h.d.mu.Lock()
	defer h.d.mu.Unlock()
	if len(h.d.ended) != 1 || !h.dm.Ended() {
		t.Fatalf("idle exit must send END: %d", len(h.d.ended))
	}
}

func TestIdleKeepLeavesSessionHeld(t *testing.T) {
	h := idleHarness(t, 200*time.Millisecond, true)
	select {
	case err := <-h.done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("daemon did not idle out")
	}
	h.d.mu.Lock()
	defer h.d.mu.Unlock()
	if len(h.d.ended) != 0 || h.dm.Ended() {
		t.Fatal("--keep must not end the session")
	}
}

func TestDaemonRunMachineryFailuresExit125(t *testing.T) {
	h := startDaemon(t)
	h.d.mu.Lock()
	h.d.applyReply = func(a wire.Apply, n int) (*wire.Applied, *wire.Error) {
		return nil, &wire.Error{Code: wire.CodeTransition, Message: "switching"}
	}
	h.d.mu.Unlock()
	write(t, h.root, "new.txt", "n")
	_, err := Ask(testCtx(t), h.sock, Request{Op: "run", Run: &wire.Run{Cmd: []string{"true"}}}, nil)
	var re *ReplyError
	if !errors.As(err, &re) || re.Exit != 125 {
		t.Fatalf("transition under run: %v", err)
	}
	// An apply with per-path errors: sync exits 1 naming paths, run exits 125.
	h.d.mu.Lock()
	h.d.applyReply = func(a wire.Apply, n int) (*wire.Applied, *wire.Error) {
		return &wire.Applied{Mount: a.Mount, Batch: a.Batch, Errors: []wire.OpError{{Path: "new.txt", Code: wire.CodeENOSPC}}}, nil
	}
	h.d.mu.Unlock()
	_, err = Ask(testCtx(t), h.sock, Request{Op: "sync"}, nil)
	if !errors.As(err, &re) || re.Exit != 1 || !strings.Contains(re.Msg, "new.txt") {
		t.Fatalf("sync with op errors: %v", err)
	}
	_, err = Ask(testCtx(t), h.sock, Request{Op: "run", Run: &wire.Run{Cmd: []string{"true"}}}, nil)
	if !errors.As(err, &re) || re.Exit != 125 || !strings.Contains(re.Msg, "new.txt") {
		t.Fatalf("run with op errors: %v", err)
	}
}
