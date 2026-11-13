package wire

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"reflect"
	"testing"
	"time"
)

var update = flag.Bool("update", false, "rewrite testdata vectors")

const (
	vectorsFile      = "testdata/vectors.json"
	manifestHashFile = "testdata/manifest_hash.json"
)

type vector struct {
	Name       string `json:"name"`
	Type       byte   `json:"type"`
	PayloadHex string `json:"payload_hex"`
}

// vcase is one golden case: enc yields the payload bytes for the struct and
// dec decodes bytes and reports whether the result equals the struct.
type vcase struct {
	name string
	typ  byte
	enc  func() ([]byte, error)
	dec  func([]byte) (bool, error)
}

func typed[T any](name string, typ byte, v T) vcase {
	return vcase{
		name: name,
		typ:  typ,
		enc:  func() ([]byte, error) { return Marshal(v) },
		dec: func(b []byte) (bool, error) {
			var got T
			if err := Unmarshal(b, &got); err != nil {
				return false, err
			}
			return reflect.DeepEqual(got, v), nil
		},
	}
}

func raw(name string, typ byte, b []byte) vcase {
	return vcase{
		name: name,
		typ:  typ,
		enc:  func() ([]byte, error) { return b, nil },
		dec:  func(got []byte) (bool, error) { return bytes.Equal(got, b), nil },
	}
}

var (
	t0 = time.Date(2026, 10, 22, 3, 4, 5, 0, time.UTC)
	t1 = time.Date(2026, 10, 22, 7, 4, 5, 500000000, time.UTC)
)

func cases() []vcase {
	return []vcase{
		typed("hello_dev", FrameHello, Hello{
			Session: "dv_0123456789abcdef0123", Mode: ModeDev, UserHint: "dan",
			Mounts:     []HelloMount{{Dest: "/opt/app", LocalHint: "./src"}, {Dest: "/etc/app"}},
			TTLSeconds: 14400, MaxLifeSeconds: 86400, Restart: "signal:HUP", Image: "ghcr.io/acme/app:dev",
		}),
		typed("hello_files", FrameHello, Hello{
			Session: "dv_0123456789abcdef0123", Mode: ModeFiles,
			Mounts: []HelloMount{{Dest: "volume:data"}},
		}),
		typed("ready", FrameReady, Ready{
			Session: "dv_0123456789abcdef0123", Expires: t1, Restarted: true, DeviceID: "dev-1",
			Manifests: []MountManifest{{Mount: "/opt/app", SHA256: EmptyFileSHA256}},
		}),
		typed("manifest", FrameManifest, Manifest{
			Mount: "/opt/app", Partial: true,
			Entries: []Entry{
				{Path: "bin", Kind: KindDir},
				{Path: "bin/run.sh", Kind: KindFile, Exec: true, Size: 12, SHA256: "aa"},
				{Path: "empty", Kind: KindFile, SHA256: EmptyFileSHA256},
				{Path: "link", Kind: KindSymlink, Target: "bin/run.sh"},
			},
		}),
		typed("need", FrameNeed, Need{Mount: "/opt/app", Hashes: []string{"aa", "bb"}, Last: true}),
		typed("blob", FrameBlob, Blob{Hash: "aa", Offset: 61440, Data: []byte{0, 1, 2, 255}, Last: true}),
		typed("apply", FrameApply, Apply{
			Mount: "/opt/app", Batch: 7, Restart: RestartOnChange,
			Ops: []Op{
				{Op: OpPut, Path: "bin/run.sh", Hash: "aa", Exec: true},
				{Op: OpSymlink, Path: "link", Target: "bin/run.sh"},
				{Op: OpDelete, Path: "old", Recursive: true, Force: true},
			},
		}),
		typed("applied", FrameApplied, Applied{
			Mount: "/opt/app", Batch: 7, Files: 2, Bytes: 4096, Restarted: true,
			Errors: []OpError{{Path: "old", Code: CodeNotManaged, Msg: "not managed"}},
		}),
		typed("renew", FrameRenew, Renew{Session: "dv_0123456789abcdef0123"}),
		typed("renewed", FrameRenewed, Renewed{Expires: t1}),
		typed("run", FrameRun, Run{
			Cmd: []string{"make", "test"}, Env: map[string]string{"CI": "1"}, Cwd: "/opt/app",
			TTY: true, Cols: 120, Rows: 40, Restart: true,
		}),
		typed("end", FrameEnd, End{Session: "dv_0123456789abcdef0123", ApplyParked: true}),
		typed("ended", FrameEnded, Ended{Reason: "user"}),
		typed("error", FrameError, Error{Code: CodeBusy, Message: "held by dan until 2026-10-22T07:04:05Z"}),
		raw("exec_stdin", FrameStdin, []byte("input\n")),
		raw("exec_stdout", FrameStdout, []byte("hello\n")),
		raw("exec_stderr", FrameStderr, []byte("warn\n")),
		raw("exec_resize", FrameResize, []byte{0, 40, 0, 120}),
		raw("exec_signal", FrameSignal, []byte{1}),
		raw("exec_exit", FrameExit, []byte(`{"code":0}`)),
	}
}

func TestExecFrameCodesMatchWexec(t *testing.T) {
	want := map[string]byte{"stdin": 3, "stdout": 4, "stderr": 5, "resize": 6, "signal": 7, "exit": 8, "error": 9}
	got := map[string]byte{
		"stdin": FrameStdin, "stdout": FrameStdout, "stderr": FrameStderr, "resize": FrameResize,
		"signal": FrameSignal, "exit": FrameExit, "error": FrameError,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("exec frame codes drifted from wexec: %v", got)
	}
	if FrameHello != 0x40 || FrameEnded != 0x4B {
		t.Fatal("devsync frame range changed")
	}
}

func TestGoldenVectors(t *testing.T) {
	cs := cases()
	if *update {
		out := make([]vector, 0, len(cs))
		for _, c := range cs {
			b, err := c.enc()
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, vector{c.name, c.typ, hex.EncodeToString(b)})
		}
		writeJSON(t, vectorsFile, out)
	}
	var vs []vector
	readJSON(t, vectorsFile, &vs)
	if len(vs) != len(cs) {
		t.Fatalf("vectors has %d entries, test has %d cases (run -update)", len(vs), len(cs))
	}
	for i, c := range cs {
		v := vs[i]
		t.Run(c.name, func(t *testing.T) {
			if v.Name != c.name || v.Type != c.typ {
				t.Fatalf("vector %d is %s/%#x, want %s/%#x", i, v.Name, v.Type, c.name, c.typ)
			}
			want, err := hex.DecodeString(v.PayloadHex)
			if err != nil {
				t.Fatal(err)
			}
			got, err := c.enc()
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("encode mismatch\n got %x\nwant %x", got, want)
			}
			ok, err := c.dec(want)
			if err != nil || !ok {
				t.Fatalf("decode mismatch: ok=%v err=%v", ok, err)
			}
			checkFrameRoundTrip(t, c.typ, want)
		})
	}
}

func checkFrameRoundTrip(t *testing.T, typ byte, payload []byte) {
	t.Helper()
	var buf bytes.Buffer
	if err := WriteFrame(&buf, typ, payload); err != nil {
		t.Fatal(err)
	}
	if buf.Len() != 5+len(payload) || buf.Bytes()[0] != typ {
		t.Fatalf("bad header %x", buf.Bytes()[:5])
	}
	gt, gp, err := ReadFrame(&buf)
	if err != nil || gt != typ || !bytes.Equal(gp, payload) {
		t.Fatalf("ReadFrame = %#x %x %v", gt, gp, err)
	}
}

func TestJSONRoundTrip(t *testing.T) {
	in := Apply{Mount: "/m", Batch: 3, Ops: []Op{{Op: OpPut, Path: "a", Hash: "h", Exec: true}}, Restart: "never"}
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out Apply
	if err := json.Unmarshal(b, &out); err != nil || !reflect.DeepEqual(in, out) {
		t.Fatalf("json round trip: %v %+v", err, out)
	}
}

func TestFrameLimits(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteFrame(&buf, FrameBlob, make([]byte, MaxPayload)); err != nil {
		t.Fatalf("max payload rejected: %v", err)
	}
	if err := WriteFrame(io.Discard, FrameBlob, make([]byte, MaxPayload+1)); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("oversize write: %v", err)
	}
	hdr := []byte{FrameBlob, 0, 1, 0, 1} // 65537
	if _, _, err := ReadFrame(bytes.NewReader(hdr)); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("oversize read: %v", err)
	}
	if _, _, err := ReadFrame(bytes.NewReader(nil)); err != io.EOF {
		t.Fatalf("empty read: %v", err)
	}
	if _, _, err := ReadFrame(bytes.NewReader([]byte{FrameBlob, 0, 0, 0, 4, 1})); err != io.ErrUnexpectedEOF {
		t.Fatalf("truncated read: %v", err)
	}
	if _, _, err := ReadFrame(bytes.NewReader([]byte{FrameBlob, 0, 0})); err != io.ErrUnexpectedEOF {
		t.Fatalf("truncated header: %v", err)
	}
}

func TestParseRestart(t *testing.T) {
	ok := []struct{ in, kind, sig string }{
		{"", "", ""}, {"never", "never", ""}, {"on-change", "on-change", ""},
		{"signal:HUP", "signal", "HUP"}, {"signal:sigusr1", "signal", "USR1"},
	}
	for _, c := range ok {
		k, s, err := ParseRestart(c.in)
		if err != nil || k != c.kind || s != c.sig {
			t.Errorf("ParseRestart(%q) = %q %q %v", c.in, k, s, err)
		}
	}
	for _, in := range []string{"always", "signal:", "signal:HU P", "signal:SIG", "on_change"} {
		if _, _, err := ParseRestart(in); err == nil {
			t.Errorf("ParseRestart(%q) accepted", in)
		}
	}
	if RestartSignal("sighup") != "signal:HUP" {
		t.Error("RestartSignal")
	}
}

type hashVector struct {
	Name    string  `json:"name"`
	Entries []Entry `json:"entries"`
	SHA256  string  `json:"sha256"`
}

func hashCases() []hashVector {
	return []hashVector{
		{Name: "empty"},
		{Name: "one_file", Entries: []Entry{{Path: "a.txt", Kind: KindFile, Size: 3, SHA256: "ab"}}},
		{Name: "unsorted_all_kinds", Entries: []Entry{
			{Path: "link", Kind: KindSymlink, Target: "bin/run.sh"},
			{Path: "bin/run.sh", Kind: KindFile, Exec: true, Size: 12, SHA256: "aa"},
			{Path: "bin", Kind: KindDir},
			{Path: "Zed", Kind: KindFile, Size: 0, SHA256: EmptyFileSHA256},
		}},
	}
}

func TestManifestHashVectors(t *testing.T) {
	cs := hashCases()
	if *update {
		for i := range cs {
			cs[i].SHA256 = ManifestHash(cs[i].Entries)
		}
		writeJSON(t, manifestHashFile, cs)
	}
	var vs []hashVector
	readJSON(t, manifestHashFile, &vs)
	if len(vs) != len(cs) {
		t.Fatalf("%d hash vectors, %d cases (run -update)", len(vs), len(cs))
	}
	for _, v := range vs {
		if got := ManifestHash(v.Entries); got != v.SHA256 {
			t.Errorf("%s: ManifestHash = %s, want %s", v.Name, got, v.SHA256)
		}
	}
	if vs[0].SHA256 != EmptyFileSHA256 {
		t.Error("empty manifest must hash the empty string")
	}
}

func TestManifestHashOrderIndependent(t *testing.T) {
	es := hashCases()[2].Entries
	before := append([]Entry(nil), es...)
	h := ManifestHash(es)
	if !reflect.DeepEqual(es, before) {
		t.Fatal("input reordered")
	}
	rev := []Entry{es[3], es[2], es[1], es[0]}
	if ManifestHash(rev) != h {
		t.Fatal("hash depends on input order")
	}
	es[1].Exec = false
	if ManifestHash(es) == h {
		t.Fatal("hash ignores exec bit")
	}
}

func writeJSON(t *testing.T, path string, v any) {
	t.Helper()
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readJSON(t *testing.T, path string, v any) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run go test -update)", err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatal(err)
	}
}
