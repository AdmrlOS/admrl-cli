package execproto

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Golden vectors from the contract; the device and dashboard assert the same.
func TestGoldenVectors(t *testing.T) {
	exit := []byte(`{"code":0,"signal":0}`)
	cases := []struct {
		name    string
		typ     byte
		payload []byte
		hex     string
	}{
		{"resize 40x120", TypeResize, ResizePayload(40, 120), "06 00000004 0028 0078"},
		{"signal INT", TypeSignal, []byte{SigINT}, "07 00000001 02"},
		{"stdin ls", TypeStdin, []byte("ls\n"), "03 00000003 6c730a"},
		{"stdin EOF", TypeStdin, nil, "03 00000000"},
		{"exit 0", TypeExit, exit, "08 00000015 7b22636f6465223a302c227369676e616c223a307d"},
	}
	for _, c := range cases {
		want := unhex(t, c.hex)
		got, err := Encode(c.typ, c.payload)
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s: encode = %x, %v; want %x", c.name, got, err, want)
		}
		var buf bytes.Buffer
		if err := Write(&buf, c.typ, c.payload); err != nil || !bytes.Equal(buf.Bytes(), want) {
			t.Errorf("%s: write = %x, %v", c.name, buf.Bytes(), err)
		}
		f, err := Read(bytes.NewReader(want))
		if err != nil || f.Type != c.typ || !bytes.Equal(f.Payload, c.payload) {
			t.Errorf("%s: read = %+v, %v", c.name, f, err)
		}
	}
}

func TestReadErrors(t *testing.T) {
	if _, err := Read(bytes.NewReader(nil)); err != io.EOF {
		t.Errorf("empty: %v", err)
	}
	if _, err := Read(bytes.NewReader(unhex(t, "03 0000"))); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("short header: %v", err)
	}
	if _, err := Read(bytes.NewReader(unhex(t, "03 00000005 6c73"))); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("short payload: %v", err)
	}
	if _, err := Read(bytes.NewReader(unhex(t, "03 00000005"))); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("missing payload: %v", err)
	}
	if _, err := Read(bytes.NewReader(unhex(t, "7f 00000000"))); !errors.Is(err, ErrUnknownType) {
		t.Errorf("unknown type: %v", err)
	}
	if _, err := Read(bytes.NewReader(unhex(t, "00 00000000"))); !errors.Is(err, ErrUnknownType) {
		t.Errorf("type 0: %v", err)
	}
	if _, err := Read(bytes.NewReader(unhex(t, "03 00010001"))); !errors.Is(err, ErrFrameTooLarge) {
		t.Errorf("too large: %v", err)
	}
}

func TestMaxPayloadBoundary(t *testing.T) {
	p := make([]byte, MaxPayload)
	b, err := Encode(TypeStdin, p)
	if err != nil {
		t.Fatal(err)
	}
	f, err := Read(bytes.NewReader(b))
	if err != nil || len(f.Payload) != MaxPayload {
		t.Fatalf("max frame: %v", err)
	}
	if _, err := Encode(TypeStdin, make([]byte, MaxPayload+1)); !errors.Is(err, ErrFrameTooLarge) {
		t.Errorf("oversize encode: %v", err)
	}
	if _, err := Encode(0x42, nil); !errors.Is(err, ErrUnknownType) {
		t.Errorf("unknown encode: %v", err)
	}
	if err := Write(io.Discard, 0x42, nil); err == nil {
		t.Error("write of unknown type succeeded")
	}
}

func TestResize(t *testing.T) {
	if got := ResizePayload(-1, 70000); !bytes.Equal(got, []byte{0, 0, 0xff, 0xff}) {
		t.Errorf("clamp: %x", got)
	}
	r, c, err := ParseResize(ResizePayload(40, 120))
	if err != nil || r != 40 || c != 120 {
		t.Errorf("parse: %d %d %v", r, c, err)
	}
	if _, _, err := ParseResize([]byte{1, 2}); err == nil {
		t.Error("short resize accepted")
	}
}

func TestStartRequest(t *testing.T) {
	var buf bytes.Buffer
	err := WriteStart(&buf, StartRequest{TTY: true, Rows: 40, Cols: 120, Term: "xterm-256color", Env: []string{"LANG=C.UTF-8"}})
	if err != nil {
		t.Fatal(err)
	}
	f, _ := Read(&buf)
	want := `{"v":1,"cmd":[],"tty":true,"rows":40,"cols":120,"term":"xterm-256color","env":["LANG=C.UTF-8"]}`
	if f.Type != TypeStart || string(f.Payload) != want {
		t.Errorf("start = %d %s", f.Type, f.Payload)
	}
	long := strings.Repeat("a", MaxEnvEntry)
	bad := [][]string{
		make([]string, MaxEnv+1),
		{"1A=b"}, {"NOEQUALS"}, {"A B=c"}, {"=x"}, {"K=" + long},
	}
	for _, env := range bad {
		if err := (&StartRequest{Env: env}).Validate(); err == nil {
			t.Errorf("env %.30v accepted", env)
		}
		if err := WriteStart(io.Discard, StartRequest{Env: env}); err == nil {
			t.Errorf("WriteStart accepted %.30v", env)
		}
	}
	if err := (&StartRequest{Env: []string{"A=", "_b1=x=y"}}).Validate(); err != nil {
		t.Errorf("valid env rejected: %v", err)
	}
}

func TestSessionIDs(t *testing.T) {
	for id, want := range map[string]bool{
		"wx_0123456789abcdef0123": true, "wd_0123456789abcdef0123": true,
		"wx_0123456789ABCDEF0123": false, "wx_0123456789abcdef012": false,
		"ssh_0123456789abcdef0123": false, "wx_0123456789abcdef01234": false, "": false,
		"wx_0123456789abcdef0123.>": false,
	} {
		if ValidSessionID(id) != want {
			t.Errorf("ValidSessionID(%q) != %v", id, want)
		}
	}
	if !IsDebugID("wd_0123456789abcdef0123") || IsDebugID("wx_0123456789abcdef0123") {
		t.Error("IsDebugID")
	}
}

func TestErrorString(t *testing.T) {
	if (&Error{Code: "busy"}).Error() != "busy" || (&Error{Code: "busy", Message: "too many"}).Error() != "too many" {
		t.Error("Error()")
	}
}

// START with and without a service: the field is omitted when empty, so a
// single-service workload sees the same bytes as before.
func TestStartRequestService(t *testing.T) {
	for _, tc := range []struct {
		req  StartRequest
		want string
	}{
		{StartRequest{Cmd: []string{"ls"}}, `{"v":1,"cmd":["ls"],"tty":false}`},
		{StartRequest{Cmd: []string{"ls"}, Service: "web"}, `{"v":1,"cmd":["ls"],"tty":false,"service":"web"}`},
		{StartRequest{TTY: true, Rows: 40, Cols: 120, Term: "xterm", Service: "db"},
			`{"v":1,"cmd":[],"tty":true,"rows":40,"cols":120,"term":"xterm","service":"db"}`},
	} {
		var buf bytes.Buffer
		if err := WriteStart(&buf, tc.req); err != nil {
			t.Fatal(err)
		}
		f, err := Read(&buf)
		if err != nil || f.Type != TypeStart || string(f.Payload) != tc.want {
			t.Errorf("start = %d %s %v, want %s", f.Type, f.Payload, err, tc.want)
		}
	}
	// A device that predates services ignores the key: it decodes to the same request.
	var got StartRequest
	if err := json.Unmarshal([]byte(`{"v":1,"cmd":["ls"],"tty":false,"service":"web"}`), &got); err != nil || got.Service != "web" {
		t.Errorf("decode: %+v %v", got, err)
	}
	for _, bad := range []string{"Web", "1db", "a b", "web/db", strings.Repeat("a", 33)} {
		if err := (&StartRequest{Service: bad}).Validate(); err == nil {
			t.Errorf("service %q accepted", bad)
		}
		if err := WriteStart(io.Discard, StartRequest{Service: bad}); err == nil {
			t.Errorf("WriteStart accepted service %q", bad)
		}
	}
	for _, ok := range []string{"web", "db", "a", "my_svc-2", strings.Repeat("a", 32)} {
		if err := (&StartRequest{Service: ok}).Validate(); err != nil {
			t.Errorf("service %q rejected: %v", ok, err)
		}
	}
	if CodeServiceRequired != "service_required" || CodeUnknownService != "unknown_service" {
		t.Error("service error codes changed")
	}
}
