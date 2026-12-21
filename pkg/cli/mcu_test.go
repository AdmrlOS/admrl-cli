package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Bodies copied from the backend's router test (TestMCUModuleRoutesThroughRouter
// wiring), byte for byte.
const (
	mcuUp201   = `{"success":true,"msg":"Module stored","code":201,"data":{"organisationId":"aaaaaaaa-0000-0000-0000-00000000000a","sha256":"6cd0cdbf0404f49ab79613666efed3713719e0609dcd34b7a72c8a78c8e9e1b7","size":3944,"aotTarget":"soc=esp32s3 arch=xtensa cpu=esp32s3 abi=1","sourceRef":"https://example.invalid/door.wasm","r2Key":"mcu-modules/6cd0cdbf0404f49ab79613666efed3713719e0609dcd34b7a72c8a78c8e9e1b7.aot","createdAt":"2026-12-21T02:22:39.160776Z"}}`
	mcuList200 = `{"success":true,"msg":"OK","code":200,"data":[{"organisationId":"aaaaaaaa-0000-0000-0000-00000000000a","sha256":"6cd0cdbf0404f49ab79613666efed3713719e0609dcd34b7a72c8a78c8e9e1b7","size":3944,"aotTarget":"soc=esp32s3 arch=xtensa cpu=esp32s3 abi=1","sourceRef":"https://example.invalid/door.wasm","r2Key":"mcu-modules/6cd0cdbf0404f49ab79613666efed3713719e0609dcd34b7a72c8a78c8e9e1b7.aot","createdAt":"2026-12-21T02:22:39.160776Z"}]}`
	mcuEmpty   = `{"success":true,"msg":"OK","code":200,"data":[]}`
	mcuBad400  = `{"success":false,"msg":"invalid mcu record: module has no board target (admrl.target section): compile it with the Admiral module compiler","code":400}`
	mcuDeny403 = `{"success":false,"msg":"Access denied","code":403}`
)

func mcuAPI(t *testing.T, key string, status int, body string) *docAPI {
	d := newDocAPI(t)
	d.on(key, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body+"\n")
	})
	return d
}

func doorFile(t *testing.T) (string, []byte) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "door.s3.aot"))
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Join("testdata", "door.s3.aot"), b
}

// The upload is one multipart POST with the file and the source ref, with
// the login and organisation headers; the answer is printed as rows.
func TestMCUUpload(t *testing.T) {
	d := mcuAPI(t, "POST /v1/mcu/modules", 201, mcuUp201)
	path, want := doorFile(t)
	code, out, e := cliIn(t, "", "mcu", "upload", path, "--ref", "https://example.invalid/door.wasm")
	if code != 0 {
		t.Fatalf("exit %d %s %s", code, out, e)
	}
	hasAll(t, "upload", out, "Uploaded door.s3.aot",
		"sha256       6cd0cdbf0404f49ab79613666efed3713719e0609dcd34b7a72c8a78c8e9e1b7",
		"size         3944", "target       soc=esp32s3 arch=xtensa cpu=esp32s3 abi=1",
		"sourceRef    https://example.invalid/door.wasm")
	r := d.one("POST", "/v1/mcu/modules")
	assertCommon(t, r)
	mt, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "multipart/form-data" {
		t.Fatalf("content type %q %v", r.Header.Get("Content-Type"), err)
	}
	form, err := multipart.NewReader(strings.NewReader(r.Body), params["boundary"]).ReadForm(8 << 20)
	if err != nil {
		t.Fatal(err)
	}
	if got := form.Value["sourceRef"]; len(got) != 1 || got[0] != "https://example.invalid/door.wasm" {
		t.Fatalf("sourceRef = %v", got)
	}
	if _, ok := form.Value["aotTarget"]; ok {
		t.Fatal("aotTarget sent: the API reads it from the module")
	}
	fh := form.File["file"]
	if len(fh) != 1 || fh[0].Filename != "door.s3.aot" {
		t.Fatalf("file part = %+v", fh)
	}
	f, _ := fh[0].Open()
	got, _ := io.ReadAll(f)
	if !bytes.Equal(got, want) {
		t.Fatal("uploaded bytes differ from the file")
	}

	code, out, _ = cliIn(t, "", "mcu", "upload", path, "--ref", "https://example.invalid/door.wasm", "--json")
	var m map[string]any
	if err := json.Unmarshal([]byte(out), &m); code != 0 || err != nil || m["aotTarget"] != "soc=esp32s3 arch=xtensa cpu=esp32s3 abi=1" || m["size"] != float64(3944) {
		t.Fatalf("json: %d %v %s", code, err, out)
	}
}

// Local checks fail before anything is sent: no ref is a usage error (2), a
// missing, empty, oversize or non-regular file an error (1).
func TestMCUUploadLocalChecks(t *testing.T) {
	d := mcuAPI(t, "POST /v1/mcu/modules", 201, mcuUp201)
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty.aot")
	big := filepath.Join(dir, "big.aot")
	_ = os.WriteFile(empty, nil, 0o600)
	_ = os.WriteFile(big, make([]byte, mcuMaxModuleBytes+1), 0o600)
	door, _ := doorFile(t)
	for name, c := range map[string]struct {
		args []string
		code int
		why  string
	}{
		"no ref":    {[]string{door}, 2, "--ref SOURCE_REF is required"},
		"blank ref": {[]string{door, "--ref", "  "}, 2, "--ref SOURCE_REF is required"},
		"no file":   {[]string{"--ref", "r"}, 2, "missing <file>"},
		"missing":   {[]string{filepath.Join(dir, "nope.aot"), "--ref", "r"}, 1, "cannot read"},
		"empty":     {[]string{empty, "--ref", "r"}, 1, "is empty"},
		"too big":   {[]string{big, "--ref", "r"}, 1, "at most 4194304 bytes"},
		"directory": {[]string{dir, "--ref", "r"}, 1, "not a regular file"},
	} {
		code, out, e := cliIn(t, "", append([]string{"mcu", "upload"}, c.args...)...)
		if code != c.code || !strings.Contains(e, c.why) {
			t.Errorf("%s: exit %d %s %s", name, code, out, e)
		}
	}
	if n := len(d.requests("POST", "/v1/mcu/modules")); n != 0 {
		t.Fatalf("%d uploads sent", n)
	}
}

// The API's refusals reach the user with its reason.
func TestMCUUploadRefused(t *testing.T) {
	door, _ := doorFile(t)
	for _, c := range []struct {
		status int
		body   string
		why    string
	}{
		{400, mcuBad400, "has no board target"},
		{403, mcuDeny403, "permission denied"},
		{413, `{"success":false,"msg":"Upload too large","code":413}`, "larger than the API accepts"},
	} {
		mcuAPI(t, "POST /v1/mcu/modules", c.status, c.body)
		code, out, e := cliIn(t, "", "mcu", "upload", door, "--ref", "r")
		if code != 1 || !strings.Contains(e, c.why) || !strings.Contains(e, "upload door.s3.aot") {
			t.Errorf("%d: exit %d %s %s", c.status, code, out, e)
		}
	}
}

func TestMCUList(t *testing.T) {
	d := mcuAPI(t, "GET /v1/mcu/modules", 200, mcuList200)
	code, out, e := cliIn(t, "", "mcu", "list")
	if code != 0 {
		t.Fatalf("exit %d %s %s", code, out, e)
	}
	hasAll(t, "list", out, "SOURCE REF", "TARGET", "SHA256", "SIZE", "UPLOADED",
		"https://example.invalid/door.wasm", "soc=esp32s3 arch=xtensa cpu=esp32s3 abi=1", "6cd0cdbf0404 ", "3944", "2026-12-21T02:22:39.160776Z")
	assertCommon(t, d.one("GET", "/v1/mcu/modules"))

	code, out, _ = cliIn(t, "", "mcu", "list", "--json")
	var l []map[string]any
	if err := json.Unmarshal([]byte(out), &l); code != 0 || err != nil || len(l) != 1 || l[0]["sourceRef"] != "https://example.invalid/door.wasm" {
		t.Fatalf("json: %d %v %s", code, err, out)
	}

	mcuAPI(t, "GET /v1/mcu/modules", 200, mcuEmpty)
	code, out, _ = cliIn(t, "", "mcu", "list")
	if code != 0 || !strings.Contains(out, "No modules.") {
		t.Fatalf("empty: %d %s", code, out)
	}
	if code, _, e := cliIn(t, "", "mcu", "list", "extra"); code != 2 || !strings.Contains(e, "unexpected argument") {
		t.Fatalf("extra argument: %d %s", code, e)
	}
}
