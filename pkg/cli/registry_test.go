package cli

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/qdynamicsco/admrl-cli/pkg/api"
	"github.com/qdynamicsco/admrl-core/api/container"
	"github.com/qdynamicsco/admrl-core/api/desired"
	core "github.com/qdynamicsco/admrl-core/api/orgcontrol"
)

// ---- the agent's content rules (admiral-init internal/secretfiles/registry.go
// as built for C-D30), copied here, not imported ----

var errAgentCredential = errors.New("registry credential is not valid AuthConfig JSON")

var (
	agentAuthKeys = map[string]bool{"username": true, "password": true, "auth": true, "identitytoken": true, "registrytoken": true, "aws": true}
	agentAWSKeys  = map[string]bool{"region": true, "accessKeyId": true, "secretAccessKey": true, "sessionToken": true}
	agentHostRe   = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?$`)
)

func agentParseCredential(b []byte) (*container.AuthConfig, error) {
	if len(b) > 16*1024 {
		return nil, errAgentCredential
	}
	top, err := agentExactObject(b, agentAuthKeys)
	if err != nil {
		return nil, err
	}
	if aws, ok := top["aws"]; ok {
		if _, err := agentExactObject(aws, agentAWSKeys); err != nil {
			return nil, err
		}
	}
	var c container.AuthConfig
	if json.Unmarshal(b, &c) != nil {
		return nil, errAgentCredential
	}
	if c.Username == "" && c.Password == "" && c.Auth == "" && c.IdentityToken == "" && c.RegistryToken == "" &&
		(c.AWS == nil || c.AWS.AccessKeyID == "") {
		return nil, errAgentCredential
	}
	return &c, nil
}

func agentExactObject(b []byte, allowed map[string]bool) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, errAgentCredential
	}
	out := map[string]json.RawMessage{}
	for dec.More() {
		t, err := dec.Token()
		k, ok := t.(string)
		if _, dup := out[k]; err != nil || !ok || !allowed[k] || dup {
			return nil, errAgentCredential
		}
		var v json.RawMessage
		if dec.Decode(&v) != nil {
			return nil, errAgentCredential
		}
		out[k] = v
	}
	if _, err := dec.Token(); err != nil {
		return nil, errAgentCredential
	}
	return out, nil
}

// ---- the backend's reserved-path rules (domain/secretfile/registry.go as
// built, cba004dc) in front of the sealed-file fake ----

func registryBackend(t *testing.T, f *sealFake) {
	t.Helper()
	f.d.fallback = func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/secret-files") {
			b, _ := io.ReadAll(r.Body)
			var in beUpload
			if err := json.Unmarshal(b, &in); err == nil && (in.Path == "/admrl/registry" || strings.HasPrefix(in.Path, "/admrl/registry/")) {
				host := strings.TrimPrefix(in.Path, "/admrl/registry/")
				switch {
				case in.Sealed == nil:
					reply(w, 400, "/admrl/registry/ holds registry credentials, accepted only sealed (admrl registry login)", nil)
					return
				case len(host) > 255 || !agentHostRe.MatchString(host):
					reply(w, 400, "a registry credential path is /admrl/registry/<host>: one lowercase registry host with an optional :port", nil)
					return
				case in.Mode != "0600":
					reply(w, 400, "a registry credential has mode 0600", nil)
					return
				case in.UID != 0 || in.GID != 0:
					reply(w, 400, "a registry credential has uid 0 and gid 0", nil)
					return
				}
				ct, _ := base64.StdEncoding.DecodeString(in.Sealed.CTBase64)
				if len(ct)-28 > 16384 {
					reply(w, 413, "a registry credential is at most 16384 bytes", nil)
					return
				}
			}
			r.Body = io.NopCloser(bytes.NewReader(b))
		}
		f.serve(w, r)
	}
}

// regWorld is the seal world plus edge-5: pinned with a matching key and
// able to take sealed files, but its agent does not take registry
// credentials. edge-1 does.
type regWorld struct {
	*sealWorld
	k5 *core.SealKey
}

func newRegWorld(t *testing.T) *regWorld {
	sw := newSealWorld(t)
	rw := &regWorld{sealWorld: sw, k5: newSealKey(t)}
	sw.f.addDevice(sealDev5, "edge-5", true, fpOf(rw.k5))
	pinSealKey(t, sw.keys, sealDev5, rw.k5.Public())
	for _, d := range sw.f.devices {
		d["seal_registry_capable"] = d["device_id"] == testDevice
	}
	registryBackend(t, sw.f)
	return rw
}

func (rw *regWorld) login(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	return cliIn(t, stdin, append([]string{"registry", "login", "--keys", rw.keys}, args...)...)
}

// opened is what edge-1 opens at path, parsed with the agent's rules.
func (rw *regWorld) opened(t *testing.T, path string) (*container.AuthConfig, *fakeSealed) {
	t.Helper()
	for id, fl := range rw.f.files {
		if fl.Path != path {
			continue
		}
		plain, err := rw.f.open(rw.k1, testOrg, testDevice, id, testDevice)
		if err != nil {
			t.Fatalf("edge-1 cannot open %s: %v", path, err)
		}
		c, err := agentParseCredential(plain)
		if err != nil {
			t.Fatalf("the agent refuses %s: %v", path, err)
		}
		if rw.f.wraps[id+"/"+sealDev5] != nil {
			t.Fatal("wrapped for an agent that does not take registry credentials")
		}
		return c, fl
	}
	t.Fatalf("no file at %s", path)
	return nil, nil
}

func TestRegistryLoginEndToEnd(t *testing.T) {
	const pw = "p\"a\\ss\x01w\u00f6rd\ttab"
	cases := []struct {
		name, host, stdin string
		args              []string
		want              container.AuthConfig
	}{
		{"password", "ghcr.io", pw + "\r\n", []string{"--username", "ci-bot", "--password-stdin"},
			container.AuthConfig{Username: "ci-bot", Password: pw}},
		{"token", "registry.example.com:5000", "tok-123\n", []string{"--token-stdin"},
			container.AuthConfig{IdentityToken: "tok-123"}},
		{"aws", "123456789012.dkr.ecr.eu-west-1.amazonaws.com", "SECRETKEY\nSESSION\n", []string{"--aws-region", "eu-west-1", "--aws-key-id", "AKIAEXAMPLE", "--aws-secret-stdin"},
			container.AuthConfig{AWS: &container.AWSAuthConfig{Region: "eu-west-1", AccessKeyID: "AKIAEXAMPLE", SecretAccessKey: "SECRETKEY", SessionToken: "SESSION"}}},
		{"aws-cn", "1.dkr.ecr.cn-north-1.amazonaws.com.cn", "SECRETKEY", []string{"--aws-region", "cn-north-1", "--aws-key-id", "AK", "--aws-secret-stdin"},
			container.AuthConfig{AWS: &container.AWSAuthConfig{Region: "cn-north-1", AccessKeyID: "AK", SecretAccessKey: "SECRETKEY"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rw := newRegWorld(t)
			code, out, e := rw.login(t, tc.stdin, append([]string{tc.host, "--configuration", testCfg}, tc.args...)...)
			if code != 0 {
				t.Fatalf("login: %d\n%s\n%s", code, out, e)
			}
			got, fl := rw.opened(t, "/admrl/registry/"+tc.host)
			gj, _ := json.Marshal(got)
			wj, _ := json.Marshal(&tc.want)
			if !bytes.Equal(gj, wj) {
				t.Fatalf("credential differs from what was given (%d and %d bytes)", len(gj), len(wj))
			}
			if fl.Mode != 0o600 || fl.UID != 0 || fl.GID != 0 {
				t.Fatalf("metadata %o %d:%d", fl.Mode, fl.UID, fl.GID)
			}
			for _, want := range []string{"the registry credential for " + tc.host, "Wrapped for 1 device(s): edge-1.",
				"edge-5: agent not capable: agent does not take sealed registry credentials yet"} {
				if !strings.Contains(out, want) {
					t.Errorf("output lacks %q:\n%s", want, out)
				}
			}
			for _, s := range append(rw.f.uploads, out, e) {
				for _, secret := range []string{"ss\\u0001w", "tok-123", "SECRETKEY", "SESSION", `"password":`, `"identitytoken":`} {
					if strings.Contains(s, secret) {
						t.Fatalf("%q sent or printed: %s", secret, s)
					}
				}
			}
		})
	}
}

func TestRegistryHostRules(t *testing.T) {
	rw := newRegWorld(t)
	login := func(host string, extra ...string) (int, string, string) {
		return rw.login(t, "pw\n", append([]string{host, "--configuration", testCfg, "--username", "u", "--password-stdin"}, extra...)...)
	}
	if code, out, e := login("GHCR.io"); code != 0 {
		t.Fatalf("upper case: %d %s %s", code, out, e)
	}
	rw.opened(t, "/admrl/registry/ghcr.io")
	for _, alias := range []string{"index.docker.io", "registry-1.docker.io"} {
		code, out, e := login(alias)
		if code != 0 || !strings.Contains(e, "Docker Hub: stored as docker.io") {
			t.Fatalf("%s: %d %s %s", alias, code, out, e)
		}
	}
	rw.opened(t, "/admrl/registry/docker.io")
	if n := len(rw.f.files); n != 2 {
		t.Fatalf("%d files: the Docker Hub names took separate files", n)
	}
	for _, tc := range []struct{ host, want string }{
		{"https://bob:hunter2@ghcr.io/v2/", "without a scheme or path: ghcr.io"},
		{"ghcr.io/org/app", "without a scheme or path: ghcr.io"},
		{"bob:hunter2@ghcr.io", "a registry host name"},
		{"bad_host", "a registry host name"},
		{".x.io", "a registry host name"},
		{"x.io:123456", "a registry host name"},
		{strings.Repeat("a", 256), "at most 255 bytes"},
	} {
		code, _, e := login(tc.host)
		if code != exitUsage || !strings.Contains(e, tc.want) || strings.Contains(e, "hunter2") {
			t.Errorf("%.40s: %d %s", tc.host, code, e)
		}
	}
	for _, host := range []string{"ghcr.io", "ecr.amazonaws.com.example", "x.amazonaws.com:443"} {
		code, _, e := rw.login(t, "s\n", host, "--configuration", testCfg, "--aws-region", "r", "--aws-key-id", "k", "--aws-secret-stdin")
		if code != exitUsage || !strings.Contains(e, "for Amazon ECR hosts") {
			t.Errorf("aws on %s: %d %s", host, code, e)
		}
	}
	if len(rw.f.files) != 2 {
		t.Fatal("stored on a refusal")
	}
}

func TestRegistryLoginForms(t *testing.T) {
	rw := newRegWorld(t)
	host := []string{"ghcr.io", "--device", testDevice}
	for _, tc := range []struct {
		stdin string
		args  []string
		code  int
		want  string
	}{
		{"", nil, exitUsage, "give one credential form"},
		{"x\n", []string{"--username", "u", "--password-stdin", "--token-stdin"}, exitUsage, "give one credential form"},
		{"x\n", []string{"--token-stdin", "--aws-key-id", "k"}, exitUsage, "give one credential form"},
		{"x\n", []string{"--password-stdin"}, exitUsage, "--password-stdin needs --username"},
		{"", []string{"--username", "u"}, exitUsage, "stdin is not a terminal"},
		{"x\n", []string{"--username", "u", "--password-stdin", "--password", "x"}, exitUsage, "unknown flag"},
		{"one\ntwo\n", []string{"--username", "u", "--password-stdin"}, exitError, "stdin holds 2 lines"},
		{"\n", []string{"--username", "u", "--password-stdin"}, exitError, "the secret is empty"},
		{"", []string{"--token-stdin"}, exitError, "the secret is empty"},
		{strings.Repeat("x", maxRegistryBytes+1), []string{"--token-stdin"}, exitError, "more than 16384 bytes"},
		{strings.Repeat("\"", maxRegistryBytes/2), []string{"--token-stdin"}, exitError, "larger than 16384 bytes, the registry credential limit"},
		{"\xff\xfe\n", []string{"--token-stdin"}, exitError, "not valid UTF-8"},
	} {
		code, _, e := rw.login(t, tc.stdin, append(append([]string{}, host...), tc.args...)...)
		if code != tc.code || !strings.Contains(e, tc.want) {
			t.Errorf("%v: %d %s", tc.args, code, e)
		}
	}
	if code, _, e := rw.login(t, "a\nb\nc\n", "x.amazonaws.com", "--device", testDevice, "--aws-region", "r", "--aws-key-id", "k", "--aws-secret-stdin"); code != exitError || !strings.Contains(e, "give at most 2") {
		t.Errorf("three lines: %d %s", code, e)
	}
	if len(rw.f.uploads) != 0 {
		t.Fatal("uploaded on a refusal")
	}
	// Largest credential that fits is accepted (backend bound: 16384).
	tok := strings.Repeat("t", maxRegistryBytes-len(`{"identitytoken":""}`))
	if code, out, e := rw.login(t, tok, append(append([]string{}, host...), "--token-stdin")...); code != 0 {
		t.Fatalf("16384 bytes: %d %s %s", code, out, e)
	}
	if c, fl := rw.opened(t, "/admrl/registry/ghcr.io"); c.IdentityToken != tok || len(fl.CT)-28 != maxRegistryBytes {
		t.Fatal("16384-byte credential differs")
	}
}

func TestRegistryLoginPromptsWithoutEchoAndClears(t *testing.T) {
	rw := newRegWorld(t)
	oldTerm, oldRead := isTerminal, readNoEcho
	t.Cleanup(func() { isTerminal, readNoEcho = oldTerm, oldRead })
	isTerminal = func(any) bool { return true }
	var handed [][]byte
	answers := []string{"typed-secret", "typed-session"}
	readNoEcho = func(any) ([]byte, error) {
		b := []byte(answers[len(handed)])
		handed = append(handed, b)
		return b, nil
	}
	code, out, e := rw.login(t, "", "1.dkr.ecr.eu-west-1.amazonaws.com", "--configuration", testCfg, "--aws-region", "eu-west-1", "--aws-key-id", "AK")
	if code != 0 || !strings.Contains(e, "AWS secret access key: ") || !strings.Contains(e, "AWS session token (Enter for none): ") {
		t.Fatalf("prompt: %d %s %s", code, out, e)
	}
	c, _ := rw.opened(t, "/admrl/registry/1.dkr.ecr.eu-west-1.amazonaws.com")
	if c.AWS == nil || c.AWS.SecretAccessKey != "typed-secret" || c.AWS.SessionToken != "typed-session" {
		t.Fatal("prompted credential not stored")
	}
	for _, b := range handed {
		if !bytes.Equal(b, make([]byte, len(b))) {
			t.Fatal("a typed secret was not cleared")
		}
	}
	if strings.Contains(out+e, "typed-") {
		t.Fatal("typed secret printed")
	}
	handed, answers = nil, []string{"pw"}
	if code, _, e := rw.login(t, "", "ghcr.io", "--configuration", testCfg, "--username", "u"); code != 0 || !strings.Contains(e, "Password for u: ") {
		t.Fatalf("password prompt: %d %s", code, e)
	}
	if c, _ := rw.opened(t, "/admrl/registry/ghcr.io"); c.Username != "u" || c.Password != "pw" {
		t.Fatal("prompted password not stored")
	}
}

func TestSecretPutRegistryPath(t *testing.T) {
	rw := newRegWorld(t)
	plain := writePlain(t, `{"username":"u","password":"p"}`)
	code, out, e := rw.put(t, plain, "--path", "/admrl/registry/ghcr.io", "--configuration", testCfg)
	if code != 0 || !strings.Contains(out, "edge-5: agent not capable: agent does not take sealed registry credentials yet") {
		t.Fatalf("put: %d %s %s", code, out, e)
	}
	if c, _ := rw.opened(t, "/admrl/registry/ghcr.io"); c.Password != "p" {
		t.Fatal("content")
	}
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--path", "/admrl/registry/ghcr.io", "--mode", "0400"}, "mode 0600, owner 0:0"},
		{[]string{"--path", "/admrl/registry/ghcr.io", "--uid", "1"}, "mode 0600, owner 0:0"},
		{[]string{"--path", "/admrl/registry/GHCR.io"}, "one lowercase registry host"},
		{[]string{"--path", "/admrl/registry/a/b"}, "one lowercase registry host"},
		{[]string{"--path", "/admrl/registry"}, "one lowercase registry host"},
		{[]string{"--path", "/admrl/registry/"}, "one lowercase registry host"},
		{[]string{"--path", "/admrl/registry/index.docker.io"}, "Docker Hub's credential is at /admrl/registry/docker.io"},
	} {
		if code, _, e := rw.put(t, append([]string{plain, "--configuration", testCfg}, tc.args...)...); code != exitUsage || !strings.Contains(e, tc.want) {
			t.Errorf("%v: %d %s", tc.args, code, e)
		}
	}
	big := writePlain(t, strings.Repeat("x", maxRegistryBytes+1))
	if code, _, e := rw.put(t, big, "--path", "/admrl/registry/ghcr.io", "--configuration", testCfg); code != exitError || !strings.Contains(e, "registry credential limit") {
		t.Errorf("large: %d %s", code, e)
	}
	if len(rw.f.uploads) != 1 {
		t.Fatalf("%d uploads", len(rw.f.uploads))
	}
	// Other paths are unchanged: no registry rule, every capable agent.
	if code, out, e := rw.put(t, plain, "--path", "/admrl/secrets/x", "--configuration", testCfg, "--mode", "0400"); code != 0 || !strings.Contains(out, "Wrapped for 2 device(s)") {
		t.Fatalf("other path: %d %s %s", code, out, e)
	}
}

func TestRegistryListLogoutAndLabels(t *testing.T) {
	rw := newRegWorld(t)
	if code, out, e := rw.login(t, "pw", "docker.io", "--configuration", testCfg, "--username", "u", "--password-stdin"); code != 0 {
		t.Fatalf("login: %d %s %s", code, out, e)
	}
	if code, out, e := rw.put(t, writePlain(t, "x"), "--path", "/admrl/secrets/app.env", "--configuration", testCfg); code != 0 {
		t.Fatalf("put: %d %s %s", code, out, e)
	}
	_, fl := rw.opened(t, "/admrl/registry/docker.io")
	code, out, e := cli(t, "secret", "ls", "--configuration", testCfg)
	if code != 0 || !strings.Contains(out, "registry docker.io") || !strings.Contains(out, "/admrl/secrets/app.env") || strings.Contains(out, "/admrl/registry/") {
		t.Fatalf("secret ls: %d %s %s", code, out, e)
	}
	code, out, e = cli(t, "registry", "ls", "--configuration", testCfg)
	if code != 0 || !strings.Contains(out, "REGISTRY") || !strings.Contains(out, "docker.io") || !strings.Contains(out, fl.hash[:16]) ||
		strings.Contains(out, "app.env") || !strings.Contains(out, "registry ls --device DEVICE") {
		t.Fatalf("registry ls: %d %s %s", code, out, e)
	}
	code, out, _ = cli(t, "registry", "ls", "--configuration", testCfg, "--json")
	var l secretListView
	if code != 0 || json.Unmarshal([]byte(out), &l) != nil || len(l.Files) != 1 || l.Files[0].Path != "/admrl/registry/docker.io" {
		t.Fatalf("registry ls --json: %d %s", code, out)
	}
	rw.f.d.json("GET /v1/devices/"+testDevice+"/secret-files", 200, map[string]any{"success": true, "data": map[string]any{"enabled": true,
		"inherited": []map[string]any{{"id": "x", "path": "/admrl/registry/docker.io", "mode": "0600", "sealed": true, "sealed_hash": fl.hash,
			"apply": map[string]any{"state": "applied"}}}}})
	code, out, _ = cli(t, "registry", "ls", "--device", testDevice)
	if code != 0 || !strings.Contains(out, "docker.io") || !strings.Contains(out, "configuration") || !strings.Contains(out, "applied") {
		t.Fatalf("device registry ls: %d %s", code, out)
	}
	code, out, e = cli(t, "registry", "logout", "INDEX.docker.io", "--configuration", testCfg, "--keys", rw.keys)
	if code != 0 || len(rw.f.deleted) != 1 || rw.f.files[rw.f.deleted[0]] != nil || !strings.Contains(e, "stored as docker.io") ||
		!strings.Contains(out, "content key on this machine is removed") {
		t.Fatalf("logout: %d %s %s", code, out, e)
	}
	if code, out, _ := cli(t, "registry", "ls", "--configuration", testCfg); code != 0 || !strings.Contains(out, "No registry credentials in configuration") {
		t.Fatalf("empty ls: %d %s", code, out)
	}
	if code, _, e := cli(t, "registry", "logout", "ghcr.io", "--configuration", testCfg); code != 1 || !strings.Contains(e, "no secret file /admrl/registry/ghcr.io") {
		t.Fatalf("logout missing: %d %s", code, e)
	}
}

func TestApproveShowsRegistryCredential(t *testing.T) {
	d := &decoded{}
	hash := strings.Repeat("ab", 32)
	describeBundle(d, &desired.Bundle{SecretRefs: []desired.SecretRef{
		{ID: "a", Path: "/admrl/registry/ghcr.io:5000", Mode: 0o600, Sealed: hash},
		{ID: "b", Path: "/admrl/secrets/app.env", Mode: 0o600, Sealed: hash},
	}})
	all := strings.Join(d.lines, "\n")
	if !strings.Contains(all, "registry credential ghcr.io:5000 (sealed "+hash[:16]+")") || !strings.Contains(all, "secret file /admrl/secrets/app.env (sealed") {
		t.Fatalf("lines:\n%s", all)
	}
}

// The backend's refusal of a clear registry credential (credential routes,
// as built) reaches the user with the pointer to 'registry login'.
func TestClearCredentialRefusalPointsToRegistryLogin(t *testing.T) {
	msg := "this credential reaches a fleet that enforces customer-held control: store it sealed on the devices (admrl registry login)"
	err := docAPIError(&api.Error{Status: 409, Message: msg, Data: map[string]any{"error_code": "control_sealed_required"}}, "save the registry credential")
	if exitCode(err) != exitConflict || !strings.Contains(err.Error(), "'admrl registry login HOST --configuration C|--device D --name KEYSET'") {
		t.Fatalf("refusal: %v", err)
	}
}

func TestAppendJSONString(t *testing.T) {
	var all []byte
	for c := range 0x80 {
		all = append(all, byte(c))
	}
	for _, s := range []string{"", "plain", string(all), "\u00e9\u4e2d\U0001F600", `"\`} {
		var got string
		b := appendJSONString(nil, []byte(s))
		if err := json.Unmarshal(b, &got); err != nil || got != s {
			t.Errorf("%q: %s %v", s, b, err)
		}
	}
}

func TestRegistryCommandsDocumented(t *testing.T) {
	readme, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	e := &Env{stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
	g, _, err := e.newRoot().Find([]string{"registry"})
	if err != nil || len(g.Commands()) != 3 {
		t.Fatalf("registry group: %v", err)
	}
	for _, c := range g.Commands() {
		if !strings.Contains(string(readme), "`"+c.CommandPath()) {
			t.Errorf("README does not document %q", c.CommandPath())
		}
	}
	for _, args := range [][]string{
		{"registry", "login", "ghcr.io", "--configuration", "web", "--name", "pilot", "--username", "u", "--password-stdin", "--json", "--keys", "k"},
		{"registry", "login", "ghcr.io", "--device", "edge-1", "--token-stdin"},
		{"registry", "login", "x.amazonaws.com", "--device", "edge-1", "--aws-region", "r", "--aws-key-id", "k", "--aws-secret-stdin"},
		{"registry", "logout", "ghcr.io", "--configuration", "web", "--name", "pilot"},
		{"registry", "ls", "--device", "edge-1", "--json"},
	} {
		c, rest, err := e.newRoot().Find(args)
		if err != nil || c.CommandPath() != "admrl registry "+args[1] {
			t.Errorf("%v: %v %v", args, c, err)
			continue
		}
		if err := c.ParseFlags(rest); err != nil {
			t.Errorf("%v: %v", args, err)
		}
	}
}
