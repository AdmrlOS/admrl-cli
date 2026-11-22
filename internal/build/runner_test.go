package build

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/qdynamicsco/admrl-cli/internal/onboard"
)

func TestRunArgs(t *testing.T) {
	got := RunArgs("admrl-build-abc", "ghcr.io/admrlos/shipwright@sha256:00", "/c/in", "/o/out", 6*gib)
	want := []string{
		"run", "--rm", "-i", "--name", "admrl-build-abc",
		"--cap-drop", "ALL", "--read-only", "--security-opt", "no-new-privileges",
		"--tmpfs", "/tmp:rw,exec,size=6g",
		"-v", "/c/in:/in:ro", "-v", "/o/out:/out",
		"ghcr.io/admrlos/shipwright@sha256:00", "assemble", "--spec", "/in/build.json",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("argv\n got %q\nwant %q", got, want)
	}
	for _, a := range got {
		if a == "--privileged" || strings.Contains(a, "docker.sock") || strings.Contains(a, ".docker") {
			t.Errorf("forbidden argument %q", a)
		}
	}
}

func TestTmpfsSize(t *testing.T) {
	cases := []struct {
		base   int64
		images int
		want   int64
	}{
		{100 << 20, 1, 4 * gib},  // small: the floor
		{1 * gib, 1, 5 * gib},    // base 1 + images 2x1 + output (1+1)
		{1500 << 20, 2, 9 * gib}, // 1.46 + 4 + 3.46 = 8.9, rounded up
	}
	for _, c := range cases {
		if got := TmpfsSize(c.base, c.images); got != c.want {
			t.Errorf("TmpfsSize(%d, %d) = %d GiB, want %d GiB", c.base, c.images, got/gib, c.want/gib)
		}
	}
}

func TestImageOverride(t *testing.T) {
	t.Setenv(ImageEnv, "")
	if Image() != ToolsImage {
		t.Error("default image")
	}
	t.Setenv(ImageEnv, "local/shipwright:dev")
	if Image() != "local/shipwright:dev" {
		t.Error("override")
	}
	if !strings.HasPrefix(ToolsImage, "ghcr.io/admrlos/shipwright") {
		t.Errorf("ToolsImage %s", ToolsImage)
	}
}

func TestToolsImagePinnedByDigest(t *testing.T) {
	if !regexp.MustCompile(`^ghcr\.io/admrlos/shipwright(:[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}$`).MatchString(ToolsImage) {
		t.Errorf("ToolsImage %q must be pinned by @sha256:<64 hex>, not a tag", ToolsImage)
	}
	t.Setenv(ImageEnv, "")
	if !strings.Contains(Image(), "@sha256:") {
		t.Errorf("default Image() %q is not a digest reference", Image())
	}
}

func TestFindEngine(t *testing.T) {
	look := func(have ...string) func(string) (string, error) {
		return func(n string) (string, error) {
			for _, h := range have {
				if h == n {
					return "/usr/bin/" + n, nil
				}
			}
			return "", exec.ErrNotFound
		}
	}
	if e, _ := FindEngine(look("docker", "podman")); e.Name != "docker" {
		t.Errorf("both: %v", e)
	}
	if e, _ := FindEngine(look("podman")); e.Name != "podman" || e.Path != "/usr/bin/podman" {
		t.Errorf("podman: %v", e)
	}
	_, err := FindEngine(look())
	if !errors.Is(err, ErrNoEngine) || !strings.Contains(err.Error(), "docker") || !strings.Contains(err.Error(), "podman") || strings.Contains(err.Error(), "\n") {
		t.Errorf("none: %v", err)
	}
}

func TestParseProgress(t *testing.T) {
	p, ok := ParseProgress(`{"stage":"pull","percent":50,"message":"pulled nginx:alpine"}`)
	if !ok || p.Stage != "pull" || p.Percent != 50 {
		t.Errorf("%+v %v", p, ok)
	}
	for _, s := range []string{"", "Unable to find image 'x' locally", "{}", `{"stage":`, "[1] done"} {
		if _, ok := ParseProgress(s); ok {
			t.Errorf("%q parsed as progress", s)
		}
	}
}

func TestRendererPlain(t *testing.T) {
	var b bytes.Buffer
	r := &Renderer{W: &b}
	for _, l := range []string{
		`{"stage":"verify","message":"reading /in/build.json"}`,
		`latest: Pulling from admrlos/shipwright`,
		`{"stage":"pull","percent":50,"message":"pulled nginx:alpine"}`,
		`{"stage":"assemble","message":"assembling iso"}`,
		`{"stage":"done","percent":100,"output":"a.iso","message":"wrote a.iso"}`,
	} {
		r.Line(l)
	}
	r.Finish()
	want := "verifying inputs  reading /in/build.json\n  latest: Pulling from admrlos/shipwright\npulling images  50%  pulled nginx:alpine\nassembling  assembling iso\n"
	if b.String() != want {
		t.Errorf("got\n%q\nwant\n%q", b.String(), want)
	}
	if r.Failure() != nil {
		t.Error("failure without an error line")
	}
}

func TestRendererTTYAndError(t *testing.T) {
	var b bytes.Buffer
	r := &Renderer{W: &b, TTY: true}
	r.Line(`{"stage":"pull","percent":10,"message":"a"}`)
	r.Line(`{"stage":"pull","percent":60,"message":"b"}`)
	r.Line(`{"stage":"assemble"}`)
	r.Line(`{"stage":"error","code":"pull","message":"pull ghcr.io/x: unauthorized"}`)
	r.Finish()
	want := "\r\x1b[Kpulling images  10%  a\r\x1b[Kpulling images  60%  b\n\r\x1b[Kassembling\n"
	if b.String() != want {
		t.Errorf("got %q want %q", b.String(), want)
	}
	if f := r.Failure(); f == nil || f.Code != "pull" || !strings.Contains(f.Message, "unauthorized") {
		t.Errorf("failure %+v", f)
	}
}

func TestExecRunnerExitAndStdin(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh")
	}
	var lines []string
	code, err := ExecRunner{}.Run(context.Background(),
		[]string{"/bin/sh", "-c", `read x; echo "{\"stage\":\"verify\",\"message\":\"$x\"}" >&2; echo plain >&2; exit 3`},
		[]byte("stdin-line\n"), func(s string) { lines = append(lines, s) })
	if err != nil || code != 3 {
		t.Fatalf("code %d err %v", code, err)
	}
	if len(lines) != 2 || !strings.Contains(lines[0], "stdin-line") || lines[1] != "plain" {
		t.Errorf("lines %q", lines)
	}
}

func TestExecRunnerInterruptKills(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh")
	}
	dir := t.TempDir()
	marker := filepath.Join(dir, "killed")
	ctx, cancel := context.WithCancel(context.Background())
	killed := make(chan struct{})
	r := ExecRunner{Kill: func() {
		_ = os.WriteFile(marker, nil, 0o600)
		close(killed)
	}}
	done := make(chan error, 1)
	go func() {
		_, err := r.Run(ctx, []string{"/bin/sh", "-c", "sleep 0.5"}, nil, func(string) {})
		done <- err
	}()
	time.Sleep(100 * time.Millisecond)
	cancel()
	select {
	case <-killed:
	case <-time.After(5 * time.Second):
		t.Fatal("Kill not called on interrupt")
	}
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Errorf("err %v", err)
	}
}

func TestCacheGetAndReuse(t *testing.T) {
	body := bytes.Repeat([]byte("admiral"), 5000)
	sha := shaHex(body)
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		http.ServeContent(w, r, "m", time.Time{}, bytes.NewReader(body))
	}))
	defer srv.Close()
	c := &Cache{Dir: filepath.Join(t.TempDir(), "media"), HTTP: srv.Client()}
	p, err := c.Get(context.Background(), srv.URL+"/m?sig=x", sha, int64(len(body)), nil)
	if err != nil || p != c.Path(sha) {
		t.Fatalf("%s %v", p, err)
	}
	if fi, _ := os.Stat(c.Dir); fi.Mode().Perm() != 0o700 {
		t.Errorf("cache dir mode %v", fi.Mode().Perm())
	}
	if _, err := c.Get(context.Background(), srv.URL+"/m", sha, int64(len(body)), nil); err != nil || hits != 1 {
		t.Errorf("reuse: hits %d err %v", hits, err)
	}
	// A partial download resumes with a Range request.
	sha2 := shaHex(append(body, 'x'))
	if err := os.WriteFile(c.Path(sha2)+".part", body[:1000], 0o600); err != nil {
		t.Fatal(err)
	}
	full := append(append([]byte(nil), body...), 'x')
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Range") != "bytes=1000-" {
			t.Errorf("range %q", r.Header.Get("Range"))
		}
		http.ServeContent(w, r, "m", time.Time{}, bytes.NewReader(full))
	}))
	defer srv2.Close()
	if _, err := c.Get(context.Background(), srv2.URL, sha2, int64(len(full)), nil); err != nil {
		t.Fatalf("resume: %v", err)
	}
	// A corrupted cache entry is downloaded again; a wrong sha is refused.
	if err := os.WriteFile(c.Path(sha), bytes.Repeat([]byte("z"), len(body)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Get(context.Background(), srv.URL, sha, int64(len(body)), nil); err != nil || hits != 2 {
		t.Errorf("re-download: hits %d %v", hits, err)
	}
	bad := shaHex([]byte("nope"))
	if _, err := c.Get(context.Background(), srv.URL, bad, int64(len(body)), nil); !errors.Is(err, onboard.ErrChecksum) {
		t.Errorf("bad sha: %v", err)
	}
	if _, err := os.Stat(c.Path(bad) + ".part"); !os.IsNotExist(err) {
		t.Error("a failed checksum left the partial file")
	}
}

func TestLinkOrCopyAndWorkDir(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	if err := os.WriteFile(src, []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	w, err := NewWorkDir(dir, "w-", "in", 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(w.Root); fi.Mode().Perm() != 0o700 {
		t.Errorf("root mode %v", fi.Mode().Perm())
	}
	if fi, _ := os.Stat(w.Mount); fi.Mode().Perm() != 0o755 {
		t.Errorf("mount mode %v", fi.Mode().Perm())
	}
	dst := filepath.Join(w.Mount, "f")
	if err := LinkOrCopy(src, dst); err != nil {
		t.Fatal(err)
	}
	f, _ := os.Open(dst)
	b, _ := io.ReadAll(f)
	f.Close()
	if string(b) != "data" {
		t.Errorf("content %q", b)
	}
	w.Close()
	if _, err := os.Stat(w.Root); !os.IsNotExist(err) {
		t.Error("Close left the directory")
	}
}
