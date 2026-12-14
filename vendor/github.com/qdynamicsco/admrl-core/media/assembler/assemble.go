package assembler

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/qdynamicsco/admrl-core/api/desired"
	"github.com/qdynamicsco/admrl-core/api/localmode"
	"github.com/qdynamicsco/admrl-core/api/standalone"
	"github.com/qdynamicsco/admrl-core/media"
)

// Progress codes on error.
const (
	codeSpec     = "spec"
	codePull     = "pull"
	codeMedia    = "media"
	codeAssemble = "assemble"
	codeOutput   = "output"
)

// maxRegistryAuth bounds stdin.
const maxRegistryAuth = 1 << 20

type assembleError struct {
	code string
	err  error
}

func (e *assembleError) Error() string { return e.err.Error() }
func (e *assembleError) Unwrap() error { return e.err }

func fail(code string, err error) error { return &assembleError{code, err} }

// Deps are RunAssemble's dependencies; the zero value is production except
// Preflight (nil skips the tools check).
type Deps struct {
	Registry  media.Registry // nil: media.Crane
	Preflight func() (string, error)
	// BoardClient fetches the board's signed selector files (nil: public
	// addresses only); BoardKeys overrides the embedded board key lists.
	BoardClient *http.Client
	BoardKeys   func(production bool) string
}

// RunAssemble runs `assemble --spec IN/build.json [--out DIR] [--scratch-dir
// DIR]` and returns its exit status: 0 done, 2 bad spec or stdin, 1 otherwise.
// Registry credentials arrive on stdin (RegistryAuth JSON; empty means
// anonymous) and are never written to disk. Progress goes to stderr as JSON
// lines; every failure ends with one Progress{Stage:"error", Code} line.
func RunAssemble(ctx context.Context, args []string, stdin io.Reader, stderr io.Writer, deps Deps) int {
	enc := json.NewEncoder(stderr)
	emit := func(p standalone.Progress) { _ = enc.Encode(p) }
	fs := flag.NewFlagSet("assemble", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	specPath := fs.String("spec", "", "path of build.json (api/standalone BuildSpec); base media and agent are read from its directory")
	outDir := fs.String("out", "/out", "directory the output is written to")
	scratch := fs.String("scratch-dir", "", "assembly scratch (default $TMPDIR or /tmp); never the output directory")
	if err := fs.Parse(args); err != nil || *specPath == "" || fs.NArg() != 0 {
		emit(standalone.Progress{Stage: "error", Code: codeSpec, Message: "usage: assemble --spec IN/build.json [--out DIR] [--scratch-dir DIR]"})
		return 2
	}
	root := *scratch
	if root == "" {
		root = os.TempDir()
	}
	out, err := assemble(ctx, *specPath, *outDir, root, stdin, emit, deps)
	if err != nil {
		code := codeAssemble
		var ae *assembleError
		if errors.As(err, &ae) {
			code = ae.code
		}
		emit(standalone.Progress{Stage: "error", Code: code, Message: err.Error()})
		if code == codeSpec {
			return 2
		}
		return 1
	}
	emit(standalone.Progress{Stage: "done", Percent: 100, Output: out, Message: "wrote " + out})
	return 0
}

// within reports whether path is dir or below it.
func within(path, dir string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func assemble(ctx context.Context, specPath, outDir, scratch string, stdin io.Reader, emit func(standalone.Progress), deps Deps) (string, error) {
	// ---- verify: spec, stdin, tools, inputs ----
	emit(standalone.Progress{Stage: "verify", Message: "reading " + specPath})
	spec, err := readBuildSpec(specPath)
	if err != nil {
		return "", fail(codeSpec, err)
	}
	endpoints, err := media.EndpointConfig(endpointField(spec.Endpoints, true), endpointField(spec.Endpoints, false))
	if err != nil {
		return "", fail(codeSpec, fmt.Errorf("build spec: endpoints: %w", err))
	}
	policy, err := installPolicy(spec.InstallPolicy)
	if err != nil {
		return "", fail(codeSpec, err)
	}
	keychain, err := readRegistryAuth(stdin)
	if err != nil {
		return "", fail(codeSpec, err)
	}
	outDir, err = filepath.Abs(outDir)
	if err != nil {
		return "", fail(codeOutput, err)
	}
	if info, err := os.Stat(outDir); err != nil || !info.IsDir() {
		return "", fail(codeOutput, fmt.Errorf("output directory %s: %v", outDir, err))
	}
	root, err := filepath.Abs(scratch)
	if err != nil {
		return "", fail(codeAssemble, err)
	}
	if within(root, outDir) || within(outDir, root) {
		return "", fail(codeAssemble, fmt.Errorf("scratch %s overlaps the output directory %s: assembly never runs on the output mount", root, outDir))
	}
	if deps.Preflight != nil {
		tools, err := deps.Preflight()
		if err != nil {
			return "", fail(codeAssemble, fmt.Errorf("image tools: %w", err))
		}
		emit(standalone.Progress{Stage: "verify", Message: "image tools: " + tools})
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return "", fail(codeAssemble, fmt.Errorf("scratch: %w", err))
	}
	work, err := os.MkdirTemp(root, "assemble-")
	if err != nil {
		return "", fail(codeAssemble, fmt.Errorf("scratch: %w", err))
	}
	defer func() {
		_ = media.MakeTreeWritable(work)
		_ = os.RemoveAll(work)
	}()
	inDir := filepath.Dir(specPath)
	// The inputs are copied into scratch while hashing: the assembler uses
	// exactly the verified bytes, and never edits on the input mount.
	base, err := copyVerified(ctx, filepath.Join(inDir, spec.BaseMedia.Name), filepath.Join(work, "base."+spec.Format), spec.BaseMedia.SHA256, 0o600)
	if err != nil {
		return "", fail(codeMedia, fmt.Errorf("base media %s: %w", spec.BaseMedia.Name, err))
	}
	agent, err := copyVerified(ctx, filepath.Join(inDir, spec.Agent.Name), filepath.Join(work, "agent"), spec.Agent.SHA256, 0o755)
	if err != nil {
		return "", fail(codeMedia, fmt.Errorf("agent %s: %w", spec.Agent.Name, err))
	}
	emit(standalone.Progress{Stage: "verify", Percent: 100, Message: "base media and agent verified"})

	// ---- board (IMG only): verified before any pull or image write ----
	var brd *preparedBoard
	if spec.BoardFiles != nil {
		keys := boardKeys
		if deps.BoardKeys != nil {
			keys = deps.BoardKeys
		}
		if brd, err = prepareBoard(ctx, spec, inDir, base, work, keys(spec.Endpoints == nil), boardHTTP(deps.BoardClient)); err != nil {
			return "", err
		}
		emit(standalone.Progress{Stage: "verify", Percent: 100, Message: fmt.Sprintf("board %s r%d verified", brd.artifact.BoardID, brd.artifact.Revision)})
	}
	var preloadFiles map[string][]byte
	if spec.LocalRoot != nil {
		root, err := json.Marshal(spec.LocalRoot)
		if err != nil {
			return "", fail(codeSpec, err)
		}
		preloadFiles = map[string][]byte{localmode.RootFileName: root}
	}

	// ---- pull: one archive per distinct image digest ----
	images := desired.ImagesOf(spec.Seed.Bundle.Services)
	emit(standalone.Progress{Stage: "pull", Message: fmt.Sprintf("pulling %d image(s) for linux/%s", len(images), spec.Architecture)})
	preload := filepath.Join(work, "preload")
	if err := os.Mkdir(preload, 0o700); err != nil {
		return "", fail(codeAssemble, err)
	}
	seed := spec.Seed
	archives, tars, err := media.PullSeed(ctx, media.SeedPull{
		Images: images, Arch: spec.Architecture, Dir: preload, Auth: keychain, Registry: deps.Registry,
		Progress: func(done, total int, ref string) {
			emit(standalone.Progress{Stage: "pull", Percent: done * 100 / total, Message: "pulled " + ref})
		},
	})
	if err != nil {
		return "", fail(codePull, err)
	}
	seed.Archives = archives
	if err := seed.Validate(); err != nil {
		return "", fail(codeAssemble, err)
	}

	// ---- assemble ----
	emit(standalone.Progress{Stage: "assemble", Message: "assembling " + spec.Format})
	stage := filepath.Join(work, "out")
	if err := os.Mkdir(stage, 0o700); err != nil {
		return "", fail(codeAssemble, err)
	}
	job := media.Job{
		Format:        spec.Format,
		Base:          base,
		Scratch:       stage,
		Agent:         agent,
		InstallPolicy: policy,
		Endpoints:     endpoints,
		Seed:          &seed,
		SeedTars:      tars,
		PreloadFiles:  preloadFiles,
	}
	var hooks media.Hooks
	if brd != nil {
		brd.apply(&job, &hooks, work)
	}
	built, err := media.Assemble(ctx, job, hooks)
	if err != nil {
		return "", fail(codeAssemble, err)
	}
	emit(standalone.Progress{Stage: "assemble", Percent: 100})

	// ---- write: copy to the output directory, rename into place ----
	emit(standalone.Progress{Stage: "write", Message: "writing " + spec.Output})
	if err := writeOutput(ctx, built, outDir, spec.Output); err != nil {
		return "", fail(codeOutput, err)
	}
	emit(standalone.Progress{Stage: "write", Percent: 100})
	return spec.Output, nil
}

func endpointField(e *standalone.Endpoints, api bool) string {
	switch {
	case e == nil:
		return ""
	case api:
		return e.API
	}
	return e.Pair
}

func readBuildSpec(path string) (*standalone.BuildSpec, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("build spec: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("build spec: %w", err)
	}
	var spec standalone.BuildSpec
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&spec); err != nil {
		return nil, fmt.Errorf("build spec: %w", err)
	}
	if dec.More() {
		return nil, errors.New("build spec: trailing data")
	}
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	return &spec, nil
}

// installPolicy returns install-policy.json for standalone media: version 1,
// no fleet and no Secure Boot authority (media without an organisation carry
// no .auth files).
func installPolicy(p map[string]any) (json.RawMessage, error) {
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("build spec: install_policy: %w", err)
	}
	if v, ok := p["version"].(float64); !ok || v != 1 {
		return nil, errors.New("build spec: install_policy.version must be 1")
	}
	if f, ok := p["fleet_id"]; ok && f != "" {
		return nil, errors.New("build spec: install_policy.fleet_id must be empty")
	}
	if _, ok := p["secure_boot_authority"]; ok {
		return nil, errors.New("build spec: install_policy.secure_boot_authority needs an organisation")
	}
	if _, err := media.CompactInstallPolicy(raw); err != nil {
		return nil, fmt.Errorf("build spec: %w", err)
	}
	return raw, nil
}

// readRegistryAuth reads RegistryAuth from stdin (empty: anonymous).
func readRegistryAuth(r io.Reader) (func(string) authn.Authenticator, error) {
	if r == nil {
		return nil, nil
	}
	data, err := io.ReadAll(io.LimitReader(r, maxRegistryAuth+1))
	if err != nil {
		return nil, fmt.Errorf("registry auth: %w", err)
	}
	if len(data) > maxRegistryAuth {
		return nil, errors.New("registry auth: larger than 1 MiB")
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, nil
	}
	var ra standalone.RegistryAuth
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&ra); err != nil {
		// Never echo stdin: it holds credentials.
		return nil, errors.New("registry auth: stdin is not RegistryAuth JSON")
	}
	return media.RegistryKeychain(ra), nil
}

// contextReader stops a copy when its context ends.
type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r *contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

// copyVerified copies src to dst while hashing and refuses a sha256 mismatch.
func copyVerified(ctx context.Context, src, dst, want string, mode os.FileMode) (string, error) {
	in, err := os.Open(src)
	if err != nil {
		return "", err
	}
	defer in.Close()
	if info, err := in.Stat(); err != nil || !info.Mode().IsRegular() {
		return "", fmt.Errorf("not a regular file (%v)", err)
	}
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(out, h), &contextReader{ctx: ctx, r: in})
	if err = errors.Join(err, out.Close()); err != nil {
		os.Remove(dst)
		return "", err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		os.Remove(dst)
		return "", fmt.Errorf("sha256 %s, want %s", got, want)
	}
	return dst, os.Chmod(dst, mode)
}

// writeOutput copies built to outDir/name via a temp file and a rename, 0644.
func writeOutput(ctx context.Context, built, outDir, name string) error {
	tmp, err := os.CreateTemp(outDir, "."+name+".tmp-")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	keep := false
	defer func() {
		if !keep {
			os.Remove(tmpName)
		}
	}()
	in, err := os.Open(built)
	if err != nil {
		tmp.Close()
		return err
	}
	_, err = io.Copy(tmp, &contextReader{ctx: ctx, r: in})
	in.Close()
	if err = errors.Join(err, tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, 0o644); err != nil { // #nosec G302 -- media is meant to be shared and flashed
		return err
	}
	if err := os.Rename(tmpName, filepath.Join(outDir, name)); err != nil {
		return err
	}
	keep = true
	return nil
}
