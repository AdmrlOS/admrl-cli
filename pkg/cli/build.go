package cli

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/qdynamicsco/admrl-cli/internal/build"
	"github.com/qdynamicsco/admrl-cli/internal/onboard"
	"github.com/qdynamicsco/admrl-cli/pkg/api"
	"github.com/qdynamicsco/admrl-cli/pkg/ui"
	"github.com/qdynamicsco/admrl-cli/pkg/version"
	"github.com/qdynamicsco/admrl-core/api/container"
	"github.com/qdynamicsco/admrl-core/api/desired"
	"github.com/qdynamicsco/admrl-core/api/mediaindex"
	"github.com/qdynamicsco/admrl-core/api/standalone"
	"github.com/qdynamicsco/admrl-core/compose"
	"github.com/spf13/cobra"
)

// `admrl build` (spec standalone-build.md 1 and 5, addendum A): a compose
// file plus admiral.yaml become ISO or IMG media, without signing in. The
// compose file is resolved and translated here with admrl-core/compose; the
// released base media and agent come from the public media index, verified
// against release keys compiled into the CLI; the assembler embedded in the
// CLI (admrl-core media/assembler) pulls the images and writes the media,
// directly on a Linux host with the image tools, else in a tools container
// (docker or podman) built locally from public Debian packages.

// buildDeps are the seams of the build; tests replace them.
type buildDeps struct {
	// tools decides how the assembler runs (directly or in the local tools
	// image, built on first use with a note on log).
	tools  func(ctx context.Context, cacheDir string, p build.Purpose, log io.Writer) (build.Tools, error)
	runner func(t build.Tools, container string) build.Runner
	// checkRunner runs `board check`; out receives its stdout.
	checkRunner func(t build.Tools, container string, out io.Writer) build.Runner
	auth        func() build.AuthSources
	cacheDir    func() (string, error)
	http        *http.Client // index and downloads; nil = default
	keys        func(apiBase string) map[string]ed25519.PublicKey
	now         func() time.Time
	usageEnv    string
}

var defaultBuildDeps = buildDeps{
	tools: func(ctx context.Context, cacheDir string, p build.Purpose, log io.Writer) (build.Tools, error) {
		var verbose io.Writer
		if debugOn() {
			verbose = log
		}
		return build.PrepareTools(ctx, build.HostToolsEnv(cacheDir, log, verbose), p)
	},
	runner: func(t build.Tools, name string) build.Runner {
		return build.ExecRunner{Kill: killFor(t, name)}
	},
	checkRunner: func(t build.Tools, name string, out io.Writer) build.Runner {
		return build.ExecRunner{Kill: killFor(t, name), Stdout: out}
	},
	auth:     build.DefaultAuthSources,
	cacheDir: build.DefaultCacheDir,
	keys:     build.KeysFor,
	now:      time.Now,
	usageEnv: "ADMRL_BUILD_USAGE",
}

// killFor stops a tools container by name; a direct run has none (the
// runner signals the process).
func killFor(t build.Tools, name string) func() {
	if t.Engine == nil {
		return nil
	}
	return build.KillContainer(*t.Engine, name)
}

// buildTestDeps, when set, replaces defaultBuildDeps (tests).
var buildTestDeps *buildDeps

// isProductionAPI decides whether media get endpoints (tests replace it).
var isProductionAPI = build.IsProduction

func currentBuildDeps() buildDeps {
	if buildTestDeps != nil {
		return *buildTestDeps
	}
	return defaultBuildDeps
}

type buildFlags struct {
	file, board, compose, format, output string
	check                                bool
	apiURL, pairURL                      string
}

const buildLong = `Build installer or disk media from a docker compose file, without signing in. The media
boots or installs Admiral, starts the compose services from images stored on the media (no
network needed for that), and shows a pairing key on the console so the device can be
claimed in the dashboard later.

  admrl build [-f admiral.yaml] [--board ID] [--compose FILE] [--format iso|img] [-o FILE]
  admrl build --check
  admrl build boards

The compose file is translated exactly as the dashboard imports it; anything compose cannot
express goes in x-admrl in the compose file. admiral.yaml (read from the current directory
when -f is not given) holds the rest:

  board: x86                    # required; an id from 'admrl build boards'
  compose: docker-compose.yml   # default: compose.yaml, compose.yml, docker-compose.yaml,
                                #   docker-compose.yml, relative to admiral.yaml
  format: iso                   # default: the board's first format
  network:                      # the device's network configuration (dashboard keys)
    clientNetworks: [{ssid: plant, psk: ...}]
  telemetry: on                 # off: no metrics or logs until the device is claimed
  install:
    requireDiskEncryption: false
    requireTPM: false
  lan: true                     # false: no local mode (the device cannot be reached from here)
  devices: [192.168.1.40]       # optional addresses of the devices; default: found with mDNS
  root: lr_0123456789abcdef     # written by the first build; the build's key id
  board:                        # instead of 'board: x86': a custom device tree (Jetson-class IMG)
    base: nvidia-orin-nx-16gb-devkit
    dts: ./carrier.dts          # a file in this folder, or inline text with 'dts: |'
    modules: []                 # optional extra kernel modules

Unknown keys are errors. Flags override the file. Secret files, Secure Boot key enrolment,
recovery key escrow, updates, rollouts and remote access need a claimed device.

Local mode: the media carry the public half of a build key made on this machine on the first
build (stored in the config directory, never in this folder). 'admrl local trust' then finds the
device on your network, and shell, exec, cp, dev, 'state device' and 'local apply' work on it
by name with no account. Claiming the device ends this.

On Linux with e2fsprogs, btrfs-progs, mtools, xorriso and fdisk installed the build runs
directly. Elsewhere it runs in a container (Docker, or Podman when docker is not installed)
from a tools image admrl builds on first use from public Debian packages. The base media
and agent are downloaded once to your cache directory and checked against Admiral's
release signatures. Images are pulled with the credentials 'docker login' stored for
exactly the registries the compose file names.

Output: admiral-<board>-<compose name>.<format> beside the compose file (mode 0644), or -o
FILE. Progress goes to stderr, the output path to stdout. Exit codes: 0 ok, 1 error, 2
usage or admiral.yaml mistake, 130 interrupted.`

func (e *Env) buildCmd() *cobra.Command {
	var f buildFlags
	c := &cobra.Command{
		Use:   "build [-f admiral.yaml] [--board ID] [--compose FILE] [--format iso|img] [-o FILE]",
		Short: "build installer or disk media from a compose file (no sign-in)",
		Long:  buildLong,
		Example: lines(
			"  admrl build",
			"  admrl build --board x86 --compose docker-compose.yml --format iso",
			"  admrl build -f site/admiral.yaml -o /tmp/plant.img",
			"  admrl build --check",
			"  admrl build boards"),
		Args:        groupArgs,
		Annotations: map[string]string{annNoStore: "1"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			return e.build(cmd.Context(), &f)
		},
	}
	fs := c.Flags()
	fs.StringVarP(&f.file, "filename", "f", "", "admiral.yaml `file` (default ./admiral.yaml when present)")
	fs.StringVar(&f.board, "board", "", "board `id` from 'admrl build boards'")
	fs.StringVar(&f.compose, "compose", "", "compose `file` (default: as docker compose finds it)")
	fs.StringVar(&f.format, "format", "", "media `format`: iso or img (default: the board's first)")
	fs.StringVarP(&f.output, "output", "o", "", "output `file` (default admiral-<board>-<name>.<format> beside the compose file)")
	fs.BoolVar(&f.check, "check", false, "translate the compose file and print warnings and errors; write nothing")
	pf := c.PersistentFlags()
	pf.StringVar(&f.apiURL, "api", "", "API `URL`")
	pf.StringVar(&f.pairURL, "pair-url", "", "dashboard pairing `URL` written to non-production media")
	_ = pf.MarkHidden("api")
	_ = pf.MarkHidden("pair-url")
	enum(c, "format", mediaindex.FormatISO, mediaindex.FormatIMG)
	c.AddCommand(e.buildBoardsCmd(&f))
	return c
}

func (e *Env) buildBoardsCmd(parent *buildFlags) *cobra.Command {
	return &cobra.Command{
		Use:   "boards",
		Short: "list the boards admrl build can build, and their formats",
		Long: "Lists every board with released media. Boards marked 'no' need a board image that\n" +
			"standalone builds cannot include yet; build their media in the dashboard.",
		Example:     "  admrl build boards",
		Args:        posArgs(0, 0),
		Annotations: map[string]string{annNoStore: "1"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			return e.buildBoards(cmd.Context(), parent)
		},
	}
}

// buildAPI is the API base: --api, ADMRL_API_URL, ADMRL_API, Config.APIURL,
// production.
func (e *Env) buildAPI(f *buildFlags) string {
	for _, v := range []string{f.apiURL, os.Getenv("ADMRL_API_URL"), os.Getenv("ADMRL_API"), e.cfg.APIURL} {
		if v = strings.TrimSpace(v); v != "" {
			return strings.TrimRight(v, "/")
		}
	}
	return api.DefaultBaseURL
}

// publicClient is an API client for the public routes (no token).
func (e *Env) publicClient(f *buildFlags, d buildDeps) (*api.Client, error) {
	c, err := api.New(e.buildAPI(f), version.UserAgent())
	if err != nil {
		return nil, usageErr("%v", err)
	}
	if d.http != nil {
		c.HTTP = d.http
	}
	return c, nil
}

// publicGet fetches a public media route into out.
func publicGet(ctx context.Context, c *api.Client, path string, q url.Values, out any) error {
	resp, err := c.Raw(ctx, &api.Request{Method: http.MethodGet, Path: "/v1" + path, Query: q})
	if err != nil {
		var ae *api.Error
		if errors.As(err, &ae) {
			switch {
			case ae.Status == http.StatusNotFound && ae.Code == "":
				return fmt.Errorf("%s does not serve standalone media yet (GET /v1%s answered 404)", hostOnly(c.BaseURL), path)
			case ae.Code == mediaindex.ErrRateLimited:
				msg := "the media index is busy (rate limited)"
				if ae.RetryAfter > 0 {
					msg += fmt.Sprintf("; try again in %s", ae.RetryAfter.Round(time.Second))
				}
				return errors.New(msg)
			case ae.Code == mediaindex.ErrNoMedia || ae.Code == mediaindex.ErrInvalidRequest:
				return errors.New(ae.Message)
			}
		}
		return err
	}
	if err := json.Unmarshal(resp.Body, out); err != nil {
		return fmt.Errorf("the media index answer is not readable: %w", err)
	}
	return nil
}

// indexQuery asks the media index for board and format with the tagged
// signature lists on the board artifact; an older backend ignores the
// parameter and answers without them.
func indexQuery(board, format string) url.Values {
	return url.Values{"board": {board}, "format": {format}, "tagged_signatures": {"1"}}
}

func hostOnly(base string) string {
	if u, err := url.Parse(base); err == nil && u.Host != "" {
		return u.Host
	}
	return base
}

func (e *Env) fetchBoards(ctx context.Context, c *api.Client) (*mediaindex.Boards, error) {
	var b mediaindex.Boards
	if err := publicGet(ctx, c, mediaindex.PathBoards, nil, &b); err != nil {
		return nil, err
	}
	return &b, nil
}

func (e *Env) buildBoards(ctx context.Context, f *buildFlags) error {
	d := currentBuildDeps()
	c, err := e.publicClient(f, d)
	if err != nil {
		return err
	}
	b, err := e.fetchBoards(ctx, c)
	if err != nil {
		return err
	}
	st := e.style()
	rows := [][]string{{"BOARD", "NAME", "ARCH", "FORMATS", "STANDALONE", "NOTE"}}
	for _, x := range b.Boards {
		sa := "yes"
		if !x.Standalone {
			sa = "no"
		}
		rows = append(rows, []string{x.ID, x.Name, x.Architecture, strings.Join(x.Formats, ","), sa, x.Note})
	}
	if len(rows) == 1 {
		fmt.Fprintln(e.stderr, "No boards have released media.")
		return nil
	}
	return ui.Table(e.stdout, 2, rows, func(_, col int, cell string) string {
		if col == 4 && cell == "no" {
			return st.Dim(cell)
		}
		return cell
	})
}

// buildIn is the resolved input of a build.
type buildIn struct {
	cfg         *build.Config
	composePath string
	resolved    []byte
	result      *compose.ComposeResult
	set         *container.ServiceSet
	name        string
}

// prepare reads admiral.yaml and the compose file and translates it.
func (e *Env) buildPrepare(f *buildFlags) (*buildIn, error) {
	cfg, err := loadBuildConfig(f.file)
	if err != nil {
		return nil, err
	}
	if f.board != "" {
		if !mediaindex.ValidBoardID(f.board) {
			return nil, usageErr("--board %q is not a board id (see '%s build boards')", f.board, e.name())
		}
		cfg.Board = f.board
	}
	if f.format != "" {
		if !mediaindex.ValidFormat(f.format) {
			return nil, usageErr("--format must be iso or img")
		}
		cfg.Format = f.format
	}
	wd, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	path, err := build.FindCompose(f.compose, cfg, wd)
	if err != nil {
		return nil, usageErr("%v", err)
	}
	src, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("read the compose file: %w", err)
	}
	if len(strings.TrimSpace(string(src))) == 0 {
		return nil, fmt.Errorf("%s is empty", path)
	}
	shown := relToWD(path, wd)
	out, notes, err := resolveCompose(src, filepath.Dir(path), os.LookupEnv)
	st := ui.For(e.stderr, e.color)
	for _, n := range notes {
		fmt.Fprintln(e.stderr, st.Dim("note: "+n))
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", shown, err)
	}
	res, set, err := compose.Translate(out, compose.ComposeImportOptions{})
	in := &buildIn{cfg: cfg, composePath: path, resolved: out, result: res, set: set}
	if res != nil {
		e.printIssues(coreIssues(res.Warnings), coreIssues(res.Errors))
	}
	if err != nil {
		return in, fmt.Errorf("%s: %w", shown, err)
	}
	if !res.OK() {
		return in, fmt.Errorf("%s has %d error(s); nothing was built", shown, len(res.Errors))
	}
	if err := refuseSecrets(set); err != nil {
		return in, fmt.Errorf("%s: %w", shown, err)
	}
	in.name = composeName(res.Name, filepath.Dir(path))
	return in, nil
}

func relToWD(path, wd string) string {
	if r, err := filepath.Rel(wd, path); err == nil && !strings.HasPrefix(r, "..") {
		return r
	}
	return path
}

func loadBuildConfig(file string) (*build.Config, error) {
	path := file
	if path == "" {
		if _, err := os.Stat(build.ConfigFileName); err != nil {
			return &build.Config{}, nil
		}
		path = build.ConfigFileName
	}
	cfg, err := build.LoadConfig(path)
	var ce *build.ConfigError
	switch {
	case errors.As(err, &ce):
		return nil, &exitErr{code: exitUsage, err: err}
	case errors.Is(err, os.ErrNotExist):
		return nil, usageErr("%s does not exist", path)
	case err != nil:
		return nil, err
	}
	return cfg, nil
}

func coreIssues(in []compose.ComposeIssue) []composeIssue {
	out := make([]composeIssue, len(in))
	for i, x := range in {
		out[i] = composeIssue{Path: x.Path, Message: x.Message}
	}
	return out
}

// refuseSecrets: secret files need an organisation (contract 4, limits).
func refuseSecrets(set *container.ServiceSet) error {
	if set == nil {
		return nil
	}
	for _, s := range set.Services {
		if len(s.Secrets) > 0 {
			return fmt.Errorf("services.%s.secrets: secret files need a claimed device; build without them, claim the device, then upload the files in the dashboard", s.Name)
		}
	}
	if len(set.SecretFiles) > 0 {
		return errors.New("secret files need a claimed device; build without them, claim the device, then upload the files in the dashboard")
	}
	return nil
}

var nameUnsafe = regexp.MustCompile(`[^a-z0-9._-]+`)

// composeName is the compose project name: the file's name, else its
// directory's (as docker compose does), reduced to a safe file name part.
func composeName(name, dir string) string {
	if strings.TrimSpace(name) == "" {
		name = filepath.Base(dir)
	}
	n := strings.Trim(nameUnsafe.ReplaceAllString(strings.ToLower(name), "-"), "-._")
	if n == "" {
		n = "compose"
	}
	if len(n) > 64 {
		n = n[:64]
	}
	return n
}

func (e *Env) build(ctx context.Context, f *buildFlags) error {
	if f.check {
		for _, x := range []struct {
			set  bool
			name string
		}{{f.output != "", "-o"}, {f.apiURL != "", "--api"}, {f.pairURL != "", "--pair-url"}} {
			if x.set {
				return usageErr("%s does nothing with --check", x.name)
			}
		}
	}
	in, err := e.buildPrepare(f)
	if err != nil {
		return err
	}
	if f.check {
		images := desired.ImagesOf(in.set)
		fmt.Fprintf(e.stdout, "%s: ok, %d service(s), %d image(s)\n", relToWDMust(in.composePath), len(in.set.Services), len(images))
		return nil
	}
	if in.cfg.Board == "" {
		return usageErr("which board? set board: in admiral.yaml or pass --board (see '%s build boards')", e.name())
	}
	return e.buildMedia(ctx, f, in)
}

func relToWDMust(p string) string {
	wd, err := os.Getwd()
	if err != nil {
		return p
	}
	return relToWD(p, wd)
}

// buildMedia runs steps 3 to 6 of contract 5.
func (e *Env) buildMedia(ctx context.Context, f *buildFlags, in *buildIn) error {
	d := currentBuildDeps()
	st := ui.For(e.stderr, e.color)
	base := e.buildAPI(f)
	c, err := e.publicClient(f, d)
	if err != nil {
		return err
	}
	prod := isProductionAPI(base)
	var endpoints *standalone.Endpoints
	if !prod {
		endpoints, err = deviceEndpoints(base, f.pairURL)
		if err != nil {
			return err
		}
	} else if f.pairURL != "" {
		return usageErr("--pair-url is only for a non-production --api")
	}

	// The tools first: nothing is downloaded on a host that cannot build.
	cacheDir, err := d.cacheDir()
	if err != nil {
		return err
	}
	tools, err := d.tools(ctx, cacheDir, build.PurposeAssemble, e.stderr)
	if err != nil {
		return err
	}

	boards, err := e.fetchBoards(ctx, c)
	if err != nil {
		return err
	}
	var board *mediaindex.Board
	for i := range boards.Boards {
		if boards.Boards[i].ID == in.cfg.Board {
			board = &boards.Boards[i]
		}
	}
	switch {
	case board == nil:
		return fmt.Errorf("no released media for board %q; run '%s build boards' for the list", in.cfg.Board, e.name())
	case !board.Standalone && in.cfg.DTS == "": // board.dts builds bring their own board
		note := board.Note
		if note == "" {
			note = "it cannot be built standalone yet"
		}
		return fmt.Errorf("board %s: %s", board.ID, note)
	}
	format := in.cfg.Format
	if format == "" {
		if len(board.Formats) == 0 {
			return fmt.Errorf("board %s has no released media", board.ID)
		}
		format = board.Formats[0]
	}
	// A disk image carries the compose app in its main partition, and the
	// first boot that encrypts main refuses to wipe a preload: the device
	// would stop at boot. The ISO installer encrypts first and preloads after.
	if format == mediaindex.FormatIMG && in.cfg.Install.RequireDiskEncryption {
		return usageErr("install.requireDiskEncryption needs --format iso: a disk image preloads the compose app in the partition its first boot would encrypt")
	}

	var idx mediaindex.Index
	if err := publicGet(ctx, c, mediaindex.PathIndex, indexQuery(board.ID, format), &idx); err != nil {
		return err
	}
	if err := build.VerifyIndex(&idx, board.ID, format, d.keys(base), d.now()); err != nil {
		return err
	}

	desired.StampRequires(in.set)
	if len(idx.Features) == 0 {
		if debugOn() {
			fmt.Fprintln(e.stderr, st.Dim("debug: the media index lists no agent features (unknown); the feature check is skipped"))
		}
	} else if err := desired.CheckSetFeatures(*in.set, idx.Features); err != nil {
		var ue *desired.UnsupportedFeaturesError
		if errors.As(err, &ue) {
			return fmt.Errorf("the agent in the %s media (version %s) cannot run this compose file: %s", board.ID, idx.AgentVersion, strings.TrimPrefix(ue.Error(), "unsupported agent features: "))
		}
		return err
	}

	outPath, err := outputPath(f.output, in, board.ID, format)
	if err != nil {
		return err
	}
	usageOn := !strings.EqualFold(strings.TrimSpace(os.Getenv(d.usageEnv)), "off")
	seed := makeSeed(in, board.ID, usageOn)
	spec := &standalone.BuildSpec{
		Version: standalone.SpecVersion, Board: board.ID, Target: idx.Target, Architecture: idx.Architecture, Format: format,
		BaseMedia: standalone.File{Name: "base." + format, SHA256: idx.Media.SHA256},
		Agent:     standalone.File{Name: "agent", SHA256: idx.Agent.SHA256}, AgentVersion: idx.AgentVersion,
		Seed: seed, InstallPolicy: in.cfg.InstallPolicy(), Endpoints: endpoints,
		Output: filepath.Base(outPath),
	}
	if !buildOutputName.MatchString(spec.Output) {
		spec.Output = fmt.Sprintf("admiral-%s-%s.%s", board.ID, in.name, format)
	}
	var boardFiles *boardFilesOut
	if format == mediaindex.FormatIMG {
		if boardFiles, err = e.buildBoardFiles(ctx, f, d, c, in, &idx); err != nil {
			return err
		}
		if boardFiles != nil {
			spec.BoardFiles = boardFiles.spec
		}
	} else if in.cfg.DTS != "" {
		return usageErr("board.dts builds need --format img (an ISO installs a stock board)")
	}
	if in.cfg.LocalOn() {
		if spec.LocalRoot, err = e.buildRoot(in.cfg, f.file); err != nil {
			return err
		}
	}
	if err := spec.Validate(); err != nil {
		return fmt.Errorf("internal: %w", err)
	}

	// Download (or reuse) the verified base media and agent.
	cache := &build.Cache{Dir: cacheDir, HTTP: d.http}
	fmt.Fprintf(e.stderr, "%s %s %s, Admiral %s, agent %s\n", st.Bold("Building"), board.ID, format, idx.SystemVersion, idx.AgentVersion)
	mediaFile, err := cache.Get(ctx, idx.Media.URL, idx.Media.SHA256, idx.Media.Size, e.downloadProgress("base media"))
	if err != nil {
		return fmt.Errorf("download the base media: %w", build.ClassifyDownload(err, build.ReleaseRef{Board: board.ID, Format: format, What: "media", Version: idx.SystemVersion, Expires: idx.Expires}, d.now()))
	}
	agentFile, err := cache.Get(ctx, idx.Agent.URL, idx.Agent.SHA256, idx.Agent.Size, e.downloadProgress("agent"))
	if err != nil {
		return fmt.Errorf("download the agent: %w", build.ClassifyDownload(err, build.ReleaseRef{Board: board.ID, Format: format, What: "agent", Version: idx.AgentVersion, Expires: idx.Expires}, d.now()))
	}

	// IN: a fresh directory beside the cache (hard links work there).
	inW, err := build.NewWorkDir(filepath.Dir(cacheDir), "build-", "in", 0o755)
	if err != nil {
		return err
	}
	defer inW.Close()
	inDir := inW.Mount
	if err := build.LinkOrCopy(mediaFile, filepath.Join(inDir, spec.BaseMedia.Name)); err != nil {
		return err
	}
	if err := build.LinkOrCopy(agentFile, filepath.Join(inDir, spec.Agent.Name)); err != nil {
		return err
	}
	if boardFiles != nil {
		for name, src := range boardFiles.files {
			if err := build.LinkOrCopy(src, filepath.Join(inDir, name)); err != nil {
				return err
			}
		}
	}
	specJSON, err := json.MarshalIndent(spec, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(inDir, "build.json"), specJSON, 0o644); err != nil { // #nosec G306 -- inside the 0700 work directory; the container reads it
		return err
	}
	// OUT: a fresh directory beside the output, so the result is renamed
	// into place whole.
	outW, err := build.NewWorkDir(filepath.Dir(outPath), ".admrl-build-", "out", 0o777)
	if err != nil {
		return fmt.Errorf("output directory: %w", err)
	}
	defer outW.Close()
	outDir := outW.Mount

	auth, notes := build.ResolveAuth(ctx, build.Registries(desired.ImagesOf(in.set)), d.auth())
	for _, n := range notes {
		fmt.Fprintln(e.stderr, st.Dim("note: "+n))
	}
	authJSON, err := json.Marshal(auth)
	if err != nil {
		return err
	}

	// A direct run assembles in a scratch directory beside the cache (a
	// container works on its tmpfs).
	scratchW, err := build.NewWorkDir(filepath.Dir(cacheDir), "build-", "scratch", 0o700)
	if err != nil {
		return err
	}
	defer scratchW.Close()

	name := "admrl-build-" + randHex(6)
	argv := tools.AssembleArgv(name, inDir, outDir, scratchW.Mount, build.TmpfsSize(idx.Media.Size, len(desired.ImagesOf(in.set))))
	if debugOn() {
		fmt.Fprintln(e.stderr, st.Dim("debug: "+strings.Join(argv, " ")))
	}
	r := &build.Renderer{W: e.stderr, TTY: isTerminal(e.stderr), Dim: st.Dim}
	code, runErr := d.runner(tools, name).Run(ctx, argv, authJSON, r.Line)
	r.Finish()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if runErr != nil {
		return fmt.Errorf("run the build tools: %w", runErr)
	}
	if code != 0 {
		return buildFailure(tools, code, r)
	}
	built := filepath.Join(outDir, spec.Output)
	if fi, err := os.Stat(built); err != nil || !fi.Mode().IsRegular() {
		return fmt.Errorf("the image tools finished but wrote no %s", spec.Output)
	}
	if err := os.Rename(built, outPath); err != nil {
		return err
	}
	// The assembler writes 0644; a rootful engine leaves the file owned by
	// root, where chmod fails and the mode is already right.
	_ = os.Chmod(outPath, 0o644) // #nosec G302 -- media is meant to be shared and flashed
	fmt.Fprintln(e.stdout, outPath)
	e.telemetryLines(in.cfg.TelemetryOn(), usageOn)
	if spec.BoardFiles != nil {
		fmt.Fprintf(e.stderr, "Write this image with the nvidia-flash-tools host installer (board family %s); it takes the board from the image.\n", in.cfg.Board)
	}
	if spec.LocalRoot != nil {
		fmt.Fprintf(e.stderr, "local: once the device is on your network, run '%s local trust' in this folder to reach it.\n", e.name())
	}
	return nil
}

var buildOutputName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,200}$`)

// outputPath is -o, else admiral-<board>-<name>.<format> beside the
// compose file.
func outputPath(flag string, in *buildIn, board, format string) (string, error) {
	if flag != "" {
		p, err := filepath.Abs(flag)
		if err != nil {
			return "", err
		}
		if fi, err := os.Stat(p); err == nil && fi.IsDir() {
			return "", usageErr("-o %s is a directory; give a file name", flag)
		}
		if _, err := os.Stat(filepath.Dir(p)); err != nil {
			return "", usageErr("-o %s: the directory does not exist", flag)
		}
		return p, nil
	}
	return filepath.Join(filepath.Dir(in.composePath), fmt.Sprintf("admiral-%s-%s.%s", board, in.name, format)), nil
}

// deviceEndpoints are the endpoints written to non-production media.
func deviceEndpoints(base, pair string) (*standalone.Endpoints, error) {
	u, err := url.Parse(base)
	if err != nil {
		return nil, usageErr("invalid --api %q", base)
	}
	if pair == "" && strings.EqualFold(u.Hostname(), build.StagingAPIHost) {
		pair = build.StagingPairURL
	}
	if pair == "" {
		return nil, usageErr("media for %s need --pair-url (the dashboard's device pairing page)", u.Host)
	}
	return &standalone.Endpoints{API: strings.TrimRight(base, "/") + "/v1/device-auth/v2", Pair: pair}, nil
}

// makeSeed is the seed of the media (api/desired Seed).
func makeSeed(in *buildIn, board string, usageOn bool) desired.Seed {
	// The device console shows the set's configuration name; without it
	// the dashboard reads "Starting".
	set := *in.set
	set.ConfigurationName = in.name
	s := desired.Seed{
		Version: desired.SeedVersion,
		Bundle:  desired.Bundle{Source: desired.SourceSeed, Services: &set},
		Compose: string(in.resolved),
		Network: in.cfg.Network,
		Build:   &desired.SeedBuild{Tool: "admrl build", ToolVersion: version.Version, Board: board, ComposeName: in.name},
	}
	metrics := in.cfg.TelemetryOn()
	if !metrics || !usageOn {
		t := &desired.TelemetryPolicy{}
		if !metrics {
			t.MetricsAndLogs = boolPtr(false)
		}
		if !usageOn {
			t.Usage = boolPtr(false)
		}
		s.Bundle.System = &desired.SystemSpec{Policy: &desired.DevicePolicy{Telemetry: t}}
	}
	return s
}

func boolPtr(b bool) *bool { return &b }

// telemetryLines say what the device sends before it is claimed (contract 2.1).
func (e *Env) telemetryLines(metrics, usage bool) {
	if metrics {
		fmt.Fprintln(e.stderr, "telemetry: on: the device sends metrics, logs (kernel, agent, workload) and custom workload metrics to Admiral; 'telemetry: off' in admiral.yaml stops them until it is claimed")
	} else {
		fmt.Fprintln(e.stderr, "telemetry: off: the device sends no metrics or logs until it is claimed")
	}
	if usage {
		fmt.Fprintln(e.stderr, "usage: on: the device sends lifecycle events, hardware and OS specifications (serial numbers, MAC and IP addresses, hostname) and its state (agent and OS version, board, workload status, image references) to Admiral")
	} else {
		fmt.Fprintln(e.stderr, "usage: off: the device sends no events, specifications or state until it is claimed")
	}
}

// downloadProgress renders a cache download on stderr.
func (e *Env) downloadProgress(what string) func(done, total int64) {
	tty := isTerminal(e.stderr)
	lastPct := -1
	return func(done, total int64) {
		pct := int(done * 100 / max(total, 1))
		if pct == lastPct {
			return
		}
		first := lastPct < 0
		lastPct = pct
		switch {
		case tty:
			fmt.Fprintf(e.stderr, "\r\x1b[Kdownloading %s %3d%%  %s of %s", what, pct, onboard.HumanBytes(done), onboard.HumanBytes(total))
			if done >= total {
				fmt.Fprintln(e.stderr)
			}
		case first && done >= total:
			fmt.Fprintf(e.stderr, "%s: cached (%s)\n", what, onboard.HumanBytes(total))
		case first:
			fmt.Fprintf(e.stderr, "downloading %s (%s)\n", what, onboard.HumanBytes(total))
		}
	}
}

// buildFailure explains a non-zero exit of the tools container.
func buildFailure(t build.Tools, code int, r *build.Renderer) error {
	if p := r.Failure(); p != nil {
		what := map[string]string{
			"spec": "the build spec was refused", "pull": "an image could not be pulled",
			"media": "the base media or agent did not verify", "assemble": "assembly failed", "output": "the output could not be written",
		}[p.Code]
		if what == "" {
			what = "the build failed"
		}
		msg := what + ": " + p.Message
		if p.Code == "pull" {
			msg += "\nhint: for a private registry run 'docker login <registry>' first; credentials are passed to the build for the registries the compose file names"
		}
		return errors.New(msg)
	}
	tail := strings.Join(r.EngineLines(), "; ")
	switch {
	case t.Engine != nil && (code == 125 || code == 126 || code == 127):
		msg := fmt.Sprintf("%s could not run the build tools (%s, exit %d)", t.Engine.Name, t.Image, code)
		if tail != "" {
			msg += ": " + tail
		}
		return errors.New(msg)
	}
	msg := fmt.Sprintf("the build tools exited with status %d", code)
	if tail != "" {
		msg += ": " + tail
	}
	return errors.New(msg)
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprint(time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}
