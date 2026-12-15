package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/qdynamicsco/admrl-cli/internal/build"
	"github.com/qdynamicsco/admrl-cli/internal/localstore"
	"github.com/qdynamicsco/admrl-cli/pkg/api"
	"github.com/qdynamicsco/admrl-core/api/localmode"
	"github.com/qdynamicsco/admrl-core/api/mediaindex"
	"github.com/qdynamicsco/admrl-core/api/state"
	"github.com/qdynamicsco/admrl-core/api/updates"
	"github.com/spf13/cobra"
)

// Waiting for a board try to finish (tests shorten both).
var (
	tryPoll    = 3 * time.Second
	tryTimeout = 10 * time.Minute
)

// boardIndex fetches and verifies the family image index of the folder's
// base board: it carries the release's DT SDK and the base board's own
// artifact (the reference the validator compares against).
func (e *Env) boardIndex(ctx context.Context, f *buildFlags, d buildDeps, c *api.Client, board string) (*mediaindex.Index, error) {
	var idx mediaindex.Index
	if err := publicGet(ctx, c, mediaindex.PathIndex, indexQuery(board, mediaindex.FormatIMG), &idx); err != nil {
		return nil, err
	}
	if err := build.VerifyIndex(&idx, board, mediaindex.FormatIMG, d.keys(e.apiFor(f.apiURL)), d.now()); err != nil {
		return nil, err
	}
	return &idx, nil
}

type boardFlags struct {
	file, board string
	devices     stringList
	buildFlags  // --api
	df          docFlags
	trustNew    bool
	hf          *heldFlags // board try in the cloud
}

// folderConfig loads admiral.yaml for a board command and checks it has a
// device tree.
func (e *Env) folderConfig(file string) (*build.Config, error) {
	cfg, err := loadBuildConfig(file)
	if err != nil {
		return nil, err
	}
	if cfg.Path == "" {
		return nil, usageErr("no admiral.yaml here: run this in the build folder, or pass -f")
	}
	if cfg.DTS == "" || cfg.Board == "" {
		return nil, usageErr("%s has no board: {base: ..., dts: ...}: a board command needs a device tree source", relPath(cfg.Path))
	}
	return cfg, nil
}

// ---- board check ----

func (e *Env) boardCheck(ctx context.Context, f *boardFlags) error {
	cfg, err := e.folderConfig(f.file)
	if err != nil {
		return err
	}
	src, err := build.CollectDTS(cfg)
	if err != nil {
		return usageErr("%v", err)
	}
	d := currentBuildDeps()
	cacheDir, err := d.cacheDir()
	if err != nil {
		return err
	}
	tools, err := d.tools(ctx, cacheDir, build.PurposeBoardCheck, e.stderr)
	if err != nil {
		return err
	}
	c, err := e.publicClient(&f.buildFlags, d)
	if err != nil {
		return err
	}
	idx, err := e.boardIndex(ctx, &f.buildFlags, d, c, cfg.Board)
	if err != nil {
		return err
	}
	if idx.BoardSDK == nil || len(idx.BoardArtifact) == 0 {
		return fmt.Errorf("board %s has no device tree SDK in release %s: board check works for boards on a family image (Jetson-class)", cfg.Board, idx.SystemVersion)
	}
	var ref updates.BoardArtifact
	if err := json.Unmarshal(idx.BoardArtifact, &ref); err != nil || ref.URL == "" {
		return errors.New("the media index's board artifact is not readable")
	}
	cache := &build.Cache{Dir: cacheDir, HTTP: d.http}
	fmt.Fprintf(e.stderr, "board: checking %s against %s release %s\n", src.Top, cfg.Board, idx.SystemVersion)
	sdk, err := cache.Get(ctx, idx.BoardSDK.URL, idx.BoardSDK.SHA256, idx.BoardSDK.Size, e.downloadProgress("device tree SDK"))
	if err != nil {
		return fmt.Errorf("download the device tree SDK: %w", err)
	}
	refDTB, err := cache.Get(ctx, ref.URL, ref.SHA256, ref.Size, nil)
	if err != nil {
		return fmt.Errorf("download the reference device tree: %w", err)
	}
	inW, err := build.NewWorkDir(filepath.Dir(cacheDir), "check-", "in", 0o755)
	if err != nil {
		return err
	}
	defer inW.Close()
	if err := build.LinkOrCopy(sdk, filepath.Join(inW.Mount, "sdk.tar.gz")); err != nil {
		return err
	}
	if err := build.LinkOrCopy(refDTB, filepath.Join(inW.Mount, "ref.dtb")); err != nil {
		return err
	}
	for _, sf := range src.Files {
		p := filepath.Join(inW.Mount, "src", filepath.FromSlash(sf.Path))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil { // #nosec G301 -- read by the unprivileged container user
			return err
		}
		if err := os.WriteFile(p, []byte(sf.Content), 0o644); err != nil { // #nosec G306 -- as above
			return err
		}
	}
	// MkdirAll honours the umask: widen every directory the container reads.
	_ = filepath.WalkDir(inW.Mount, func(p string, de os.DirEntry, err error) error {
		if err == nil && de.IsDir() {
			_ = os.Chmod(p, 0o755) // #nosec G302 -- see above
		}
		return nil
	})
	var out bytes.Buffer
	name := "admrl-check-" + randHex(6)
	argv := tools.CheckArgv(name, inW.Mount, inW.Root, idx.BoardSDK.SHA256, src.Top, cfg.Board, cfg.Modules)
	r := &build.Renderer{W: e.stderr, TTY: false}
	code, runErr := d.checkRunner(tools, name, &out).Run(ctx, argv, nil, r.Line)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if runErr != nil {
		return fmt.Errorf("run the build tools: %w", runErr)
	}
	var rep boardReport
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &rep); err != nil || len(rep.Checks) == 0 {
		return fmt.Errorf("the check tool answered no report (exit %d); %s", code, strings.Join(r.EngineLines(), "; "))
	}
	e.printReport(&rep)
	if n := rep.failing(); n > 0 {
		fmt.Fprintf(e.stderr, "%s: %d check(s) failed\n", e.name(), n)
		return errSilent{code: 1}
	}
	fmt.Fprintln(e.stderr, "ok: the device tree passes every check")
	return nil
}

// ---- board try ----

// deviceRunning is the base release a local device runs, from its status.
func statusRootfs(b []byte) (string, *state.DeviceState) {
	var st state.DeviceState
	if err := cbor.Unmarshal(b, &st); err != nil {
		if json.Unmarshal(b, &st) != nil {
			return "", nil
		}
	}
	if st.System == nil {
		return "", &st
	}
	return st.System.Versions.RootfsVersion, &st
}

func (e *Env) boardTry(cmd *cobra.Command, f *boardFlags, arg string) error {
	ctx := cmd.Context()
	cfg, err := e.folderConfig(f.file)
	if err != nil {
		return err
	}
	src, err := build.CollectDTS(cfg)
	if err != nil {
		return usageErr("%v", err)
	}
	if f.board != "" {
		return e.boardTryCloud(ctx, f, cfg, src, arg)
	}
	t, err := e.localPick(arg, cfg.Root)
	if err != nil {
		return err
	}
	s, err := t.connect(ctx)
	if errors.Is(err, errLocalClaimed) {
		return fmt.Errorf("%s: its organisation owns the board now: '%s board try %s --board <board id>' (needs 'admrl login')", claimedMsg(t.dev.Name), e.name(), t.dev.Name)
	}
	if err != nil {
		return err
	}
	defer s.Close()
	raw, err := rawOp(ctx, s, localmode.OpStatus, nil)
	if err != nil {
		return err
	}
	base, _ := statusRootfs(raw)
	if base == "" {
		return errors.New("the device did not report its OS version: a board try needs it")
	}
	c, err := e.publicClient(&f.buildFlags, currentBuildDeps())
	if err != nil {
		return err
	}
	b, err := e.openBuildBoard(ctx, c, cfg)
	if err != nil {
		return err
	}
	fmt.Fprintf(e.stderr, "board: uploading %s as a dev revision for %s\n", src.Top, t.dev.Name)
	rev, err := b.upload(ctx, cfg, src, true, []string{t.dev.ID})
	if err != nil {
		return err
	}
	// The artifact goes to the device as is, and agents that predate the
	// tagged lists refuse them in the dispatch tuple: ask without them.
	rev, err = b.wait(ctx, rev.Revision, base, false)
	if err != nil {
		return err
	}
	if len(rev.Artifact) == 0 {
		return fmt.Errorf("revision %d is ready, but has no device tree for OS release %s that %s runs yet: try again in a few minutes", rev.Revision, base, t.dev.Name)
	}
	a, dtb, sig, err := e.artifactFiles(ctx, currentBuildDeps(), rev.Artifact)
	if err != nil {
		return err
	}
	dtbB, err := os.ReadFile(dtb) // #nosec G304 -- our cache
	if err != nil {
		return err
	}
	sigB, err := os.ReadFile(sig) // #nosec G304 -- our cache
	if err != nil {
		return err
	}
	if err := localOp(ctx, s, localmode.OpBoardTry, localmode.BoardTry{Artifact: rev.Artifact, DTB: dtbB, BootSignature: sigB}, nil); err != nil {
		return err
	}
	_ = s.Close()
	fmt.Fprintf(e.stderr, "board: %s is trial-booting revision %d of %s (it restarts, then keeps the board or falls back)\n", t.dev.Name, a.Revision, a.BoardID)
	return e.waitLocalTry(ctx, t, a.Revision)
}

// waitLocalTry polls the device until the trial has an outcome and prints it.
func (e *Env) waitLocalTry(ctx context.Context, t *localTarget, rev uint32) error {
	deadline := time.Now().Add(tryTimeout)
	var last *localmode.BoardDiff
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(tryPoll):
		}
		s, _, err := t.dial(ctx)
		if err != nil {
			if errors.Is(err, errLocalClaimed) {
				return fmt.Errorf("%s: %s", t.dev.Name, claimedMsg(t.dev.Name))
			}
			continue // restarting
		}
		var diff localmode.BoardDiff
		err = localOp(ctx, s, localmode.OpBoardDiff, nil, &diff)
		_ = s.Close()
		if err != nil {
			continue
		}
		last = &diff
		if diff.Revision == rev && diff.Outcome != "pending" && diff.Outcome != "" {
			return e.printBoardDiff(&diff)
		}
	}
	if last != nil {
		_ = e.printBoardDiff(last)
	}
	return fmt.Errorf("no outcome from %s after %s: it may still be booting; '%s board try' reports again, or check its console", t.dev.Name, tryTimeout, e.name())
}

func (e *Env) printBoardDiff(d *localmode.BoardDiff) error {
	st := e.style()
	switch d.Outcome {
	case "committed":
		fmt.Fprintf(e.stdout, "revision %d: %s\n", d.Revision, st.Green("booted and kept"))
	case "refused":
		// The device refused the try before installing anything.
		fmt.Fprintf(e.stdout, "revision %d: %s (%s)\n", d.Revision, st.Red("refused by the device"), d.Reason)
		return errSilent{code: 1}
	default:
		fmt.Fprintf(e.stdout, "revision %d: %s", d.Revision, st.Red("rolled back"))
		if d.Reason != "" {
			fmt.Fprintf(e.stdout, " (%s)", d.Reason)
		}
		fmt.Fprintln(e.stdout)
	}
	for _, g := range []struct {
		title string
		list  []string
	}{{"added hardware", d.Added}, {"removed hardware", d.Removed}, {"probe problems", d.Probe}} {
		if len(g.list) == 0 {
			continue
		}
		fmt.Fprintf(e.stdout, "%s:\n", g.title)
		for _, l := range g.list {
			fmt.Fprintf(e.stdout, "  %s\n", l)
		}
	}
	if len(d.Added)+len(d.Removed)+len(d.Probe) == 0 {
		fmt.Fprintln(e.stdout, "no hardware changes, no probe problems")
	}
	if d.Outcome != "committed" {
		return errSilent{code: 1}
	}
	return nil
}

// ---- cloud board try (an organisation's custom board) ----

func (e *Env) boardTryCloud(ctx context.Context, f *boardFlags, cfg *build.Config, src *build.DTSSource, arg string) error {
	if arg == "" {
		return usageErr("name the device: %s board try <device> --board %s", e.name(), f.board)
	}
	c, err := e.docClient(&f.df)
	if err != nil {
		return err
	}
	id, err := resolve(ctx, c, "devices", strings.TrimSuffix(arg, ".admrl"))
	if err != nil {
		return err
	}
	body, _ := json.Marshal(map[string]any{"mode": "dts", "top_level": src.Top, "files": src.Files, "extra_modules": cfg.Modules, "dev": true, "devices": []string{id}, "make_current": false})
	bp := "/v1/boards/" + url.PathEscape(f.board)
	resp, err := c.Raw(ctx, &api.Request{Method: http.MethodPost, Path: bp + "/revisions", Body: body})
	if err != nil {
		return docAPIError(err, "upload the board source")
	}
	rev, err := newestRevision(resp.Body)
	if err != nil {
		return err
	}
	fmt.Fprintf(e.stderr, "board: validating and signing revision %d...\n", rev)
	deadline := time.Now().Add(revisionTimeout)
	for {
		resp, err := c.Raw(ctx, &api.Request{Method: http.MethodGet, Path: bp})
		if err != nil {
			return docAPIError(err, "read the board")
		}
		status, report := revisionStatus(resp.Body, rev)
		if status == localmode.RevisionFailed {
			return e.failedRevision(report)
		}
		if status == localmode.RevisionReady {
			break
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("revision %d is still validating: run the command again later", rev)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(revisionPoll):
		}
	}
	// Ready means validated on the first base release; the artifact for the
	// release this device runs may still be compiling (catch-up), so a
	// board_artifact_pending answer waits like validation does.
	tb, _ := json.Marshal(map[string]string{"device_id": id})
	for {
		_, err := c.Raw(ctx, &api.Request{Method: http.MethodPost, Path: fmt.Sprintf("%s/revisions/%d/try", bp, rev), Body: tb})
		var ae *api.Error
		if err == nil {
			break
		}
		req := &heldReq{what: fmt.Sprintf("try board %s revision %d on device %s", f.board, rev, arg), device: id, match: matchBoardTry(f.board, rev, id)}
		if ok, herr := e.held(ctx, c, f.hf, req, err); ok {
			if herr != nil || f.hf.jsonOut() {
				return herr
			}
			break // approved here: follow the trial boot
		}
		if !errors.As(err, &ae) || ae.Code != "board_artifact_pending" || time.Now().After(deadline) {
			return docAPIError(err, "send the board try")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(revisionPoll):
		}
	}
	fmt.Fprintf(e.stderr, "board: %s is trial-booting revision %d (it restarts, then keeps the board or falls back)\n", arg, rev)
	deadline = time.Now().Add(tryTimeout)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(tryPoll):
		}
		resp, err := c.Raw(ctx, &api.Request{Method: http.MethodGet, Path: "/v1/devices/" + url.PathEscape(id) + "/state"})
		if err != nil {
			continue
		}
		// GET /devices/{id}/state answers {device, summary, state: DeviceState}.
		var st struct {
			State struct {
				BoardTry *localmode.BoardDiff `json:"boardTry"`
			} `json:"state"`
		}
		if json.Unmarshal(api.Unwrap(resp.Body), &st) != nil {
			continue
		}
		if bt := st.State.BoardTry; bt != nil && bt.Revision == rev && bt.Outcome != "pending" && bt.Outcome != "" {
			return e.printBoardDiff(bt)
		}
	}
	return fmt.Errorf("no outcome from %s after %s: '%s state device %s' shows boardTry when it arrives", arg, tryTimeout, e.name(), arg)
}

// newestRevision reads the revision a revision upload made from the enveloped board view.
func newestRevision(raw []byte) (uint32, error) {
	var v struct {
		Revision  uint32 `json:"revision"`
		Revisions []struct {
			Revision uint32 `json:"revision"`
		} `json:"revisions"`
	}
	if json.Unmarshal(api.Unwrap(raw), &v) != nil {
		return 0, errors.New("upload the board source: the answer is not readable")
	}
	n := v.Revision
	for _, r := range v.Revisions {
		n = max(n, r.Revision)
	}
	if n == 0 {
		return 0, errors.New("upload the board source: the answer names no revision")
	}
	return n, nil
}

// revisionStatus is the status of revision n of an enveloped board view; a
// failed revision's report is the board's validation.
func revisionStatus(raw []byte, n uint32) (string, json.RawMessage) {
	var v struct {
		Revisions []struct {
			Revision uint32 `json:"revision"`
			Status   string `json:"status"`
		} `json:"revisions"`
		Validation json.RawMessage `json:"validation"`
	}
	if json.Unmarshal(api.Unwrap(raw), &v) != nil {
		return "", nil
	}
	for _, r := range v.Revisions {
		if r.Revision == n {
			return r.Status, v.Validation
		}
	}
	return "", nil
}

// ---- board promote ----

func (e *Env) boardPromote(cmd *cobra.Command, f *boardFlags, rev string) error {
	ctx := cmd.Context()
	var n uint32
	if _, err := fmt.Sscanf(rev, "%d", &n); err != nil || n == 0 {
		return usageErr("%q is not a revision number", rev)
	}
	if f.board != "" {
		c, err := e.docClient(&f.df)
		if err != nil {
			return err
		}
		if _, err := c.Raw(ctx, &api.Request{Method: http.MethodPost, Path: fmt.Sprintf("/v1/boards/%s/revisions/%d/promote", url.PathEscape(f.board), n)}); err != nil {
			return docAPIError(err, "promote the revision")
		}
		fmt.Fprintf(e.stderr, "Promoted: a normal revision of %s is being validated and signed; fielded devices get it through rollouts.\n", f.board)
		return nil
	}
	cfg, err := e.folderConfig(f.file)
	if err != nil {
		return err
	}
	c, err := e.publicClient(&f.buildFlags, currentBuildDeps())
	if err != nil {
		return err
	}
	b, err := e.openBuildBoard(ctx, c, cfg)
	if err != nil {
		return err
	}
	resp, err := signedDo(ctx, c, b.key, false, http.MethodPost, b.path(n, "/promote"), nil, nil)
	if err != nil {
		return e.buildAPIError(err, "promote the revision")
	}
	var r localmode.Revision
	if json.Unmarshal(resp.Body, &r) != nil || r.Revision == 0 {
		return errors.New("promote the revision: the answer is not readable")
	}
	if _, err := b.wait(ctx, r.Revision, "", true); err != nil {
		return err
	}
	// The next 'admrl build' puts this revision on media; remember it.
	boards := b.st.Boards(b.root.KID)
	rec := boards[b.base+"/"+b.name]
	rec.SourceSHA, rec.Revision = "", r.Revision
	boards[b.base+"/"+b.name] = rec
	_ = b.st.SaveBoards(b.root.KID, boards)
	fmt.Fprintf(e.stderr, "Promoted dev revision %d to normal revision %d. Unclaimed devices get it with their next OS update; new media carry it.\n", n, r.Revision)
	return nil
}

func (e *Env) boardGroup() *cobra.Command {
	var f boardFlags
	bind := func(c *cobra.Command, cloud bool) {
		c.Flags().StringVarP(&f.file, "filename", "f", "", "admiral.yaml `file` (default ./admiral.yaml)")
		c.PersistentFlags().StringVar(&f.apiURL, "api", "", "API `URL`")
		_ = c.PersistentFlags().MarkHidden("api")
		if cloud {
			c.Flags().StringVar(&f.board, "board", "", "an organisation's custom board `id`: use the cloud (needs 'admrl login') instead of the build key")
			f.df.bind(c.Flags(), flagOrg|flagNoLogin)
		}
	}
	check := &cobra.Command{
		Use:   "check [-f admiral.yaml]",
		Short: "run the board validator on the folder's device tree, offline",
		Long: lines("Runs the checks the platform runs before it signs a device tree (V1 to V11: syntax, compatible strings against the",
			"base kernel, nodes only boot firmware can change, size) with the build tools (as 'admrl build' runs them: directly",
			"on Linux as a non-root user with python3, else in the tools container), against the DT SDK of the current release",
			"for board.base. The SDK is downloaded once to the cache; the check itself needs no network. Exit 1 when a check",
			"fails."),
		Example:     lines("  admrl board check", "  admrl board check -f site/admiral.yaml"),
		Args:        posArgs(0, 0),
		Annotations: map[string]string{annNoStore: "1"},
		RunE:        func(cmd *cobra.Command, _ []string) error { return e.boardCheck(cmd.Context(), &f) },
	}
	bind(check, false)
	try := &cobra.Command{
		Use:   "try [<device>] [--board ID] [-f admiral.yaml]",
		Short: "install the folder's device tree on one device for a trial boot",
		Long: lines("Uploads the source as a dev revision bound to the device (valid 30 days, never rolled out), waits for it to be",
			"signed, installs it (the device copies its running slot and swaps only the device tree), and waits while it",
			"trial-boots. If it does not boot or fails its health checks the device falls back by itself. Prints the",
			"outcome and what hardware appeared or went away, and probe problems.",
			"",
			"A device trusted with 'admrl local trust' goes over the local network, signed by the build key. For a claimed",
			"device pass its organisation's custom board with --board (signed in; needs the boards and update-OS rights)."),
		Example:     lines("  admrl board try", "  admrl board try lab-1", "  admrl board try edge-1 --board c-6a0d8c6e-5b7f-4c41-9d0e-1a2b3c4d5e6f"),
		Args:        posArgs(0, 1),
		Annotations: map[string]string{annNoStore: "1"},
		RunE:        func(cmd *cobra.Command, a []string) error { return e.boardTry(cmd, &f, argOr(a)) },
	}
	bind(try, true)
	f.hf = e.bindHeld(try)
	promote := &cobra.Command{
		Use:         "promote <revision> [--board ID]",
		Short:       "make a dev revision a normal one",
		Long:        "Creates a normal revision from a ready dev revision's source. Fielded devices get it only through the usual paths: the next OS update for an unclaimed device, a rollout for a claimed one.",
		Example:     lines("  admrl board promote 3", "  admrl board promote 3 --board c-6a0d8c6e-5b7f-4c41-9d0e-1a2b3c4d5e6f"),
		Args:        posArgs(1, 1, "revision"),
		Annotations: map[string]string{annNoStore: "1"},
		RunE:        func(cmd *cobra.Command, a []string) error { return e.boardPromote(cmd, &f, a[0]) },
	}
	bind(promote, true)
	return group("board", "check, try and promote the device tree of a build board",
		"A build's board.dts is checked offline, tried on one device with automatic fallback, then promoted. The same steps work for an\norganisation's custom board in the cloud.",
		lines("  admrl board check", "  admrl board try", "  admrl board promote 3"), check, try, promote)
}

// ---- claim ----

type claimFlags struct {
	df   docFlags
	name string
	root string
}

func (e *Env) claim(cmd *cobra.Command, f *claimFlags, args []string) error {
	ctx := cmd.Context()
	st, err := e.localStore()
	if err != nil {
		return err
	}
	root, _, err := e.localRoot(st, f.root)
	if err != nil {
		return err
	}
	_, key, err := st.Root(root.KID)
	if err != nil {
		return err
	}
	if key == nil {
		return fmt.Errorf("the key of build %s is not on this machine: claim from the machine that built it, or with the pairing key in the dashboard", root.KID)
	}
	devs, err := st.Devices()
	if err != nil {
		return err
	}
	type target struct{ id, name string }
	var ts []target
	// A device that was never online is saved under its local id: ask it
	// for its id now (its first online boot gave it the backend id).
	refresh := func(d *localstore.Device) string {
		if !localmode.IsLocalDeviceID(d.ID) {
			return d.ID
		}
		t := &localTarget{e: e, st: st, dev: *d}
		if s, _, err := t.dial(ctx); err == nil {
			_ = s.Close()
		}
		return t.dev.ID
	}
	for _, a := range args {
		if d := devs.Find(a); d != nil {
			ts = append(ts, target{refresh(d), d.Name})
		} else if uuidRe.MatchString(a) {
			ts = append(ts, target{strings.ToLower(a), ""})
		} else {
			return fmt.Errorf("no local device %q: give a name from '%s local ls' or the device's UUID", a, e.name())
		}
	}
	if len(args) == 0 {
		for _, d := range devs {
			if d.RootKID == root.KID && !d.Claimed {
				ts = append(ts, target{refresh(&d), d.Name})
			}
		}
	}
	if len(ts) == 0 {
		return fmt.Errorf("no device of build %s to claim: run '%s local trust' first, or give a device UUID", root.KID, e.name())
	}
	if f.name != "" && len(ts) != 1 {
		return usageErr("--name is for one device")
	}
	bad := 0
	online := ts[:0]
	for _, t := range ts {
		if localmode.IsLocalDeviceID(t.id) {
			bad++
			fmt.Fprintf(e.stderr, "%s: %s: has not been online yet: connect it to the internet once (it keeps running as it is), then claim\n", e.name(), nameOr(t))
			continue
		}
		online = append(online, t)
	}
	if len(online) == 0 {
		return errSilent{code: 1}
	}
	ts = online
	c, err := e.docClient(&f.df)
	if err != nil {
		return err
	}
	for _, t := range ts {
		name := t.name
		if f.name != "" {
			name = f.name
		}
		body, _ := json.Marshal(localmode.ClaimProof{DeviceID: t.id, OrgID: c.OrgID, Name: name, Workload: "keep"})
		if _, err := signedDo(ctx, c, key, false, http.MethodPost, localmode.PathClaimBuild, nil, body); err != nil {
			bad++
			var ae *api.Error
			switch {
			case errors.As(err, &ae) && ae.Status == http.StatusNotFound:
				fmt.Fprintf(e.stderr, "%s: %s: not registered yet: the device must have been online once with this build's media. Try again when it is; or claim it with the pairing key\n", e.name(), nameOr(t))
			case errors.As(err, &ae) && ae.Code == "bad_signature":
				// The server answers the same for a bad signature and for a
				// device that no longer waits for a build claim (no oracle):
				// one that was claimed before has ended its media seed, so
				// only its pairing key claims it again.
				fmt.Fprintf(e.stderr, "%s: %s: %v; or the device is no longer waiting for a build claim (it was claimed before): claim it with the pairing key on its console\n", e.name(), nameOr(t), e.buildAPIError(err, "claim"))
			default:
				fmt.Fprintf(e.stderr, "%s: %s: %v\n", e.name(), nameOr(t), docAPIError(err, "claim"))
			}
			continue
		}
		if devs, err = st.Devices(); err == nil { // refresh may have saved new ids
			if d := devs.Find(t.id); d != nil {
				d.Claimed = true
				_ = st.Save(devs)
			}
		}
		fmt.Fprintf(e.stdout, "%s  claimed (its workload keeps running; the CLI now uses the cloud for it)\n", nameOr(t))
	}
	if bad > 0 {
		return errSilent{code: 1}
	}
	return nil
}

func nameOr(t struct{ id, name string }) string {
	if t.name != "" {
		return t.name
	}
	return t.id
}

func (e *Env) claimCmd() *cobra.Command {
	var f claimFlags
	c := &cobra.Command{
		Use:   "claim [<device>...] [--name N]",
		Short: "claim the devices of this build into your organisation",
		Long: lines("Claims devices of the build in the current folder into the current organisation, keeping what they run (no",
			"container restarts). The build key signs the claim, so no pairing key is typed. Without arguments every trusted,",
			"unclaimed device of the build; a device that is not trusted locally can be given by UUID. Local access ends when a",
			"device is claimed; the normal commands then work through the cloud."),
		Example: lines("  admrl claim", "  admrl claim lab-1 --name line-3", "  admrl claim 6a0d8c6e-5b7f-4c41-9d0e-1a2b3c4d5e6f"),
		RunE:    func(cmd *cobra.Command, a []string) error { return e.claim(cmd, &f, a) },
	}
	f.df.bind(c.Flags(), flagsDoc)
	c.Flags().StringVar(&f.name, "name", "", "device name in the organisation (one device)")
	c.Flags().StringVar(&f.root, "root", "", "build root `id` (default: the folder's)")
	return c
}
