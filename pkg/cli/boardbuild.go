package cli

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"time"

	"github.com/AdmrlOS/admiral-edgewire-platform/identity"
	"github.com/qdynamicsco/admrl-cli/internal/build"
	"github.com/qdynamicsco/admrl-cli/internal/localstore"
	"github.com/qdynamicsco/admrl-cli/pkg/api"
	"github.com/qdynamicsco/admrl-core/api/localmode"
	"github.com/qdynamicsco/admrl-core/api/updates"
)

// Build-key signed calls (standalone-build Addendum D1.2, D4.9): no login,
// every request is signed by the build root held in the CLI config dir.

// Revision polling (tests shorten both).
var (
	revisionPoll    = 2 * time.Second
	revisionTimeout = 10 * time.Minute
)

// signedDo sends method path (without /v1) signed by key. withRoot adds the
// root public key, which only POST /build-boards carries.
func signedDo(ctx context.Context, c *api.Client, key *identity.Keypair, withRoot bool, method, path string, q url.Values, body []byte) (*api.Response, error) {
	ts := time.Now().Unix()
	sig, err := key.Sign(localmode.RequestBytes(method, path, body, ts))
	if err != nil {
		return nil, err
	}
	enc := base64.RawURLEncoding.EncodeToString
	pub := key.Public()
	h := http.Header{}
	h.Set(localmode.HeaderKID, localmode.KIDOf(pub.Ed25519, pub.MLDSA65))
	h.Set(localmode.HeaderTimestamp, strconv.FormatInt(ts, 10))
	h.Set(localmode.HeaderSigEd, enc(sig.Ed25519))
	h.Set(localmode.HeaderSigML, enc(sig.MLDSA65))
	if withRoot {
		h.Set(localmode.HeaderRootPub, enc(append(append([]byte{}, pub.Ed25519...), pub.MLDSA65...)))
	}
	return c.Raw(ctx, &api.Request{Method: method, Path: "/v1" + path, Query: q, Header: h, Body: body})
}

// buildAPIError says what to do about a refusal of a build-key call.
func (e *Env) buildAPIError(err error, what string) error {
	var ae *api.Error
	if !errors.As(err, &ae) {
		return err
	}
	switch {
	case ae.Code == "bad_signature":
		return fmt.Errorf("%s: the server did not accept the build key's signature: check this machine's clock (it must be within 5 minutes) and that admiral.yaml's root matches a key in %s", what, "the config dir's local/roots")
	case ae.Code == "replayed":
		return fmt.Errorf("%s: the request was seen twice; run the command again", what)
	case ae.Status == http.StatusTooManyRequests:
		msg := what + ": too many build requests"
		if ae.RetryAfter > 0 {
			msg += fmt.Sprintf("; try again in %s", ae.RetryAfter.Round(time.Second))
		}
		return errors.New(msg)
	case ae.Status == http.StatusNotFound:
		return fmt.Errorf("%s: not found (the board or revision is not owned by this build key; if the device was claimed, its organisation owns the board: use '%s board ... --board <id>' there)", what, e.name())
	case ae.Status == http.StatusConflict:
		return fmt.Errorf("%s: %s", what, ae.Message)
	}
	return fmt.Errorf("%s: %s", what, ae.Message)
}

// buildBoard is a build board of the root: created on first use (the server
// answers the same board for the same key, base and name) and remembered in
// boards.json.
type buildBoard struct {
	e    *Env
	c    *api.Client
	st   *localstore.Store
	root localmode.Root
	key  *identity.Keypair
	base string
	name string
	id   string
}

func (e *Env) boardName(cfg *build.Config) string {
	d := cfg.Dir
	if d == "" {
		d = "."
	}
	if abs, err := filepath.Abs(d); err == nil {
		d = abs
	}
	return composeName("", d)
}

// openBuildBoard resolves the folder's root key and board.
func (e *Env) openBuildBoard(ctx context.Context, c *api.Client, cfg *build.Config) (*buildBoard, error) {
	if cfg.Root == "" {
		return nil, fmt.Errorf("this folder has no build key yet: run '%s build' first (it writes root: to admiral.yaml)", e.name())
	}
	if cfg.DTS == "" {
		return nil, errors.New("admiral.yaml has no board.dts: a build board needs a device tree source (board: {base: ..., dts: ./board.dts})")
	}
	st, err := e.localStore()
	if err != nil {
		return nil, err
	}
	root, key, err := st.Root(cfg.Root)
	switch {
	case errors.Is(err, localstore.ErrNoRoot):
		return nil, fmt.Errorf("the build key %s is not on this machine: copy its local/roots/%s directory from the machine that built it, or ask that machine to run the command", cfg.Root, cfg.Root)
	case err != nil:
		return nil, err
	case key == nil:
		return nil, fmt.Errorf("the build key %s is not on this machine (only a grant): board commands need the builder's machine", cfg.Root)
	}
	b := &buildBoard{e: e, c: c, st: st, root: root, key: key, base: cfg.Board, name: e.boardName(cfg)}
	rec := st.Boards(root.KID)[b.base+"/"+b.name]
	if rec.BoardID == "" {
		body, _ := json.Marshal(localmode.CreateBuildBoard{Base: b.base, Name: b.name})
		resp, err := signedDo(ctx, c, key, true, http.MethodPost, localmode.PathBuildBoards, nil, body)
		if err != nil {
			return nil, e.buildAPIError(err, "create the build board")
		}
		var bb localmode.BuildBoard
		if err := json.Unmarshal(resp.Body, &bb); err != nil || bb.BoardID == "" {
			return nil, errors.New("create the build board: the server's answer is not readable")
		}
		rec.BoardID = bb.BoardID
		m := st.Boards(root.KID)
		m[b.base+"/"+b.name] = rec
		if err := st.SaveBoards(root.KID, m); err != nil {
			return nil, err
		}
	}
	b.id = rec.BoardID
	return b, nil
}

func (b *buildBoard) path(rev uint32, tail string) string {
	p := "/build-boards/" + url.PathEscape(b.id) + "/revisions"
	if rev > 0 {
		p += "/" + strconv.FormatUint(uint64(rev), 10)
	}
	return p + tail
}

// upload sends src as a revision (dev: bound to devices) and returns it.
func (b *buildBoard) upload(ctx context.Context, cfg *build.Config, src *build.DTSSource, dev bool, devices []string) (*localmode.Revision, error) {
	body, err := json.Marshal(localmode.RevisionMeta{Dev: dev, Devices: devices, TopLevel: src.Top, Files: src.Files, ExtraModules: cfg.Modules})
	if err != nil {
		return nil, err
	}
	resp, err := signedDo(ctx, b.c, b.key, false, http.MethodPost, b.path(0, ""), nil, body)
	if err != nil {
		return nil, b.e.buildAPIError(err, "upload the board source")
	}
	var r localmode.Revision
	if err := json.Unmarshal(resp.Body, &r); err != nil || r.Revision == 0 {
		return nil, errors.New("upload the board source: the server's answer is not readable")
	}
	return &r, nil
}

// get fetches revision n (the artifact for baseVersion when ready). tagged
// asks for the artifact's tagged signature lists; an older backend ignores
// it and answers without them.
func (b *buildBoard) get(ctx context.Context, n uint32, baseVersion string, tagged bool) (*localmode.Revision, error) {
	q := url.Values{}
	if baseVersion != "" {
		q.Set("base_version", baseVersion)
	}
	if tagged {
		q.Set("tagged_signatures", "1")
	}
	resp, err := signedDo(ctx, b.c, b.key, false, http.MethodGet, b.path(n, ""), q, nil)
	if err != nil {
		return nil, b.e.buildAPIError(err, "read the board revision")
	}
	var r localmode.Revision
	if err := json.Unmarshal(resp.Body, &r); err != nil {
		return nil, errors.New("read the board revision: the server's answer is not readable")
	}
	return &r, nil
}

// wait polls revision n until it is ready or failed. A failed revision is
// an error that lists the failing checks.
func (b *buildBoard) wait(ctx context.Context, n uint32, baseVersion string, tagged bool) (*localmode.Revision, error) {
	fmt.Fprintf(b.e.stderr, "validating and signing board revision %d...\n", n)
	deadline := time.Now().Add(revisionTimeout)
	for {
		r, err := b.get(ctx, n, baseVersion, tagged)
		if err != nil {
			return nil, err
		}
		switch r.State {
		case localmode.RevisionReady:
			return r, nil
		case localmode.RevisionFailed:
			return nil, b.e.failedRevision(r.Report)
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("revision %d is still validating after %s: run the command again later", n, revisionTimeout)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(revisionPoll):
		}
	}
}

// boardReport is the validator report (V1..V11) the server and `board
// check` both give.
type boardReport struct {
	Checks []struct {
		Rule    string `json:"rule"`
		Status  string `json:"status"`
		Message string `json:"message"`
		File    string `json:"file"`
		Line    int    `json:"line"`
	} `json:"checks"`
	DTBSize  int64 `json:"dtb_size_bytes"`
	Headroom int64 `json:"headroom_bytes"`
}

func (r *boardReport) failing() int {
	n := 0
	for _, c := range r.Checks {
		if c.Status == "fail" {
			n++
		}
	}
	return n
}

func (e *Env) printReport(r *boardReport) {
	st := e.style()
	for _, c := range r.Checks {
		status := c.Status
		switch c.Status {
		case "pass":
			status = st.Green("pass")
		case "fail":
			status = st.Red("FAIL")
		case "warn":
			status = st.Yellow("warn")
		}
		where := ""
		if c.File != "" {
			where = fmt.Sprintf("  (%s:%d)", c.File, c.Line)
		}
		fmt.Fprintf(e.stdout, "%-4s %-5s %s%s\n", c.Rule, status, c.Message, where)
	}
	if r.DTBSize > 0 {
		fmt.Fprintf(e.stdout, "device tree %d bytes, %d bytes of headroom\n", r.DTBSize, r.Headroom)
	}
}

func (e *Env) failedRevision(raw json.RawMessage) error {
	var r boardReport
	if json.Unmarshal(raw, &r) != nil || r.failing() == 0 {
		return errors.New("the board source was rejected; no report came with it")
	}
	e.printReport(&r)
	return fmt.Errorf("the board source failed %d check(s): fix them and run the command again ('%s board check' runs the same checks offline)", r.failing(), e.name())
}

// artifactFiles downloads (or reuses) the DTB and boot signature of a board
// artifact into the cache, verified by sha256 and size, and returns their
// cache paths.
func (e *Env) artifactFiles(ctx context.Context, d buildDeps, raw json.RawMessage) (*updates.BoardArtifact, string, string, error) {
	var a updates.BoardArtifact
	if err := json.Unmarshal(raw, &a); err != nil || a.URL == "" || a.SHA256 == "" {
		return nil, "", "", errors.New("the board artifact is not readable")
	}
	if a.BootSignature == nil {
		return nil, "", "", errors.New("the board artifact has no boot signature (board v1 artifacts cannot be installed)")
	}
	cacheDir, err := d.cacheDir()
	if err != nil {
		return nil, "", "", err
	}
	cache := &build.Cache{Dir: cacheDir, HTTP: d.http}
	if a.Size <= 0 || a.Size > updates.MaxBoardDTBSize || a.BootSignature.Size <= 0 || a.BootSignature.Size > updates.MaxBoardBootSignatureSize {
		return nil, "", "", errors.New("the board artifact has an unreasonable size")
	}
	dtb, err := cache.Get(ctx, a.URL, a.SHA256, a.Size, nil)
	if err != nil {
		return nil, "", "", fmt.Errorf("download the device tree: %w", err)
	}
	sig, err := cache.Get(ctx, a.BootSignature.URL, a.BootSignature.SHA256, a.BootSignature.Size, nil)
	if err != nil {
		return nil, "", "", fmt.Errorf("download the boot signature: %w", err)
	}
	return &a, dtb, sig, nil
}
