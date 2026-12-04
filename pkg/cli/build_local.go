package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/qdynamicsco/admrl-cli/internal/build"
	"github.com/qdynamicsco/admrl-cli/internal/localstore"
	"github.com/qdynamicsco/admrl-cli/pkg/api"
	"github.com/qdynamicsco/admrl-core/api/localmode"
	"github.com/qdynamicsco/admrl-core/api/mediaindex"
	"github.com/qdynamicsco/admrl-core/api/standalone"
)

// buildRoot returns the public root the media carry: the folder's root:
// from the config dir, or a new one that is then written to admiral.yaml so
// every later build of the folder is the same build. The private key never
// leaves <config dir>/local/roots.
func (e *Env) buildRoot(cfg *build.Config, file string) (*localmode.Root, error) {
	st, err := e.localStore()
	if err != nil {
		return nil, err
	}
	if cfg.Root != "" {
		r, _, err := st.Root(cfg.Root)
		if errors.Is(err, localstore.ErrNoRoot) {
			return nil, fmt.Errorf("admiral.yaml names build key %s, which is not on this machine: copy its local/roots/%s directory from the machine that made it, or delete the root: line to start a new build (devices installed from the old media stay unreachable from here)", cfg.Root, cfg.Root)
		}
		if err != nil {
			return nil, err
		}
		return &r, nil
	}
	r, err := st.NewRoot()
	if err != nil {
		return nil, fmt.Errorf("create the build key: %w", err)
	}
	path := file
	if path == "" {
		path = build.ConfigFileName
	}
	if err := appendRoot(path, r.KID); err != nil {
		return nil, fmt.Errorf("write root: %s to %s: %w (add the line yourself, or every build makes a new key)", r.KID, path, err)
	}
	cfg.Root = r.KID
	fmt.Fprintf(e.stderr, "local: new build key %s saved in the config directory; %s now says root: %s\n", r.KID, path, r.KID)
	return &r, nil
}

// appendRoot adds `root: <kid>` as a top-level key at the end of path (the
// file is created when it does not exist). Everything else is left as is.
func appendRoot(path, kid string) error {
	b, err := os.ReadFile(path) // #nosec G304 -- the admiral.yaml the build read
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if len(b) > 0 && !strings.HasSuffix(string(b), "\n") {
		b = append(b, '\n')
	}
	b = append(b, "root: "+kid+"\n"...)
	return os.WriteFile(path, b, 0o644) // #nosec G306 -- a project file, like the compose file
}

// boardFilesOut is the board of an IMG build: the spec part and the cached
// files to place next to build.json.
type boardFilesOut struct {
	spec  *standalone.BoardFiles
	files map[string]string // name in IN -> cached file
}

// buildBoardFiles finds the signed board artifact of an IMG build: the build
// board's own revision for board.dts, else the media index's artifact for the
// Admiral board. nil for a board with none (x86).
func (e *Env) buildBoardFiles(ctx context.Context, f *buildFlags, d buildDeps, c *api.Client, in *buildIn, idx *mediaindex.Index) (*boardFilesOut, error) {
	var raw json.RawMessage
	switch {
	case in.cfg.DTS != "":
		a, err := e.ownBoardArtifact(ctx, c, in.cfg, idx.SystemVersion)
		if err != nil {
			return nil, err
		}
		raw = a
	case len(idx.BoardArtifact) > 0:
		raw = idx.BoardArtifact
	default:
		return nil, nil
	}
	a, dtb, sig, err := e.artifactFiles(ctx, d, raw)
	if err != nil {
		return nil, err
	}
	return &boardFilesOut{
		spec: &standalone.BoardFiles{Artifact: raw, DTB: standalone.File{Name: "board.dtb", SHA256: a.SHA256},
			BootSignature: &standalone.File{Name: "board.dtb.sig", SHA256: a.BootSignature.SHA256}},
		files: map[string]string{"board.dtb": dtb, "board.dtb.sig": sig},
	}, nil
}

// ownBoardArtifact makes sure the build board has a ready normal revision of
// the folder's source (uploading one when the source changed) and returns its
// artifact for the release baseVersion.
func (e *Env) ownBoardArtifact(ctx context.Context, c *api.Client, cfg *build.Config, baseVersion string) (json.RawMessage, error) {
	src, err := build.CollectDTS(cfg)
	if err != nil {
		return nil, usageErr("%v", err)
	}
	b, err := e.openBuildBoard(ctx, c, cfg)
	if err != nil {
		return nil, err
	}
	key := b.base + "/" + b.name
	boards := b.st.Boards(b.root.KID)
	rec := boards[key]
	sha := src.SHA256()
	if rec.SourceSHA != sha || rec.Revision == 0 {
		fmt.Fprintf(e.stderr, "board: uploading %s (%d file(s)) to build board %s\n", src.Top, len(src.Files), b.id)
		r, err := b.upload(ctx, cfg, src, false, nil)
		if err != nil {
			return nil, err
		}
		rec.SourceSHA, rec.Revision = sha, r.Revision
		boards[key] = rec
		if err := b.st.SaveBoards(b.root.KID, boards); err != nil {
			return nil, err
		}
	}
	r, err := b.wait(ctx, rec.Revision, baseVersion, true)
	if err != nil {
		// A failed source must be uploaded again after the fix, even if the
		// edit restores an earlier hash.
		if strings.Contains(err.Error(), "failed") {
			rec.SourceSHA, rec.Revision = "", 0
			boards[key] = rec
			_ = b.st.SaveBoards(b.root.KID, boards)
		}
		return nil, err
	}
	if len(r.Artifact) == 0 {
		return nil, fmt.Errorf("board revision %d is ready, but its device tree for release %s is not built yet: run the build again in a few minutes", rec.Revision, baseVersion)
	}
	return r.Artifact, nil
}
