package assembler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"

	"github.com/qdynamicsco/admrl-core/api/standalone"
	"github.com/qdynamicsco/admrl-core/api/updates"
	"github.com/qdynamicsco/admrl-core/media"
	"github.com/qdynamicsco/admrl-core/media/board"
)

// The board of a standalone IMG (spec.board_files): the signed artifact is
// verified against the board keys of the media's environment, the DTB and
// boot signature in /in against the artifact, the artifact's base release
// against the base image's own producer receipt, and the two signed selector
// files of its dispatch tuple are fetched by their signed sha256/size. The
// files then go through exactly the dashboard build's path (package board):
// SlotFiles -> BootSlotsHook, and board.json on DATA.

// Board signing keys (public Ed25519, std base64) of standalone media, in
// board.ParseKeys format: the keys the dashboard build worker runs with per
// environment. Production is admiral-init truststore board_keys.json; staging
// is the staging release key and the custom-board signer. Production media
// carry no endpoint config, so spec.endpoints selects the list, as it selects
// the device API. A key rotation needs a CLI release.
const (
	boardKeysProduction = "gh-prod-v1=6xLjPmxojKIl98JmtvFMmUWNz6jQtY/X7stLRYuQOAM="
	boardKeysStaging    = "gh-staging-v1=L/nf74ZVxAxQWfikApRNQHCbZR5pAPziOP1hO0mv5eE=,board-custom-staging-v1=7llrGftUrpsXkBjflk75Jl4WwoiB64QaVCkuWuJghP4="
)

func boardKeys(production bool) string {
	if production {
		return boardKeysProduction
	}
	return boardKeysStaging
}

// preparedBoard is a verified board ready for assembly.
type preparedBoard struct {
	artifact *updates.BoardArtifact
	files    *board.SlotSet
	json     []byte // board.json on DATA
}

// decodeArtifact reads updates.BoardArtifact JSON strictly.
func decodeArtifact(raw json.RawMessage) (*updates.BoardArtifact, error) {
	var a updates.BoardArtifact
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&a); err != nil {
		return nil, fmt.Errorf("board artifact: %w", err)
	}
	if d.More() {
		return nil, errors.New("board artifact: trailing data")
	}
	return &a, nil
}

// prepareBoard verifies spec.BoardFiles against the base image (a private
// copy in work) and stages everything the slots need. Nothing is written to
// the image here.
func prepareBoard(ctx context.Context, spec *standalone.BuildSpec, inDir, base, work string, keys string, client *http.Client) (*preparedBoard, error) {
	bf := spec.BoardFiles
	b, err := decodeArtifact(bf.Artifact)
	if err != nil {
		return nil, fail(codeSpec, err)
	}
	refuse := func(err error) error { return fail(codeMedia, fmt.Errorf("board: %w", err)) }
	if b.Dev != nil {
		return nil, refuse(errors.New("a dev board artifact installs only by board try, never on media"))
	}
	if b.BootSignature == nil || bf.BootSignature == nil || b.Dispatch == nil {
		return nil, refuse(errors.New("the artifact needs a boot signature and a dispatch tuple (board v2)"))
	}
	if bf.DTB.SHA256 != b.SHA256 || bf.BootSignature.SHA256 != b.BootSignature.SHA256 {
		return nil, refuse(errors.New("the dtb or boot signature files are not the ones the artifact names"))
	}
	if err := board.PreflightLayout(ctx, base); err != nil {
		return nil, refuse(err)
	}
	release, err := board.ProducerRelease(ctx, base, spec.Target, work)
	if err != nil {
		return nil, refuse(err)
	}
	if err := board.VerifyArtifact(b, spec.Target, release, keys); err != nil {
		return nil, refuse(err)
	}
	dispatch := &updates.BoardDispatch{A: *b.Dispatch.Clone(), B: *b.Dispatch.Clone()}
	if err := board.VerifyDispatchMetadata(dispatch, b, keys); err != nil {
		return nil, refuse(err)
	}
	var in board.Inputs
	for _, f := range []struct {
		file  standalone.File
		limit int64
		dst   *string
	}{{bf.DTB, updates.MaxBoardDTBSize, &in.DTB}, {*bf.BootSignature, updates.MaxBoardBootSignatureSize, &in.Signature}} {
		src := filepath.Join(inDir, f.file.Name)
		if info, err := os.Lstat(src); err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > f.limit {
			return nil, refuse(fmt.Errorf("%s is not a regular file of at most %d bytes", f.file.Name, f.limit))
		}
		if *f.dst, err = copyVerified(ctx, src, filepath.Join(work, "board-"+filepath.Base(f.file.Name)), f.file.SHA256, 0o600); err != nil {
			return nil, refuse(fmt.Errorf("%s: %w", f.file.Name, err))
		}
	}
	if in.Record, err = board.ArtifactRecordJSON(b); err != nil {
		return nil, refuse(err)
	}
	cache := filepath.Join(work, "board-blobs")
	if err := os.Mkdir(cache, 0o700); err != nil {
		return nil, fail(codeAssemble, err)
	}
	if in.Dispatch, err = board.VerifiedDispatchFiles(ctx, client, cache, dispatch, b, spec.Target, release, keys); err != nil {
		return nil, refuse(err)
	}
	files, err := board.SlotFiles(b, in)
	if err != nil {
		return nil, refuse(err)
	}
	assignment, err := board.AssignmentJSON(b)
	if err != nil {
		return nil, refuse(err)
	}
	return &preparedBoard{artifact: b, files: files, json: assignment}, nil
}

// apply puts the board into the job: board.json on DATA, both slots in the
// BootSlots hook (scratch holds the staged slot copies).
func (pb *preparedBoard) apply(job *media.Job, hooks *media.Hooks, scratch string) {
	if job.Files == nil {
		job.Files = map[string][]byte{}
	}
	job.Files["board.json"] = pb.json
	hooks.BootSlots = board.BootSlotsHook(pb.files, scratch)
}

// boardHTTP is the selector download client: public addresses only (the
// artifact's presigned URLs).
func boardHTTP(c *http.Client) *http.Client {
	if c != nil {
		return c
	}
	return &http.Client{Transport: media.PublicTransport()}
}
