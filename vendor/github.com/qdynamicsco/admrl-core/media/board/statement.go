package board

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/qdynamicsco/admrl-core/api/updates"
	"github.com/qdynamicsco/admrl-core/media"
)

// Board statement (admiral-boot wave 4b, W4-D22). A board build on a base
// that carries the admiral-boot loader writes the release-signed statement of
// the board, boot.stmt and boot.sigs, into both boot slots next to
// board.dtb. The builder does not verify the statement (it holds no trust
// set for it; the device does): it carries exactly the bytes the
// descriptor's sha256 and size name.

const loaderBootDir = "efi/admiral-boot"

// VerifiedStatement is a descriptor with both blobs downloaded and checked
// against it; the paths are the caller's to remove.
type VerifiedStatement struct {
	Desc       updates.BoardLoaderStatement
	Stmt, Sigs string
}

// HoldsLoader reports whether the ESP of the image carries the admiral-boot
// loader (EFI/admiral-boot, any case). An image without an efi partition does
// not. A partition that cannot be listed is an error: the build is refused
// rather than guessed to be a GRUB base.
func HoldsLoader(ctx context.Context, img string, t media.Table, scratch string) (bool, error) {
	sector := t.SectorSize()
	for _, p := range t.PartitionTable.Partitions {
		if !strings.EqualFold(p.Name, "efi") {
			continue
		}
		entries, err := fatSlot(img, LayoutEntry{p.Name, p.Start, p.Size}, sector, scratch).Entries(ctx)
		if err != nil {
			return false, fmt.Errorf("efi partition: %w", err)
		}
		for _, e := range entries {
			if l := strings.ToLower(strings.TrimSuffix(e, "/")); l == loaderBootDir || strings.HasPrefix(l, loaderBootDir+"/") {
				return true, nil
			}
		}
	}
	return false, nil
}

// DownloadStatement downloads both blobs of d into dir within their bounds
// and hashes. A failure removes both.
func DownloadStatement(ctx context.Context, client *http.Client, dir string, d updates.BoardLoaderStatement) (st *VerifiedStatement, err error) {
	st = &VerifiedStatement{Desc: d}
	defer func() {
		if err != nil {
			os.Remove(st.Stmt)
			os.Remove(st.Sigs)
			st = nil
		}
	}()
	if st.Stmt, err = Download(ctx, client, dir, d.Statement.URL, d.Statement.SHA256, d.Statement.Size, updates.MaxBoardLoaderStatementSize); err != nil {
		return st, fmt.Errorf("board statement: %w", err)
	}
	if st.Sigs, err = Download(ctx, client, dir, d.Signatures.URL, d.Signatures.SHA256, d.Signatures.Size, updates.MaxBoardLoaderSignaturesSize); err != nil {
		return st, fmt.Errorf("board statement signatures: %w", err)
	}
	return st, nil
}

// StatementFiles is the two slot files of a verified descriptor, re-read
// and re-bound to its sha256 and size.
func StatementFiles(st *VerifiedStatement) ([]SlotFile, error) {
	stmt, err := BoundedRegular(st.Stmt, updates.MaxBoardLoaderStatementSize)
	if err != nil {
		return nil, err
	}
	sigs, err := BoundedRegular(st.Sigs, updates.MaxBoardLoaderSignaturesSize)
	if err != nil {
		return nil, err
	}
	if err := exactBlob(stmt, st.Desc.Statement.SHA256, st.Desc.Statement.Size); err != nil {
		return nil, err
	}
	if err := exactBlob(sigs, st.Desc.Signatures.SHA256, st.Desc.Signatures.Size); err != nil {
		return nil, err
	}
	return []SlotFile{{updates.BoardLoaderStatementFile, stmt}, {updates.BoardLoaderSignaturesFile, sigs}}, nil
}

// CheckStatementBase is the write-time rule on the image that is about to
// change: a loader base takes the statement files and a GRUB base never does.
func CheckStatementBase(loader bool, files []SlotFile) error {
	has := false
	for _, f := range files {
		if f.Name == updates.BoardLoaderStatementFile || f.Name == updates.BoardLoaderSignaturesFile {
			has = true
		}
	}
	switch {
	case loader && !has:
		return errors.New("base medium carries the admiral-boot loader; a board build needs the board statement (boot.stmt, boot.sigs)")
	case !loader && has:
		return errors.New("board statement files for a base medium without the admiral-boot loader")
	}
	return nil
}
