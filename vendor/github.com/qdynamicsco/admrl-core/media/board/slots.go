package board

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"strings"

	"github.com/qdynamicsco/admrl-core/api/updates"
	"github.com/qdynamicsco/admrl-core/media"
)

// SlotFile is one file written into a boot slot.
type SlotFile struct {
	Name string
	Data []byte
}

// SlotSet is the complete file set of both boot slots.
type SlotSet struct{ A, B []SlotFile }

// Slot is a boot slot filesystem: a recursive listing (directories end in
// "/"), exclusive create and bounded read. media.FATSlot is the production one.
type Slot interface {
	Entries(ctx context.Context) ([]string, error)
	Create(ctx context.Context, name string, data []byte) error
	Read(ctx context.Context, name string, limit int64) ([]byte, error)
}

// Inputs are a board's verified files on disk, as the caller fetched and
// checked them: board.dtb, board.dtb.sig, the exact ArtifactRecordJSON, both
// dispatch slots and, on a loader base only, the board statement.
type Inputs struct {
	DTB, Signature string
	Record         []byte
	Dispatch       *VerifiedDispatch
	Statement      *VerifiedStatement
}

func (in Inputs) empty() bool {
	return in.DTB == "" && in.Signature == "" && len(in.Record) == 0 && in.Dispatch == nil && in.Statement == nil
}

// PairFiles reads board.dtb and, when signature is set, board.dtb.sig.
func PairFiles(dtb, signature string) ([]SlotFile, error) {
	data, err := BoundedRegular(dtb, updates.MaxBoardDTBSize)
	if err != nil {
		return nil, err
	}
	files := []SlotFile{{updates.BoardFile, data}}
	if signature != "" {
		sig, err := BoundedRegular(signature, updates.MaxBoardBootSignatureSize)
		if err != nil {
			return nil, err
		}
		files = append(files, SlotFile{updates.BoardBootSignatureFile, sig})
	}
	return files, nil
}

// SlotFiles snapshots the complete expectation before ANY slot write: both
// verified tuples, the pair record and every slot file are required, re-read
// from disk and re-bound to b. A nil b with empty inputs is no board (nil
// set); a nil b with any input is refused.
func SlotFiles(b *updates.BoardArtifact, in Inputs) (*SlotSet, error) {
	if b == nil {
		if !in.empty() {
			return nil, errors.New("unexpected board assembly metadata")
		}
		return nil, nil
	}
	if b.BootSignature == nil {
		return nil, errors.New("board artifact requires a boot signature")
	}
	if in.Dispatch == nil || in.DTB == "" || in.Signature == "" {
		return nil, errors.New("missing complete verified board dispatch set")
	}
	record, err := ArtifactRecordJSON(b)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(record, in.Record) {
		return nil, errors.New("missing or mismatched exact board pair record")
	}
	pair, err := PairFiles(in.DTB, in.Signature)
	if err != nil {
		return nil, err
	}
	if err := exactBlob(pair[0].Data, b.SHA256, b.Size); err != nil {
		return nil, err
	}
	if err := exactBlob(pair[1].Data, b.BootSignature.SHA256, b.BootSignature.Size); err != nil {
		return nil, err
	}
	var statement []SlotFile
	if in.Statement != nil {
		if statement, err = StatementFiles(in.Statement); err != nil {
			return nil, err
		}
	}
	slot := func(s VerifiedDispatchSlot) ([]SlotFile, error) {
		if err := BindDispatchTuple(&s.Tuple, b); err != nil {
			return nil, err
		}
		// Authentication happened at the verifier boundary; refuse
		// incomplete values on every entry point anyway.
		if s.Tuple.KeyID == "" || len(s.Tuple.Signature) != 64 {
			return nil, errors.New("missing authenticated dispatch tuple")
		}
		selector, err := BoundedRegular(s.Selector, SelectorLimit)
		if err != nil {
			return nil, err
		}
		sig, err := BoundedRegular(s.Signature, updates.MaxBoardBootSignatureSize)
		if err != nil {
			return nil, err
		}
		if err := exactBlob(selector, s.Tuple.Selector.SHA256, s.Tuple.Selector.Size); err != nil {
			return nil, err
		}
		if err := exactBlob(sig, s.Tuple.SelectorSignature.SHA256, s.Tuple.SelectorSignature.Size); err != nil {
			return nil, err
		}
		want, _ := SelectorBytes(s.Tuple.RelativeDTBPath)
		if !bytes.Equal(selector, want) {
			return nil, errors.New("selector path mismatch")
		}
		dispatch, err := DispatchRecordJSON(s.Tuple)
		if err != nil {
			return nil, err
		}
		files := append([]SlotFile{}, pair...)
		files = append(files, SlotFile{PairRecordFile, record}, SlotFile{SelectorFile, selector}, SlotFile{SelectorSignatureFile, sig}, SlotFile{DispatchRecordFile, dispatch})
		return append(files, statement...), nil
	}
	set := &SlotSet{}
	if set.A, err = slot(in.Dispatch.A); err != nil {
		return nil, err
	}
	if set.B, err = slot(in.Dispatch.B); err != nil {
		return nil, err
	}
	return set, nil
}

// WriteSlotFiles refuses a slot that already holds any board name
// (case-insensitive, anywhere in the slot) or an admiral-boot statement, then
// creates each file and reads it back. A slot statement names the slot's own
// files, so board files beside one would make the loader refuse the slot; the
// board's statement (boot.stmt, boot.sigs) is among the files written, onto a
// slot that holds none. A failure leaves partial files; the caller deletes
// the image.
func WriteSlotFiles(ctx context.Context, slot Slot, files []SlotFile) error {
	entries, err := slot.Entries(ctx)
	if err != nil {
		return err
	}
	for _, e := range entries {
		n := strings.ToLower(path.Base(strings.TrimSuffix(e, "/")))
		if n == updates.BoardLoaderStatementFile || n == updates.BoardLoaderSignaturesFile {
			return fmt.Errorf("boot slot carries an admiral-boot statement (%s); board builds are not supported on it", e)
		}
		if strings.HasSuffix(n, ".dtb") || strings.HasSuffix(n, ".dtb.sig") || n == PairRecordFile || n == DispatchRecordFile || n == SelectorFile || n == SelectorSignatureFile {
			return fmt.Errorf("boot slot already holds %s", e)
		}
	}
	for _, file := range files {
		if err := slot.Create(ctx, file.Name, file.Data); err != nil {
			return err
		}
		got, err := slot.Read(ctx, file.Name, int64(len(file.Data)))
		if err != nil {
			return err
		}
		if !bytes.Equal(got, file.Data) {
			return fmt.Errorf("%s: board slot readback mismatch", file.Name)
		}
	}
	return nil
}

// BootSlotsHook is the media.Hooks.BootSlots of a board IMG: it re-reads the
// layout of the image taken into scratch, checks the partition ranges,
// applies the loader rule and writes the verified slot files into both boot
// slots (WriteSlotsComplete).
func BootSlotsHook(files *SlotSet, scratch string) func(context.Context, string, media.Table) error {
	return func(ctx context.Context, img string, t media.Table) error {
		if files == nil {
			return errors.New("no board slot files")
		}
		layout, err := ParseLayout(Entries(t))
		if err != nil {
			return err
		}
		info, err := os.Stat(img)
		if err != nil {
			return err
		}
		if err := ValidateRanges(Entries(t), t.SectorSize(), info.Size()); err != nil {
			return err
		}
		// Before any write: a loader base takes the statement files, a GRUB base not.
		loader, err := HoldsLoader(ctx, img, t, scratch)
		if err != nil {
			return err
		}
		if err := CheckStatementBase(loader, files.A); err != nil {
			return err
		}
		return WriteSlotsComplete(ctx, img, layout, t.SectorSize(), scratch, files)
	}
}

// WriteSlotsComplete writes each slot with a per-file readback, then reads
// BOTH slots again in a separate pass and compares them byte for byte with
// the snapshot, before DATA is touched.
func WriteSlotsComplete(ctx context.Context, img string, layout Layout, sector int64, scratch string, files *SlotSet) error {
	return writeSlotsComplete(ctx, layout, files, func(e LayoutEntry) Slot { return fatSlot(img, e, sector, scratch) })
}

func writeSlotsComplete(ctx context.Context, layout Layout, files *SlotSet, open func(LayoutEntry) Slot) error {
	slots := []struct {
		name  string
		slot  Slot
		files []SlotFile
	}{{"a", open(layout.A), files.A}, {"b", open(layout.B), files.B}}
	for _, s := range slots {
		if err := WriteSlotFiles(ctx, s.slot, s.files); err != nil {
			return fmt.Errorf("boot%s: %w", s.name, err)
		}
	}
	for _, s := range slots {
		if err := readSlotFiles(ctx, s.slot, s.files); err != nil {
			return fmt.Errorf("boot%s: %w", s.name, err)
		}
	}
	return nil
}

func readSlotFiles(ctx context.Context, slot Slot, files []SlotFile) error {
	for _, file := range files {
		data, err := slot.Read(ctx, file.Name, int64(len(file.Data)))
		if err != nil {
			return fmt.Errorf("%s: %w", file.Name, err)
		}
		if !bytes.Equal(data, file.Data) {
			return fmt.Errorf("%s: final board readback mismatch", file.Name)
		}
	}
	return nil
}
