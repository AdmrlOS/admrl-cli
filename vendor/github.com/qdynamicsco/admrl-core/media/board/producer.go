package board

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/qdynamicsco/admrl-core/media"
)

// ProducerFile is the BSP's producer receipt in each boot slot of a shared
// (board-less) image: schema, target and the kernel's base_release.
const ProducerFile = "board-producer.json"

// ProducerRelease reads the IMG's producer receipt from bootA and returns
// its base_release; the receipt's target must be target. It stands in for a
// released base_media record when the caller has the image but no record.
func ProducerRelease(ctx context.Context, img, target, scratch string) (string, error) {
	t, err := media.ReadTable(ctx, img)
	if err != nil {
		return "", err
	}
	layout, err := ParseLayout(Entries(t))
	if err != nil {
		return "", err
	}
	raw, err := fatSlot(img, layout.A, t.SectorSize(), scratch).Read(ctx, ProducerFile, 1<<20)
	if err != nil {
		return "", fmt.Errorf("base media has no %s in bootA (not a shared board image): %w", ProducerFile, err)
	}
	var r struct {
		Schema      string `json:"schema"`
		Target      string `json:"target"`
		BaseRelease string `json:"base_release"`
	}
	if err := json.Unmarshal(raw, &r); err != nil || r.Schema != "admiral.board-producer/v2" || !StatementToken(r.BaseRelease) {
		return "", fmt.Errorf("base media %s is not an admiral.board-producer/v2 receipt", ProducerFile)
	}
	if r.Target != target {
		return "", fmt.Errorf("base media is for target %s, the build for %s", r.Target, target)
	}
	return r.BaseRelease, nil
}

// StatementToken is a signed-statement field value: 1..128 printable ASCII
// bytes without space or '='.
func StatementToken(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '!' || s[i] > '~' || s[i] == '=' {
			return false
		}
	}
	return true
}
