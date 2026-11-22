package compose

import (
	"fmt"

	"github.com/qdynamicsco/admrl-core/api/container"
)

// Translate is the standalone (CLI) path: compose file -> validated
// version-2 spec -> device wire set, with no backend in between. The
// translation is exactly ComposeToSpecWith, so warnings and errors carry the
// same paths and messages the cloud import returns.
//
// The result is never nil. When the file has errors (res.OK() is false) the
// set is nil and err is nil: the caller prints res.Errors. err is non-nil
// only when a spec that passed validation cannot be rendered to the wire
// (a bug, or a limit the wire enforces beyond Validate).
func Translate(src []byte, opts ComposeImportOptions) (*ComposeResult, *container.ServiceSet, error) {
	res := ComposeToSpecWith(src, opts)
	if !res.OK() {
		return res, nil, nil
	}
	set, err := res.Spec.WireSet()
	if err != nil {
		return res, nil, fmt.Errorf("compose: wire set: %w", err)
	}
	return res, set, nil
}
