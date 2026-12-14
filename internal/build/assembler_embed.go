//go:build admrl_assembler

package build

import _ "embed" // the assembler

// assemblerGz is cmd/admrl-assemble for linux/GOARCH, gzipped; `make build`
// and `make dist` write it before compiling with -tags admrl_assembler.
//
//go:embed assembler/admrl-assemble.gz
var assemblerGz []byte
