//go:build !admrl_assembler

package build

// assemblerGz is empty in a build without -tags admrl_assembler (go test,
// go vet, go build): ExtractAssembler reports ErrNoAssembler.
var assemblerGz []byte
