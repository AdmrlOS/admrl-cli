//go:build linux

// Command admrl-assemble is the build tools' assembler (admrl-core
// media/assembler): `admrl build` and `admrl board check` embed it for
// linux/GOARCH and run it directly or in the local tools container. It is
// not installed on its own.
package main

import (
	"os"

	"github.com/qdynamicsco/admrl-core/media/assembler"
)

func main() {
	os.Exit(assembler.Main(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
