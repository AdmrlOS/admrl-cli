// Command admrl is the Admiral command-line tool. Run `admrl --help`.
package main

import (
	"os"

	"github.com/qdynamicsco/admrl-cli/pkg/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, cli.Config{}))
}
