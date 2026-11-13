// Package version carries build metadata (set with -ldflags -X).
package version

import (
	"fmt"
	"runtime"
)

var (
	Version = "dev"
	Commit  = ""
	Date    = "unknown"
)

// String is "admrl <version> (<commit>)".
func String() string {
	s := "admrl " + Version
	if Commit != "" {
		s += " (" + Commit + ")"
	}
	return s
}

// Long is the multi-line form printed by `admrl version`.
func Long() string {
	commit := Commit
	if commit == "" {
		commit = "unknown"
	}
	return fmt.Sprintf("admrl %s\ncommit: %s\nbuilt: %s\ngo: %s\nos/arch: %s/%s\n",
		Version, commit, Date, runtime.Version(), runtime.GOOS, runtime.GOARCH)
}

// UserAgent identifies the CLI to the API.
func UserAgent() string { return "admrl-cli/" + Version }
