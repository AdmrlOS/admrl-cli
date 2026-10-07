// Package version carries build metadata (set with -ldflags -X).
package version

var (
	Version = "dev"
	Commit  = ""
)

// String is "admrl <version> (<commit>)".
func String() string {
	s := "admrl " + Version
	if Commit != "" {
		s += " (" + Commit + ")"
	}
	return s
}

// UserAgent identifies the CLI to the API.
func UserAgent() string { return "admrl-cli/" + Version }
