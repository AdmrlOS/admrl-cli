package gitignore

import "testing"

// C and Equals are a minimal stand-in for the gopkg.in/check.v1 calls used by
// the upstream go-git tests, so the tests run without that module.
type C struct{ *testing.T }

type checker struct{}

// Equals is the only checker the upstream tests use.
var Equals checker

// Assert fails the test when obtained != expected.
func (c *C) Assert(obtained any, _ checker, expected any) {
	c.Helper()
	if obtained != expected {
		c.Errorf("got %v, want %v", obtained, expected)
	}
}
