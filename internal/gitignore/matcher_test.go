package gitignore

import "testing"

func TestMatcher_Match(t *testing.T) {
	c := &C{t}
	ps := []Pattern{
		ParsePattern("**/middle/v[uo]l?ano", nil),
		ParsePattern("!volcano", nil),
	}

	m := NewMatcher(ps)
	c.Assert(m.Match([]string{"head", "middle", "vulkano"}, false), Equals, true)
	c.Assert(m.Match([]string{"head", "middle", "volcano"}, false), Equals, false)
}
