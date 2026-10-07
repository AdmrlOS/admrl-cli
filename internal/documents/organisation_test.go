package documents

import "testing"

func TestResourceOrganisation(t *testing.T) {
	for _, in := range []string{"organisation", "Organisations", "org", "organization"} {
		if p, k, ok := Resource(in); !ok || p != "organisations" || k != "Organisation" {
			t.Errorf("%s -> %s %s %v", in, p, k, ok)
		}
	}
}
