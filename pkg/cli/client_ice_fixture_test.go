package cli

import (
	"github.com/AdmrlOS/admiral-edgewire-platform/signal"
	"github.com/pion/ice/v4"
	"testing"
)

// Match the deployed backend's optional, non-authorizing hint validation.
// The loopback fixture retains the raw SignedGrant/restart signalling fallback;
// accepting hints here does not claim pre-POST device credential propagation.
func validFixtureClientICE(info *signal.ICEInfo) bool {
	if info == nil {
		return true
	}
	credential := func(s string, min int) bool {
		if len(s) < min || len(s) > 256 {
			return false
		}
		for _, c := range []byte(s) {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '+' || c == '/') {
				return false
			}
		}
		return true
	}
	if !credential(info.Ufrag, 4) || !credential(info.Pwd, 22) || len(info.Candidates) > 64 {
		return false
	}
	for _, candidate := range info.Candidates {
		if len(candidate) > 2048 {
			return false
		}
		if _, err := ice.UnmarshalCandidate(candidate); err != nil {
			return false
		}
	}
	return true
}

func TestFixtureClientICEValidation(t *testing.T) {
	for _, tt := range []struct {
		name string
		info *signal.ICEInfo
		want bool
	}{
		{"old client", nil, true},
		{"new client", &signal.ICEInfo{Ufrag: "abcd", Pwd: "0123456789abcdef0123456789"}, true},
		{"bad credential", &signal.ICEInfo{Ufrag: "a", Pwd: "0123456789abcdef0123456789"}, false},
		{"bad candidate", &signal.ICEInfo{Ufrag: "abcd", Pwd: "0123456789abcdef0123456789", Candidates: []string{"invalid"}}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := validFixtureClientICE(tt.info); got != tt.want {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
		})
	}
}
