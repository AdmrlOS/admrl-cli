package wirecodec

import "github.com/fxamacker/cbor/v2"

var (
	encMode, _ = cbor.CoreDetEncOptions().EncMode()
	// decMode: spec/README.md section 6 limits; unknown keys are ignored
	// (control and signalling messages). Grants use strictMode.
	decMode, _ = cbor.DecOptions{DupMapKey: cbor.DupMapKeyEnforcedAPF, MaxNestedLevels: 8, MaxArrayElements: 1024, MaxMapPairs: 64}.DecMode()
	// strictMode additionally fails on a key the target struct lacks, at
	// every nesting level (spec/grant.md section 3 rule 1).
	strictMode, _ = cbor.DecOptions{DupMapKey: cbor.DupMapKeyEnforcedAPF, MaxNestedLevels: 8, MaxArrayElements: 1024, MaxMapPairs: 64,
		ExtraReturnErrors: cbor.ExtraDecErrorUnknownField}.DecMode()
)

// Marshal encodes v with the deterministic CBOR mode used throughout.
func Marshal(v any) ([]byte, error) { return encMode.Marshal(v) }

// Unmarshal decodes CBOR with duplicate-key and size limits. Unknown map
// keys are ignored so that control and signalling messages can only gain keys.
// Grants are decoded with Decode, which rejects unknown keys.
func Unmarshal(b []byte, v any) error { return decMode.Unmarshal(b, v) }

// UnmarshalStrict is Unmarshal that fails on unknown map keys.
func UnmarshalStrict(b []byte, v any) error { return strictMode.Unmarshal(b, v) }
