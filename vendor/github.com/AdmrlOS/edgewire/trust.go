package edgewire

import _ "embed"

// trust_roots.json holds the PUBLIC standard-scope roots and the legacy standard issuer entry (spec/trust.md 8.2); never rescue or private keys.
//
//go:embed trust_roots.json
var embeddedTrust []byte
