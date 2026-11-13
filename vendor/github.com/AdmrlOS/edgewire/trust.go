package edgewire

import _ "embed"

// trust_roots.json holds the approved PUBLIC standard-scope issuer roots only (never rescue or private keys).
//
//go:embed trust_roots.json
var embeddedTrust []byte
