package session

// FixedFEC pins the sender-local Cauchy code. Zero selects adaptive strength.
// K is 2..64, M is 1..64; per-flow latency and overhead limits still apply.
type FixedFEC struct{ K, M int }
