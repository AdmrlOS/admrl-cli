package session

// BulkPolicy is sender-local and never overrides signed rate/usage limits.
type BulkPolicy uint8

const (
	// CommandsFirst leaves link headroom while latency traffic is active.
	CommandsFirst BulkPolicy = iota
	// BulkFirst disables the additional SDK bulk pacer, retaining QUIC congestion control.
	BulkFirst
)
