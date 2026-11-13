package grant

import "time"

// Hard maxima (spec/wire.md section 2.3).
const (
	MaxStreamWindow = 256 << 20
	MaxConnWindow   = 512 << 20
)

// Preset names. PresetRescue is internal to the rescue application.
const (
	PresetDefault    = "default"
	PresetLowLatency = "low-latency"
	PresetBulk       = "bulk"
	PresetRescue     = "rescue"
)

var presets = map[string]TransportParams{
	PresetDefault:    {MaxIdleTimeoutMs: 30000, KeepAliveMs: 10000, StreamWindowInit: 512 << 10, StreamWindowMax: MaxStreamWindow, ConnWindowMax: MaxConnWindow, MaxIncomingStream: 256},
	PresetLowLatency: {MaxIdleTimeoutMs: 15000, KeepAliveMs: 5000, StreamWindowInit: 256 << 10, StreamWindowMax: MaxStreamWindow, ConnWindowMax: MaxConnWindow, MaxIncomingStream: 256},
	PresetBulk:       {MaxIdleTimeoutMs: 60000, KeepAliveMs: 15000, StreamWindowInit: 1 << 20, StreamWindowMax: MaxStreamWindow, ConnWindowMax: MaxConnWindow, MaxIncomingStream: 64},
}

// Params is the resolved transport configuration.
type Params struct {
	MaxIdleTimeout     time.Duration
	KeepAlive          time.Duration
	StreamWindowInit   uint64
	StreamWindowMax    uint64
	ConnWindowMax      uint64
	MaxIncomingStreams int64
	Mbps               int
}

// Params resolves preset + overrides + limits and enforces the wire.md
// section 2.3 ranges. The issuer calls it at mint time and the device again.
func (g *Grant) Params() (Params, error) { return Resolve(g.Preset, g.Overrides, g.Limits) }

// Resolve is Params without a Grant, for the issuer to validate requests.
func Resolve(preset string, o TransportParams, lim Limits) (Params, error) {
	base, ok := presets[preset]
	if !ok {
		return Params{}, bad("unknown preset %q", preset)
	}
	return ResolveWith(base, o, lim)
}

// ResolveWith applies overrides and limits to an explicit base. The internal
// rescue application uses it with its own fixed base.
func ResolveWith(base, o TransportParams, lim Limits) (Params, error) {
	capStreams := uint32(DefaultStreams)
	if lim.Streams > 0 && lim.Streams <= MaxStreams {
		capStreams = uint32(lim.Streams) // #nosec G115 -- bounded by MaxStreams above
	}
	if base.MaxIncomingStream > capStreams {
		base.MaxIncomingStream = capStreams // defaults clamp; only explicit overrides error
	}
	pick := func(v, d uint32) uint32 {
		if v != 0 {
			return v
		}
		return d
	}
	p := TransportParams{
		MaxIdleTimeoutMs:  pick(o.MaxIdleTimeoutMs, base.MaxIdleTimeoutMs),
		KeepAliveMs:       pick(o.KeepAliveMs, base.KeepAliveMs),
		StreamWindowInit:  pick(o.StreamWindowInit, base.StreamWindowInit),
		StreamWindowMax:   pick(o.StreamWindowMax, base.StreamWindowMax),
		ConnWindowMax:     pick(o.ConnWindowMax, base.ConnWindowMax),
		MaxIncomingStream: pick(o.MaxIncomingStream, base.MaxIncomingStream),
	}
	// A signed ceiling can be below the optional preset initial window.
	if o.StreamWindowInit == 0 {
		p.StreamWindowInit = min(p.StreamWindowInit, p.StreamWindowMax)
	}
	switch {
	case p.MaxIdleTimeoutMs < 10_000 || p.MaxIdleTimeoutMs > 300_000:
		return Params{}, bad("max idle timeout out of range")
	case p.KeepAliveMs < 2_000 || p.KeepAliveMs > 60_000:
		return Params{}, bad("keepalive out of range")
	case p.KeepAliveMs >= p.MaxIdleTimeoutMs:
		return Params{}, bad("keepalive must be below idle timeout")
	case p.StreamWindowMax > MaxStreamWindow || p.StreamWindowMax == 0:
		return Params{}, bad("stream window max out of range")
	case p.StreamWindowInit > p.StreamWindowMax || p.StreamWindowInit < 16<<10:
		return Params{}, bad("stream window init out of range")
	case p.ConnWindowMax > MaxConnWindow || p.ConnWindowMax < p.StreamWindowMax:
		return Params{}, bad("connection window max out of range")
	case p.MaxIncomingStream < 1 || p.MaxIncomingStream > capStreams:
		return Params{}, bad("max streams out of range")
	}
	return Params{
		MaxIdleTimeout:     time.Duration(p.MaxIdleTimeoutMs) * time.Millisecond,
		KeepAlive:          time.Duration(p.KeepAliveMs) * time.Millisecond,
		StreamWindowInit:   uint64(p.StreamWindowInit),
		StreamWindowMax:    uint64(p.StreamWindowMax),
		ConnWindowMax:      uint64(p.ConnWindowMax),
		MaxIncomingStreams: int64(p.MaxIncomingStream),
		Mbps:               lim.Mbps,
	}, nil
}
