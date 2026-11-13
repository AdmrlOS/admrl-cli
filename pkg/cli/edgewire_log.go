package cli

import (
	"context"
	"fmt"
	"log/slog"
)

// SDK event hook keeps recovery visible without printing engine debug traffic.
type sdkLog struct {
	slog.Handler
	e       *Env
	verbose bool
}

func (h sdkLog) Enabled(ctx context.Context, level slog.Level) bool { return true }
func (h sdkLog) Handle(ctx context.Context, r slog.Record) error {
	event := ""
	r.Attrs(func(a slog.Attr) bool {
		if a.Key == "event" {
			event = a.Value.String()
		}
		return true
	})
	switch event {
	case "degraded":
		fmt.Fprintln(h.e.stderr, h.e.name()+": [mesh] path degraded; recovering")
	case "recovered":
		fmt.Fprintln(h.e.stderr, h.e.name()+": [mesh] path recovered")
	case "signalling-reconnected":
		fmt.Fprintln(h.e.stderr, h.e.name()+": [mesh] signalling reconnected")
	case "renewal-retry":
		fmt.Fprintln(h.e.stderr, h.e.name()+": [mesh] grant renewal failed; retrying")
	default:
		if h.verbose || r.Level >= slog.LevelWarn {
			return h.Handler.Handle(ctx, r)
		}
	}
	return nil
}
func (h sdkLog) WithAttrs(a []slog.Attr) slog.Handler { h.Handler = h.Handler.WithAttrs(a); return h }
func (h sdkLog) WithGroup(g string) slog.Handler      { h.Handler = h.Handler.WithGroup(g); return h }
