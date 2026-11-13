package cli

import (
	"context"
	"fmt"
	"github.com/AdmrlOS/edgewire"
	"net"
	"strings"
)

// Preserve the CLI's dual-loopback binding while the SDK owns UDP peers.
func (e *Env) forwardUDP(ctx context.Context, addr string, o edgewire.Options) error {
	addr = strings.TrimPrefix(addr, "udp://")
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	addrs := []string{addr}
	if host == "localhost" || net.ParseIP(host).IsLoopback() {
		addrs = []string{net.JoinHostPort("127.0.0.1", port), net.JoinHostPort("::1", port)}
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan error, len(addrs))
	for _, a := range addrs {
		go func() { results <- edgewire.Forward(ctx, "udp://"+a, o) }()
	}
	fmt.Fprintf(e.stderr, e.name()+": forwarding UDP %s -> %s on %s (Enter / Ctrl-T for path status)\n", strings.Join(addrs, ", "), o.Service, o.DeviceID)
	err = <-results
	cancelled := ctx.Err() != nil
	cancel()
	for range addrs[1:] {
		<-results
	}
	if cancelled {
		return nil
	}
	return sdkError(err)
}
