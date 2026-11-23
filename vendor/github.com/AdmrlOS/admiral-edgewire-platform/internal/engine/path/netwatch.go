package path

import (
	"context"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/pion/transport/v5"
)

// WatchInterval is how often WatchInterfaces re-reads the host's addresses
// when no kernel notification source is available (injected or virtual
// stacks, non-Linux hosts). A read is one getifaddrs/netlink dump.
const WatchInterval = 250 * time.Millisecond

// watchFallback is the safety re-read while a kernel notification source is
// live: it only covers a lost notification (socket buffer overrun).
const watchFallback = 30 * time.Second

// WatchInterfaces polls the host's usable unicast addresses (interfaces kept
// by filter, loopback and link-local excluded) and sends on the returned
// channel whenever the set changes. n lists interfaces and defaults to the
// real host; the channel is closed when ctx ends.
func WatchInterfaces(ctx context.Context, n transport.Net, filter func(string) bool, every time.Duration) <-chan struct{} {
	if filter == nil {
		filter = DefaultInterfaceFilter
	}
	return watchFrom(ctx, n, filter, every, addrSignature(n, filter), false)
}

// watchFrom is WatchInterfaces with an explicit baseline, so a change that
// happens before the watcher goroutine first runs is not mistaken for the
// starting state.
func watchFrom(ctx context.Context, n transport.Net, filter func(string) bool, every time.Duration, last string, includeLoopback bool) <-chan struct{} {
	if every <= 0 {
		every = WatchInterval
	}
	out := make(chan struct{}, 1)
	// The real host on Linux: the kernel announces link and address changes
	// on a netlink route socket, so the idle path costs nothing.
	var kick <-chan struct{}
	if n == nil {
		if k, stop := routeChanges(); k != nil {
			kick = k
			context.AfterFunc(ctx, stop)
			every = max(every, watchFallback)
		}
	}
	go func() {
		defer close(out)
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			case _, ok := <-kick:
				if !ok { // notification source failed: back to polling
					kick = nil
					t.Reset(WatchInterval)
				}
			}
			if cur := addrSignatureWithLoopback(n, filter, includeLoopback); cur != last {
				last = cur
				select {
				case out <- struct{}{}:
				default:
				}
			}
		}
	}()
	return out
}

// localAddrs returns the usable unicast addresses of the host.
func localAddrs(n transport.Net, filter func(string) bool) []netip.Addr {
	return localAddrsWithLoopback(n, filter, false)
}

// localAddrsWithLoopback applies the same loopback policy as ICE gathering.
// UP state, interface filters and unusable-address exclusions always apply.
func localAddrsWithLoopback(n transport.Net, filter func(string) bool, includeLoopback bool) []netip.Addr {
	var ifs []*transport.Interface
	var err error
	if n != nil {
		ifs, err = n.Interfaces()
	} else {
		var real []net.Interface
		if real, err = net.Interfaces(); err == nil {
			for i := range real {
				ifc := transport.NewInterface(real[i])
				// NewInterface copies metadata, not transport's private address slice.
				addrs, e := real[i].Addrs()
				if e != nil {
					continue
				}
				for _, a := range addrs {
					ifc.AddAddress(a)
				}
				ifs = append(ifs, ifc)
			}
		}
	}
	if err != nil {
		return nil
	}
	var out []netip.Addr
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp == 0 || (!includeLoopback && ifc.Flags&net.FlagLoopback != 0) || !filter(ifc.Name) {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if x, ok := netip.AddrFromSlice(ip); ok {
				x = x.Unmap()
				if x.IsLinkLocalUnicast() || (!includeLoopback && x.IsLoopback()) || x.IsMulticast() || x.IsUnspecified() {
					continue
				}
				out = append(out, x)
			}
		}
	}
	return out
}

func addrSignature(n transport.Net, filter func(string) bool) string {
	return addrSignatureWithLoopback(n, filter, false)
}

func addrSignatureWithLoopback(n transport.Net, filter func(string) bool, includeLoopback bool) string {
	as := localAddrsWithLoopback(n, filter, includeLoopback)
	ss := make([]string, len(as))
	for i, a := range as {
		ss[i] = a.String()
	}
	sort.Strings(ss)
	return strings.Join(ss, ",")
}
