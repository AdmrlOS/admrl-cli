package media

import (
	"errors"
	"net"
	"net/http"
	"syscall"
	"time"
)

// PublicTransport dials only public unicast addresses, checked after name
// resolution on every connection (redirects included): the addresses it
// reaches (image references, board blob URLs) come from users and signed
// records, and the builder may sit on a private network.
func PublicTransport() http.RoundTripper {
	d := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return err
		}
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() {
			return errors.New("address is not public")
		}
		return nil
	}}
	return &http.Transport{
		DialContext:           d.DialContext,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       60 * time.Second,
		ForceAttemptHTTP2:     true,
	}
}
