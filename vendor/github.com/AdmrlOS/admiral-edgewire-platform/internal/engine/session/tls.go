package session

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"sync"
	"time"
)

// ALPNStandard is the only customer application protocol. A peer that offers
// anything else, including the removed edgewire/1, fails the handshake
// (spec/wire.md section 2.1). The internal rescue application supplies its own
// identifier through Config.ALPN.
const ALPNStandard = "edgewire"

// ALPNLAN is the customer LAN application protocol (spec/lan.md section 6.2).
// It is never offered or accepted on an ALPNStandard session and vice versa.
const ALPNLAN = "edgewire-lan"

// Go ignores the order of tls.Config.CurvePreferences and ranks X25519MLKEM768
// above SecP384r1MLKEM1024, so listing both on both ends would always
// negotiate X25519MLKEM768. The client therefore offers only
// SecP384r1MLKEM1024 by default; the device also accepts X25519MLKEM768 so a
// client can opt into it with Config.Curves. No pure ML-KEM: the classical
// component stays.
var (
	DefaultClientCurves = []tls.CurveID{tls.SecP384r1MLKEM1024}
	DefaultServerCurves = []tls.CurveID{tls.SecP384r1MLKEM1024, tls.X25519MLKEM768}
)

// hybridGroups are the only key exchange groups a session may be configured
// with: each pairs a classical group with ML-KEM, so harvest-now-decrypt-later
// needs both broken. A classical-only entry would silently downgrade.
var hybridGroups = map[tls.CurveID]bool{
	tls.SecP384r1MLKEM1024: true,
	tls.X25519MLKEM768:     true,
	tls.SecP256r1MLKEM768:  true,
}

func checkCurves(curves []tls.CurveID) error {
	for _, c := range curves {
		if !hybridGroups[c] {
			return fmt.Errorf("session: curve %v is not a hybrid post-quantum group", c)
		}
	}
	return nil
}

// spkiRec records the peer certificate SPKI seen by VerifyPeerCertificate.
type spkiRec struct {
	mu    sync.Mutex
	local []byte
	peer  []byte
}

// record is a VerifyConnection hook rather than VerifyPeerCertificate so it
// also runs if a handshake were ever resumed.
func (r *spkiRec) record(cs tls.ConnectionState) error {
	if len(cs.PeerCertificates) == 0 {
		return errors.New("session: no peer certificate")
	}
	r.mu.Lock()
	r.peer = cs.PeerCertificates[0].RawSubjectPublicKeyInfo
	r.mu.Unlock()
	return nil
}

func (r *spkiRec) spki() (local, peer []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.local, r.peer
}

// newTLS builds the ephemeral-cert TLS config. The certificate is not the
// identity; Auth is. A fresh key is generated for every connection.
func newTLS(server bool, alpn string, curves []tls.CurveID) (*tls.Config, *spkiRec, error) {
	if err := checkCurves(curves); err != nil {
		return nil, nil, err
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "edgewire"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, pub, priv)
	if err != nil {
		return nil, nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}
	rec := &spkiRec{local: leaf.RawSubjectPublicKeyInfo}
	if len(curves) == 0 {
		curves = DefaultClientCurves
		if server {
			curves = DefaultServerCurves
		}
	}
	cfg := &tls.Config{
		Certificates:           []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}},
		MinVersion:             tls.VersionTLS13,
		CurvePreferences:       curves,
		NextProtos:             []string{alpn},
		VerifyConnection:       rec.record,
		SessionTicketsDisabled: true, // every connection is fresh: new cert, new Auth
	}
	if server {
		cfg.ClientAuth = tls.RequireAnyClientCert
	} else {
		cfg.InsecureSkipVerify = true // #nosec G402 -- identity is proven by the hybrid Auth message
		cfg.ServerName = "edgewire"
	}
	return cfg, rec, nil
}
