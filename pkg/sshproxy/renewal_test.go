package sshproxy

import (
	"context"
	"fmt"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"encoding/json"

	"github.com/AdmrlOS/admiral-edgewire-platform/identity"
	"github.com/AdmrlOS/admiral-edgewire-platform/rescue"
	"github.com/AdmrlOS/admiral-edgewire-platform/trust"

	"github.com/nats-io/nats.go"
	"github.com/qdynamicsco/admrl-cli/pkg/api"
)

func TestRenewalReconnectUsesRotatedJWT(t *testing.T) {
	for _, mode := range []Mode{RelayOnly, DirectOnly} {
		t.Run(fmt.Sprint(mode), func(t *testing.T) { testRenewalReconnect(t, mode) })
	}
}

func testRenewalReconnect(t *testing.T, mode Mode) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	seen := make(chan string, 8)
	broker := newAuthBroker(t)
	url := broker.server.ClientURL()
	var initialJWT, rotatedJWT string
	var hostSession atomic.Pointer[rescue.Session]
	issuerKey, _ := identity.Generate()
	deviceKey, _ := identity.Generate()
	iss := rescue.NewIssuer(issuerKey)
	devTrust := rescue.NewTrustStore()
	devTrust.Add(iss.KID, rescue.ScopeRescue, issuerKey.Public())
	// The client holds only a rescue root: the open and every renewal must
	// carry the issuer certificate, verified before the grant.
	chain, cert := rootOnlyChain(t, issuerKey)
	var first rescue.SignedGrant
	hostDone := make(chan struct{})
	issue := func(_ context.Context, dev string, k api.SessionKeys) (*api.SSHSession, error) {
		sg, g, err := rescue.MintGrant(iss, rescue.MintParams{Application: rescue.ApplicationWorkloadExec, Org: devID, Dev: dev, Principal: "user:test", ClientPub: k.Client, DevicePub: deviceKey.Public(), NATS: true, Now: time.Now().Add(-60 * time.Second), TTL: 90 * time.Second})
		if err != nil {
			return nil, err
		}
		first = sg
		initialJWT = broker.credential(t, k.NATS, broker.old, dev, g.SID, false)
		rotatedJWT = broker.credential(t, k.NATS, broker.next, dev, g.SID, false)
		deviceJWT := broker.credential(t, authPublic(t, broker.device), broker.account, dev, g.SID, true)
		hostNC, err := nats.Connect(url, nats.UserJWT(func() (string, error) { return deviceJWT, nil }, broker.device.Sign))
		if err != nil {
			return nil, err
		}
		t.Cleanup(hostNC.Close)
		sig, err := rescue.NewNATS(hostNC, rescue.SideDevice, dev, g.SID)
		if err != nil {
			return nil, err
		}
		answer := make(chan rescue.ICEInfo, 1)
		go func() {
			defer close(hostDone)
			h, err := rescue.Accept(ctx, sg, sig, nil, rescue.HostOptions{Key: deviceKey, Trust: devTrust, Application: g.Application, IncludeLoopback: true, Answer: func(i rescue.ICEInfo) error { answer <- i; return nil }})
			if err != nil {
				return
			}
			defer h.Close()
			hostSession.Store(h)
			stream, err := h.AcceptStream(ctx)
			if err != nil {
				return
			}
			defer stream.Close()
			io.Copy(stream, stream)
		}()
		select {
		case ice := <-answer:
			return &api.SSHSession{SignedGrant: &sg, IssuerCert: &cert, DeviceICE: &ice, SessionID: g.SID, NATSURLs: []string{url}, NATSJWT: initialJWT, InboxPrefix: "_INBOX." + g.SID}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	var renewed atomic.Bool
	s, err := OpenWith(ctx, issue, Options{DeviceID: devID, Application: rescue.ApplicationWorkloadExec, Mode: mode, Trust: chain, Insecure: true, Loopback: true, RenewCert: func(renewCtx context.Context, _ string, _ rescue.SignedGrant, _ string) (rescue.SignedGrant, *trust.SignedObject, string, error) {
		if api.OrgFrom(renewCtx) != devID {
			t.Error("renewal lost verified grant organisation")
		}
		var wire map[string]any
		if err := rescue.Unmarshal(first.Grant, &wire); err != nil {
			return rescue.SignedGrant{}, nil, "", err
		}
		wire["exp"] = time.Now().Add(5 * time.Minute).Unix()
		raw, err := rescue.Marshal(wire)
		if err != nil {
			return rescue.SignedGrant{}, nil, "", err
		}
		next, err := iss.SignRaw(raw)
		renewed.Store(true)
		return next, &cert, rotatedJWT, err
	}})
	if err != nil {
		t.Fatal(err)
	}
	var ended atomic.Int32
	s.opts.End = func(endCtx context.Context, _ string) error {
		if api.OrgFrom(endCtx) != devID {
			t.Error("close lost verified grant organisation")
		}
		ended.Add(1)
		return nil
	}
	defer func() {
		s.Close()
		s.Close()
		if ended.Load() != 1 {
			t.Errorf("close count %d", ended.Load())
		}
	}()
	jwtCB := s.nc.Opts.UserJWT
	s.nc.Opts.UserJWT = func() (string, error) { jwt, err := jwtCB(); seen <- jwt; return jwt, err }
	err = s.Run(ctx, func(stream io.ReadWriteCloser) error {
		if _, err := stream.Write([]byte("ready")); err != nil {
			return err
		}
		b := make([]byte, 5)
		if _, err := io.ReadFull(stream, b); err != nil {
			return err
		}
		for !renewed.Load() {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(10 * time.Millisecond):
			}
		}
		// The callback runs only after the device accepts the renewed grant.
		deadline := time.Now().Add(2 * time.Second)
		for s.jwt.Load().(string) != rotatedJWT && time.Now().Before(deadline) {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(10 * time.Millisecond):
			}
		}
		if hostSession.Load() == nil {
			t.Fatal("missing authenticated device")
		}
		broker.retire(t)
		broker.refuse(t, initialJWT, s.nc.Opts.SignatureCB)
		broker.refuse(t, rotatedJWT, broker.device.Sign)
		if err := s.nc.ForceReconnect(); err != nil {
			return err
		}
		select {
		case got := <-seen:
			if got != rotatedJWT {
				t.Error("reconnect did not use rotated credential")
			}
			if err := s.nc.FlushTimeout(time.Second); err != nil {
				return err
			}
			if _, err := stream.Write([]byte("after")); err != nil {
				return err
			}
			if _, err := io.ReadFull(stream, b); err != nil {
				return err
			}
			if string(b) != "after" {
				t.Error("payload lost after authenticated reconnect")
			}
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	if err != nil {
		t.Fatal(err)
	}
}

// rootOnlyChain is a client chain holding only a fresh rescue root, and that
// root's certificate for issuer.
func rootOnlyChain(t *testing.T, issuer *identity.Keypair) (*rescue.Chain, trust.SignedObject) {
	t.Helper()
	root, _ := identity.Generate()
	ed, ml := root.Public().B64()
	file, _ := json.Marshal([]map[string]any{{"kid": rescue.KID(root.Public()), "scope": rescue.ScopeRescue, "role": "root", "ed25519": ed, "mldsa65": ml}})
	chain, err := rescue.NewChain(file, rescue.ChainOptions{})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	cert, err := trust.SignCert(root, trust.IssuerCert{V: 1, KID: rescue.KID(issuer.Public()), Scope: rescue.ScopeRescue, Pub: issuer.Public(), Serial: 1, NBF: now.Add(-time.Hour).Unix(), EXP: now.Add(24 * time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	return chain, cert
}
