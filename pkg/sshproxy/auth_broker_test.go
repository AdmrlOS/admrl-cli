package sshproxy

import (
	"errors"
	jwt "github.com/nats-io/jwt/v2"
	ns "github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nkeys"
	"testing"
	"time"
)

type authBroker struct {
	server                     *ns.Server
	account, old, next, device nkeys.KeyPair
	claims                     *jwt.AccountClaims
}

func newAuthBroker(t *testing.T) *authBroker {
	t.Helper()
	key := func(kind nkeys.PrefixByte) nkeys.KeyPair {
		k, e := nkeys.CreatePair(kind)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(k.Wipe)
		return k
	}
	op := key(nkeys.PrefixByteOperator)
	f := &authBroker{account: key(nkeys.PrefixByteAccount), old: key(nkeys.PrefixByteAccount), next: key(nkeys.PrefixByteAccount), device: key(nkeys.PrefixByteUser)}
	f.claims = jwt.NewAccountClaims(authPublic(t, f.account))
	f.claims.SigningKeys.Add(authPublic(t, f.old), authPublic(t, f.next))
	accountJWT, e := f.claims.Encode(op)
	if e != nil {
		t.Fatal(e)
	}
	resolver := &ns.MemAccResolver{}
	if e = resolver.Store(authPublic(t, f.account), accountJWT); e != nil {
		t.Fatal(e)
	}
	f.server, e = ns.NewServer(&ns.Options{Host: "127.0.0.1", Port: -1, NoLog: true, NoSigs: true, TrustedOperators: []*jwt.OperatorClaims{jwt.NewOperatorClaims(authPublic(t, op))}, AccountResolver: resolver})
	if e != nil {
		t.Fatal(e)
	}
	go f.server.Start()
	if !f.server.ReadyForConnections(time.Second) {
		t.Fatal("broker not ready")
	}
	t.Cleanup(func() { f.server.Shutdown(); f.server.WaitForShutdown() })
	return f
}
func authPublic(t *testing.T, k nkeys.KeyPair) string {
	t.Helper()
	p, e := k.PublicKey()
	if e != nil {
		t.Fatal(e)
	}
	return p
}
func (f *authBroker) credential(t *testing.T, user string, signer nkeys.KeyPair, dev, sid string, device bool) string {
	t.Helper()
	c := jwt.NewUserClaims(user)
	c.IssuerAccount = authPublic(t, f.account)
	c.Expires = time.Now().Add(time.Hour).Unix()
	pub, sub := "cmd."+dev+".ew."+sid+".c2s", "edge."+dev+".ew."+sid+".s2c"
	if device {
		pub, sub = sub, pub
	}
	c.Pub.Allow = jwt.StringList{pub}
	c.Sub.Allow = jwt.StringList{sub}
	token, e := c.Encode(signer)
	if e != nil {
		t.Fatal(e)
	}
	return token
}
func (f *authBroker) refuse(t *testing.T, token string, sign nats.SignatureHandler) {
	t.Helper()
	c, e := nats.Connect(f.server.ClientURL(), nats.NoReconnect(), nats.Timeout(time.Second), nats.UserJWT(func() (string, error) { return token, nil }, sign))
	if c != nil {
		c.Close()
	}
	if !errors.Is(e, nats.ErrAuthorization) {
		t.Fatalf("expected auth refusal: %v", e)
	}
}
func (f *authBroker) retire(t *testing.T) {
	t.Helper()
	f.claims.SigningKeys.Remove(authPublic(t, f.old))
	a, e := f.server.LookupAccount(authPublic(t, f.account))
	if e != nil {
		t.Fatal(e)
	}
	f.server.UpdateAccountClaims(a, f.claims)
}
