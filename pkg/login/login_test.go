package login

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/qdynamicsco/admrl-cli/pkg/api"
)

type script struct {
	start *api.DeviceAuth
	polls []error // nil = success
	n     int
	slept []time.Duration
}

func (s *script) StartLogin(context.Context, string, string, string) (*api.DeviceAuth, error) {
	if s.start == nil {
		return nil, errors.New("down")
	}
	return s.start, nil
}

func (s *script) PollToken(context.Context, string) (*api.TokenResponse, error) {
	if s.n >= len(s.polls) {
		return nil, &api.Error{Status: 400, Code: "expired_token"}
	}
	err := s.polls[s.n]
	s.n++
	if err != nil {
		return nil, err
	}
	return &api.TokenResponse{AccessToken: "admrl_cli_t", UserID: "u1"}, nil
}

func pending(code string) error { return &api.Error{Status: 400, Code: code} }

func run(s *script) (*api.TokenResponse, string, error) {
	var out bytes.Buffer
	tok, err := Run(context.Background(), s, Options{Out: &out, Sleep: func(ctx context.Context, d time.Duration) error {
		s.slept = append(s.slept, d)
		return ctx.Err()
	}})
	return tok, out.String(), err
}

func da() *api.DeviceAuth {
	return &api.DeviceAuth{DeviceCode: "dc", UserCode: "BCDF-GHJK", VerificationURI: "https://p/cli/activate",
		VerificationURIComplete: "https://p/cli/activate?code=BCDF-GHJK", ExpiresIn: 600, Interval: 5}
}

func TestApprovedAfterPending(t *testing.T) {
	s := &script{start: da(), polls: []error{pending("authorization_pending"), pending("slow_down"), errors.New("network blip"), nil}}
	tok, out, err := run(s)
	if err != nil || tok.AccessToken != "admrl_cli_t" {
		t.Fatalf("%v", err)
	}
	if !strings.Contains(out, "https://p/cli/activate?code=BCDF-GHJK") || !strings.Contains(out, "BCDF-GHJK") {
		t.Fatalf("instructions: %q", out)
	}
	want := []time.Duration{5 * time.Second, 5 * time.Second, 10 * time.Second, 10 * time.Second}
	for i, d := range want {
		if s.slept[i] != d {
			t.Fatalf("intervals %v, want %v (slow_down adds 5s)", s.slept, want)
		}
	}
}

func TestTerminalStates(t *testing.T) {
	if _, _, err := run(&script{start: da(), polls: []error{pending("access_denied")}}); !errors.Is(err, ErrDenied) {
		t.Fatalf("denied: %v", err)
	}
	if _, _, err := run(&script{start: da(), polls: []error{pending("expired_token")}}); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired: %v", err)
	}
	if _, _, err := run(&script{start: da(), polls: []error{&api.Error{Status: 500, Message: "boom"}}}); err == nil || errors.Is(err, ErrExpired) {
		t.Fatalf("server error: %v", err)
	}
	if _, _, err := run(&script{}); err == nil || !strings.Contains(err.Error(), "start sign-in") {
		t.Fatalf("start failure: %v", err)
	}
	// No complete URI: fall back to the plain one; a zero interval is 5s.
	d := da()
	d.VerificationURIComplete, d.Interval = "", 0
	s := &script{start: d, polls: []error{nil}}
	_, out, err := run(s)
	if err != nil || !strings.Contains(out, "https://p/cli/activate\n") || s.slept[0] != 5*time.Second {
		t.Fatalf("%v %q %v", err, out, s.slept)
	}
}

func TestApprovalLinkOpenedAfterInstructions(t *testing.T) {
	for _, complete := range []string{"https://p/cli/activate?code=BCDF-GHJK", ""} {
		t.Run(complete, func(t *testing.T) {
			d := da()
			d.VerificationURIComplete = complete
			want := complete
			if want == "" {
				want = d.VerificationURI
			}
			var out bytes.Buffer
			var opened []string
			_, err := Run(context.Background(), &script{start: d, polls: []error{nil}}, Options{
				Out: &out,
				OpenURL: func(link string) {
					if !strings.Contains(out.String(), want) || !strings.Contains(out.String(), "check the code matches:  BCDF-GHJK") {
						t.Fatalf("opened before manual instructions: %q", out.String())
					}
					opened = append(opened, link)
				},
				Sleep: func(context.Context, time.Duration) error { return nil },
			})
			if err != nil || len(opened) != 1 || opened[0] != want {
				t.Fatalf("opened=%v want=%q err=%v", opened, want, err)
			}
		})
	}
}

func TestDeadline(t *testing.T) {
	d := da()
	d.ExpiresIn = 1
	_, err := Run(context.Background(), &script{start: d, polls: []error{pending("authorization_pending")}}, Options{})
	if !errors.Is(err, ErrExpired) {
		t.Fatalf("%v", err)
	}
}
