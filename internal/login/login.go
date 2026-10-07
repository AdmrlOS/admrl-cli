// Package login runs the admrl device-code sign-in.
package login

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/qdynamicsco/admrl-cli/internal/api"
)

// Client is the subset of api.Client used here.
type Client interface {
	StartLogin(ctx context.Context, clientName, clientHost, clientVersion string) (*api.DeviceAuth, error)
	PollToken(ctx context.Context, deviceCode string) (*api.TokenResponse, error)
}

// Options configures a sign-in.
type Options struct {
	ClientName    string
	ClientHost    string
	ClientVersion string
	// Out receives the instructions for the user.
	Out io.Writer
	// OpenURL, if set, is called with the approval link once it is shown
	// (best effort browser launch).
	OpenURL func(url string)
	// Sleep waits between polls (tests replace it).
	Sleep func(ctx context.Context, d time.Duration) error
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

var (
	ErrDenied  = errors.New("sign-in was denied in the portal")
	ErrExpired = errors.New("the code expired before it was approved: run `admrl login` again")
)

// Run starts a login, tells the user where to approve it, and polls until
// it is approved, denied or expired.
func Run(ctx context.Context, c Client, o Options) (*api.TokenResponse, error) {
	if o.Sleep == nil {
		o.Sleep = sleepCtx
	}
	if o.Out == nil {
		o.Out = io.Discard
	}
	da, err := c.StartLogin(ctx, o.ClientName, o.ClientHost, o.ClientVersion)
	if err != nil {
		return nil, fmt.Errorf("start sign-in: %w", err)
	}

	link := da.VerificationURIComplete
	if link == "" {
		link = da.VerificationURI
	}
	fmt.Fprintf(o.Out, "\nTo sign in, open:\n\n    %s\n\nand check the code matches:  %s\n\n", link, da.UserCode)
	if o.OpenURL != nil {
		o.OpenURL(link)
	}
	fmt.Fprintf(o.Out, "Waiting for approval (expires in %s)...\n", time.Duration(da.ExpiresIn)*time.Second)

	interval := time.Duration(da.Interval) * time.Second
	if interval < time.Second {
		interval = 5 * time.Second
	}
	deadline := time.Now().Add(time.Duration(da.ExpiresIn) * time.Second)
	if da.ExpiresIn <= 0 {
		deadline = time.Now().Add(10 * time.Minute)
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()

	for {
		if err := o.Sleep(ctx, interval); err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				return nil, ErrExpired
			}
			return nil, err
		}
		tok, err := c.PollToken(ctx, da.DeviceCode)
		if err == nil {
			return tok, nil
		}
		var apiErr *api.Error
		if !errors.As(err, &apiErr) {
			// Network blips: keep polling until the code expires.
			if ctx.Err() != nil {
				return nil, ErrExpired
			}
			continue
		}
		switch apiErr.Code {
		case "authorization_pending":
		case "slow_down":
			interval += 5 * time.Second // RFC 8628 section 3.5
		case "access_denied":
			return nil, ErrDenied
		case "expired_token":
			return nil, ErrExpired
		default:
			return nil, fmt.Errorf("sign-in failed: %w", err)
		}
	}
}
