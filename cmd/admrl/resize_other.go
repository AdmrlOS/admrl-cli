//go:build !unix

package main

import (
	"context"

	"github.com/qdynamicsco/admrl-cli/internal/execclient"
)

// watchResize is a no-op where there is no SIGWINCH: the terminal keeps the
// size it had when the session started.
func watchResize(context.Context, func() (int, int), chan execclient.Size) {}
