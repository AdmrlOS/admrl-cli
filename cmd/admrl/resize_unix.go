//go:build unix

package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/qdynamicsco/admrl-cli/internal/execclient"
)

// watchResize sends the terminal size to out on every SIGWINCH until ctx ends.
func watchResize(ctx context.Context, size func() (int, int), out chan execclient.Size) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGWINCH)
	go func() {
		defer signal.Stop(ch)
		for {
			select {
			case <-ctx.Done():
				return
			case <-ch:
				r, c := size()
				sz := execclient.Size{Rows: r, Cols: c}
				select {
				case out <- sz:
				default: // a resize is already pending; keep the newest
					select {
					case <-out:
					default:
					}
					select {
					case out <- sz:
					default:
					}
				}
			}
		}
	}()
}
