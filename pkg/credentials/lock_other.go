//go:build !unix

package credentials

import "context"

// Lock is a no-op where advisory file locks are not available: concurrent
// admrl processes may each run a sign-in.
func (s *Store) Lock(ctx context.Context, onWait func()) (func(), error) {
	return func() {}, ctx.Err()
}
