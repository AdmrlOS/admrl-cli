//go:build !unix

package credentials

// lockFile is a no-op where advisory file locks are not available: the
// atomic rename in Save still prevents a torn file, only the lost-update
// window remains.
func lockFile(string) (func(), error) { return func() {}, nil }
