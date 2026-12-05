//go:build !unix

package cli

// lockJournal is a no-op where advisory file locks are not available.
// shortcut: two 'approve watch' processes on one keys directory are not
// excluded on Windows; add LockFileEx if a Windows signer service is needed.
func lockJournal(string) (func(), error) { return func() {}, nil }
