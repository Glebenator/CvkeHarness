//go:build !unix

// Provides a fallback private-directory check for connection tests on non-Unix platforms.

package connection

func chainIsPrivate(string) bool { return true }
