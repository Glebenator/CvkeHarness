//go:build !unix

// Provides a fallback private-directory check for doctor tests on non-Unix platforms.

package doctor

func chainIsPrivate(string) bool { return true }
