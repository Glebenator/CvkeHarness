//go:build !unix

// Provides a fallback private-directory check for TUI tests on non-Unix platforms.

package tui_test

func chainIsPrivate(string) bool { return true }
