//go:build !unix

// Supplies the config directory permission assertion for non-Unix tests.

package cmd

func chainIsPrivate(string) bool { return true }
