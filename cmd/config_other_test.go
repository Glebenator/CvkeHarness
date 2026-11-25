//go:build !unix

package cmd

func chainIsPrivate(string) bool { return true }
