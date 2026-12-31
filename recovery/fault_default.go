//go:build !recoveryfault

// Provides a no-op fault injection hook for standard builds without the recoveryfault tag.

package recovery

func buildFaultHook() func(string, int) error { return nil }
