//go:build !(linux || darwin)

// Provides a no-op terminal background query stub for platforms other than Linux and macOS.

package tui

import (
	"os"
	"time"
)

func queryBackground(_, _ *os.File, _ time.Duration, _ bool) (string, error) {
	return "", errNoQuery
}
