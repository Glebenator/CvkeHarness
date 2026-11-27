//go:build !(linux || darwin)

package tui

import (
	"os"
	"time"
)

// queryBackground does not query on this platform; the TUI starts with the
// COLORFGBG hint or a dark-background palette.
func queryBackground(_, _ *os.File, _ time.Duration, _ bool) (string, error) {
	return "", errNoQuery
}
