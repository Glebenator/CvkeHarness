//go:build !(linux || darwin)

package tui

import (
	"os"
	"time"
)

func queryBackground(_, _ *os.File, _ time.Duration, _ bool) (string, error) {
	return "", errNoQuery
}
