//go:build !linux && !darwin

// Stubs filesystem capacity checks on platforms other than Linux and macOS.

package recovery

import "context"

func (e *Engine) checkCapacity(context.Context, *Operation) error {
	return ErrUnsupportedPlatform
}
