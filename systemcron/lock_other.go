//go:build !unix

// Reports that crontab writer locking is unsupported on non-Unix platforms.

package systemcron

import "context"

func lockWriter(context.Context, string) (func(), error) {
	return nil, ErrUnsupportedPlatform
}
