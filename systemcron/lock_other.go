//go:build !unix

package systemcron

import "context"

func lockWriter(context.Context, string) (func(), error) {
	return nil, ErrUnsupportedPlatform
}
