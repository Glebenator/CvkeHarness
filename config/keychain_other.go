//go:build !darwin

package config

import (
	"context"
	"fmt"
	"runtime"
)

func (r *Resolver) resolveKeychain(_ context.Context, service, account string) (string, error) {
	return "", fmt.Errorf("keychain://%s/%s: keychain:// secret references are unsupported on %s (macOS only); use file://, env://, or exec:// instead", service, account, runtime.GOOS)
}
