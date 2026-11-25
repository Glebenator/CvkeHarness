//go:build darwin

package config

import (
	"context"
	"fmt"
)

const macOSSecurityBinary = "/usr/bin/security"

func (r *Resolver) resolveKeychain(ctx context.Context, service, account string) (string, error) {
	argv := []string{
		macOSSecurityBinary,
		"find-generic-password",
		"-s", service,
		"-a", account,
		"-w",
	}
	val, err := r.runFixedArgv(ctx, argv, fmt.Sprintf("keychain://%s/%s", service, account))
	if err != nil {
		return "", fmt.Errorf("keychain://%s/%s: %w (ensure the generic password exists in your macOS Keychain or switch to file:// or env://)", service, account, err)
	}
	return val, nil
}
