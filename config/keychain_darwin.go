//go:build darwin

// Resolves a secret reference through the macOS Keychain.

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
	label := fmt.Sprintf("keychain://%s/%s lookup (%s)", service, account, macOSSecurityBinary)
	val, err := r.runHelper(ctx, argv, label)
	if err != nil {
		return "", fmt.Errorf("%w (ensure the generic password exists in your macOS Keychain, or switch to file:// or env://)", err)
	}
	return val, nil
}
