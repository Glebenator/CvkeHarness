//go:build !unix

// Supplies the unsupported detached process result for non-Unix tests.

package config

import "errors"

func spawnDetachedSleeper() error { return errors.New("detached sleeper unsupported") }
