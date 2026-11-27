//go:build !unix

package config

import "errors"

func spawnDetachedSleeper() error { return errors.New("detached sleeper unsupported") }
