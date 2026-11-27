//go:build !unix

package config

import "testing"

const orphanPIDEnv = "CVKE_TEST_ORPHAN_PIDFILE"

func spawnDetachedSleeper() {}

func killDetachedSleeper(*testing.T, string) {}
