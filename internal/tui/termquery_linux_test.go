//go:build linux

// Defines the Linux TCGETS ioctl constant for terminal-query restoration tests.

package tui

import "golang.org/x/sys/unix"

const ioctlGetTermios = unix.TCGETS
