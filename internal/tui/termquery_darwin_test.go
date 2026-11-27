//go:build darwin

// Defines the macOS TIOCGETA ioctl constant for terminal-query restoration tests.

package tui

import "golang.org/x/sys/unix"

const ioctlGetTermios = unix.TIOCGETA
