//go:build !race

// Reports raceEnabled as false when tests build without the race detector.

package proc

const raceEnabled = false
