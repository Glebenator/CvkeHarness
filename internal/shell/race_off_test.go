//go:build !race

// Reports raceEnabled as false when shell tests build without the race detector.

package shell

const raceEnabled = false
