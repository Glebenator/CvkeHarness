// Package tui implements the full-screen Bubble Tea terminal UI for
// CvkeHarness v2.
//
// The package is organized around a reusable Shell (persistent security status
// chrome, a 4-tab view switcher, a footer with context-sensitive hints, and a
// modal overlay layer) plus the primary Chat & Activity view. Later tasks plug
// in the Effect Card approval modal and broker (S3-08) and the Jobs/Runs and
// Config/Doctor views (S3-09) through the View and Modal interfaces.
//
// Every untrusted string rendered by the TUI passes through SafeLine or
// SafeText (secret masking + internal/termui sanitization) before layout.
// No code in this package touches os.Stdin or os.Stdout directly.
package tui
