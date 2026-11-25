// Package termui holds terminal rendering helpers shared by the CLI and the
// Bubbletea TUI, chiefly the universal terminal sanitizer.
//
// Plan section 2.7: every untrusted string (model output, tool output,
// Effect Card fields, error text) passes through Sanitize (or SanitizeLine for
// single-line fields) before it reaches a terminal, stripping C0/C1 controls,
// CSI/OSC/DCS escapes, Unicode Bidi overrides and tag characters.
package termui
