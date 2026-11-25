// Package termui holds terminal rendering helpers shared by the CLI and the
// Bubbletea TUI, chiefly the universal terminal sanitizer.
//
// Plan section 2.7: every untrusted string (model output, tool output,
// Effect Card fields, error text) passes through Sanitize before it reaches
// a terminal, stripping C0/C1 controls, CSI/OSC/DCS escapes, Unicode Bidi
// overrides and tag characters.
//
// Sanitize's signature is the contract; its body is a PLACEHOLDER that S1-07
// replaces (sanitize.go) together with the CLI approval.Broker.
package termui
