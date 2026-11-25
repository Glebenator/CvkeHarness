package termui

// Sanitize returns s safe to write to a terminal. Newlines and tabs survive;
// every other control or escape sequence is removed or made visible.
//
// PLACEHOLDER(S1-07): currently returns s unchanged.
func Sanitize(s string) string { return s }
