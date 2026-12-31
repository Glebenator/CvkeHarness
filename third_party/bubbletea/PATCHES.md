# Local patch of github.com/charmbracelet/bubbletea v1.3.10

This directory is the upstream v1.3.10 module (non-test sources, `go.mod`,
`LICENSE`, verified against the `go.sum` hash before copying), used through a
`replace` directive in the root `go.mod`. Two changes:

- `tea_init.go` is removed. Upstream's package `init` calls
  `lipgloss.HasDarkBackground()`, which writes an OSC 11 background-colour
  query and a CSI 6n cursor-position request to stdout and waits up to five
  seconds for a reply. Because the TUI is linked into the single
  `cvkeharness` binary, every command (`policy ack`, `jobs repin`,
  `daemon run`, ...) did this before Cobra dispatched it, and stalled on a
  terminal or pty that does not answer.

`cvkeharness tui` now performs that query itself, once, before the program
takes the terminal, with a bounded wait (`internal/tui.DetectBackground`),
and sets the result on Lip Gloss explicitly so no later render queries.

Upstream removes this workaround in v2. Drop the patch when moving to v2, or
when a v1 release removes the init.

- `exec.go` and `tea.go` ignore SIGINT for one second after a command started
  with `Exec` ends. Ctrl+C in that command reaches the whole foreground
  process group. Upstream listens again as soon as the command ends, so a
  signal handled a moment late ended the TUI with "program was interrupted"
  instead of returning to it. SIGTERM is not ignored.
