// Package sandbox confines command execution by tier: Tier A (confined read)
// under pure-Go Linux Landlock or macOS Seatbelt, Tier B (approved mutation)
// unconfined but process-hardened.
//
// Plan section 2.2 (two-tier OS sandbox and degradation matrix).
//
// Contract: callers describe a command with a Spec and ask a Runner to
// Prepare it; the returned *exec.Cmd is not started, so the shell runner can
// wire os.Pipe pipelines (S1-09) and apply process-group/env hygiene
// (Setsid, -pid kill, WaitDelay, sanitized env: S1-10) before Start.
// No C, no cgo, no bwrap: everything must build with CGO_ENABLED=0.
//
// This scaffold ships per-OS stubs that report the sandbox unavailable
// (UNCONFINED badge) and refuse Tier A. S1-11 implements Linux (the
// __sandbox-exec self re-exec helper, Landlock ABI probing, required |
// preferred degradation), S1-12 macOS Seatbelt and the doctor probe; Windows
// stays a stub in v2.0.
package sandbox
