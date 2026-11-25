// Package approval is the single human-approval contract shared by the CLI
// prompt, the Bubbletea TUI modal and the headless blocked-work queue.
//
// Plan section 2.7 (anti-habituation approval UX, Effect Cards, Tiers 0/1/2)
// and 2.6 (blocked jobs wait in waiting_approval behind the same contract).
//
// Why a top-level package and not internal/approval: approval is a domain
// seam on the same level as authority/, consumed by tools (Reviewer returns an
// EffectCard), agent, scheduler, systemcron, recovery and both UIs. internal/
// is reserved for leaf utilities without domain semantics (sandbox, secrets,
// termui, httputil). The package depends only on securitypolicy so every
// other package can import it without cycles.
//
// Invariants:
//   - No tool, command or job ever reads os.Stdin or writes a prompt to
//     os.Stdout; it calls a Broker.
//   - Every string in an EffectCard is untrusted. Renderers pass each one
//     through termui.Sanitize and secrets.Mask before display; the card itself
//     carries raw (but already masked-at-source) values.
//   - A Broker may raise the Tier of a request, never lower it.
//
// Ownership: S1-07 implements the CLI Broker and the broker-side tier floor
// (plan 2.7 rules); S3-08 the TUI Broker; S3-01/S3-04 the headless queue;
// S2-09 the per-tool Reviewer cards.
package approval
