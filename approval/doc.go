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
//   - Zero values are always the strict interpretation: an EffectCard field
//     left unset can only keep or raise the Tier.
//
// Tier 0 evidence (EffectCard.Confined, EffectCard.DryRun): Tier 0 requires
// caller-verified evidence that the action cannot change state, plus only
// read-class Effects (commands.read). Set Confined only when the action
// really runs under verified Tier A confinement (Landlock/Seatbelt), and
// DryRun only when it really runs in a no-change mode (prepare, --dry-run,
// plan). Never derive either from tool arguments or model text. A Confined
// card must list no Changes; a DryRun card may list the Changes it
// previews, removals and stateful rows included (a dry run changes nothing,
// so its evidence wins over the rows it previews). Without either flag a
// read is Tier 1 (Reversible/Recoverable) or Tier 2 (unknown
// reversibility, shown as "Cannot be undone automatically").
//
// Environment labels are normalized before the PROD check (case-folded,
// hidden characters removed, prod/production/prd/live words and *prod
// suffixes matched, non-/pre- negations excluded). A label containing
// anything but printable ASCII is suspicious and forces Tier 2, so
// "pr\u200bod" or a fullwidth "ｐｒｏｄ" cannot pass as staging.
//
// Tier 2 confirmation (SalientTarget): the operator re-types a host or
// resource name taken from the card (Target.Host, a Change.Subject or an
// Effect.Target; EffectCard.SalientTarget only selects among them). It must
// be printable ASCII with at least 3 visible characters, at most 64 bytes,
// contain no secret and not be a shortcut word such as "yes" or "approve".
// If no such name exists the request cannot be approved interactively;
// the tool or action name is never used as a fallback.
//
// For a verified digest-bound operation, re-type the digest-derived label
// (op- or batch- plus eight hex digits). The executor checks the full digest
// and all affected paths stay visible and count toward the tier. Only typed
// recovery manifest readers attach this evidence. Generic argument previews
// and shell analysis cannot supply it.
//
// Card layout (FormatCard): the header rows (target, reversibility, undo,
// tier reasons, targets, action, digests, reason), then the Command block
// and the Changes, then Effects, advice and scope. A command that does not
// fit on one physical line follows the Changes instead of preceding them,
// so the operator reads what changes before a long argv. A tool may
// qualify the reversibility level with EffectCard.ReversibilityNote (a
// fixed, honest qualifier such as "Restart — the previous process state is
// not restored"); it replaces the level's generic description and never
// changes the level, its colour or the tier.
//
// Ownership: S1-07 implements the CLI Broker and the broker-side tier floor
// (plan 2.7 rules); S3-08 the TUI Broker; S3-01/S3-04 the headless queue;
// S2-09 the per-tool Reviewer cards.
package approval
