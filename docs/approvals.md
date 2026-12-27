# Approvals and Effect Cards

Every action that requires human confirmation is presented as a structured **Effect Card** before execution.
Approvals are categorized into **Tier 0** (auto-allowed confined reads), **Tier 1** (single-key `a`), and **Tier 2** (exact re-type of the highest-risk target).
Each approval mints a single-use HMAC-signed grant bound to the exact tool, arguments, policy hash, and expiry window.

## Approval tiers

| Tier | Prompt | When it applies |
| :--- | :--- | :--- |
| **Tier 0** | None (auto-allowed) | Verified read-only action (`Confined` or `DryRun`), all effects are `commands.read`, no changes (unless `DryRun`), non-PROD target, untainted session, and not irreversible. |
| **Tier 1** | Press `a` once (any other key rejects) | Unconfined reads and routine non-destructive mutations on non-PROD targets in a clean (untainted) session. |
| **Tier 2** | Re-type exact salient target + Enter | High-risk actions triggered by any Tier 2 rule below. |

The tier comes from the card, never from the profile: a call the policy `allow`s but that is not a verified read is approved at the same tier as an `ask` (see [security-profiles.md](security-profiles.md)), and an unattended run queues it.

The exception is `minimal`, which is meant for disposable machines and labs: it ships `approval.allowed_changes: run`, so a change whose every effect the policy allows runs without an Effect Card or a grant, attended and unattended. Each such run is audited as `tool.ran_unapproved` and the activity line says `ran without approval (minimal profile)`. These still ask under `run`: a tainted session (the taint lock is unchanged), scheduled changes (`system_cron_manage` `add`/`update`/`remove`, shell `crontab`/`at`/`systemd-run`), an irreversible or unknown-reversibility change on a PROD target, a change touching a critical system path, and any read that is not a verified read. An `ask` effect still asks at the card's tier.

Under `auto`, a reviewer model answers most approval questions. You get a card for credentials, scheduled changes, risky changes on a PROD target, and whenever the reviewer is unsure or gives no answer. See [The `auto` profile](security-profiles.md#the-auto-profile).

### What triggers Tier 2

An Effect Card escalates to **Tier 2** whenever any of these conditions is true:

1. **PROD target environment** (`prod`, `production`, `prd`, `live`, excluding `non-*` / `pre-*` prefixes).
2. **Suspicious environment label** (non-printable, non-ASCII, or double-space characters).
3. **Tainted session** (the session has read untrusted content; see [SECURITY.md](../SECURITY.md#taint-and-the-taint-lock)). Under `auto`, this alone does not raise a card that the reviewer passed on to you.
4. **Destructive delete** (`filesystem.delete`, `remote.database_destructive`, `system.raw_devices`, or a destructive change action).
5. **Stateful change** (changes marked stateful, such as database or volume-backed container operations).
6. **Privilege escalation, credential access, scheduled persistence, or unrecoverable critical system-path mutations** (`system.privilege_escalation` without reversibility/snapshot, `data.credential_access`, `autonomy.scheduled_changes`, or unrecoverable changes touching system roots like `/etc`, `/usr`, `/`, `~`).
7. **Explicitly irreversible or unclassified actions** (`Reversibility: Irreversible`, or a card with no classified effects or changes).
8. **Tool-forced Tier 2** (such as `system_cron_manage` `add`/`update`/`remove`, or digest-bound `recovery_manage` / `recovery_fleet` operations whose salient target is `op-<8hex>` or `batch-<8hex>`).

## Real Effect Card examples

### Tier 1 Effect Card (CLI)

```text
------------------------------------------------------------------------
APPROVAL REQUIRED  [Tier 1 · Single-use]
------------------------------------------------------------------------
Target:        app-staging-01 · staging (verified)
Reversibility: Reversible (Restart — the previous process state is not restored)
Action:        service_manage — Restart nginx.service
Reason:        system.service_changes requires approval

Command:
  systemctl restart nginx.service

Changes:
  1. [service] restart nginx.service

Effects:
  1. system.service_changes: restart service (nginx.service)

Scope:         Single-use approval. Respond within 15 minutes.
Binds action:  9c3f1a8b72d4...
------------------------------------------------------------------------
Press [a] to approve once, or any other key to reject:
```

### Tier 2 Effect Card (CLI, PROD + tainted + destructive + advisor note)

```text
========================================================================
!! HIGH-RISK APPROVAL REQUIRED  [Tier 2 · Re-type target to confirm] !!
========================================================================
[TAINTED BY: log_inspect:/var/log/app/error.log]
Target:        db-prod-01 · PROD (verified)
Reversibility: Irreversible (cannot be undone)
Why Tier 2:    PROD target, tainted session, destructive delete, irreversible
               action
Targets:       /srv/app/data/sessions.db (re-type)
Action:        shell — Delete /srv/app/data/sessions.db
Reason:        filesystem.delete requires approval; session is tainted

Command:
  rm /srv/app/data/sessions.db

Changes:
  1. [file] delete /srv/app/data/sessions.db

Effects:
  1. filesystem.delete: rm deletion (see change 1)

Advisor note (untrusted):
  Deletes the database file directly without a backup. Confirm you have a recent
  ↳ snapshot before proceeding.

Scope:         Single-use approval. Respond within 15 minutes.
Binds action:  4a7e91c20b55...
========================================================================
Type this name exactly and press Enter to approve once (anything else rejects):
    /srv/app/data/sessions.db
>
```

## Card fields explained

| Field | Meaning |
| :--- | :--- |
| `[TAINTED BY: ...]` | Shown only when the session is tainted; names the untrusted sources that engaged the taint lock. |
| `Target` | Target host and environment (`verified` when enrolled in `memory targets` with a valid MAC, `unverified` otherwise). |
| `Reversibility` | `Reversible`, `Recoverable`, `Irreversible`, or `Cannot be undone automatically` (when unknown), with an optional tool note. |
| `Why Tier 2` | Exact list of triggers that elevated this card to Tier 2. |
| `Targets` | Shown for Tier 2 or multi-target actions, ranked highest risk first; `(re-type)` marks the exact salient target you must type. |
| `Action` & `Reason` | Tool name, summary, and the policy rule(s) that required approval. |
| `Command` | Exact command line (if applicable). Long or multi-line commands move below `Changes` so the impact stays visible above the fold. |
| `Changes` | Structured list of files, services, packages, containers, or diffs affected. |
| `Effects` | Policy settings triggered by this call (deduplicating paths already listed in `Changes`). |
| `Advisor note (untrusted)` | Shown with the `llm_advisor` profile in interactive sessions. Under `auto` it carries the reviewer's reason, and the TUI calls it `Reviewer note`. Treated as untrusted model text. |
| `Scope` & `Binds action` | Confirms single-use scope, remaining response window, and the truncated SHA-256 digest binding the grant. |

All dynamic fields on the card are secret-masked, stripped of ANSI/terminal escape sequences, wrapped so untrusted text never reaches column 1, and reveal invisible Unicode characters explicitly (for example `<U+200B>`).

## CLI vs TUI behavior

### CLI (`cvkeharness run` and CLI confirmations)
- **Tier 1:** puts the terminal in raw mode, flushes buffered type-ahead input, and accepts a single byte `a`. Any other key, pasted text, or escape sequence rejects. `Ctrl-C` cancels the entire turn.
- **Tier 2:** flushes buffered input and reads one line; must match the salient target byte-for-byte (3–64 printable ASCII characters; generic words like `yes`, `ok`, `approve` are never accepted as targets). If no acceptable target exists, approval is disabled and rejected.
- **Non-TTY or `--unattended`:** actions requiring approval are skipped immediately (never queued by `cvkeharness run`, never auto-approved).

### TUI (`cvkeharness tui`)
- **Input guard:** ignores keypresses for the first **150 ms** after the modal opens so type-ahead cannot accidentally confirm it. Pasted text is always ignored on approval modals.
- **Tier 1:** press `a` to approve once, `r`/`n` (or any other non-scroll key) to reject, `Esc` to cancel the turn, `Ctrl+E` to expand/collapse `Effects`.
- **Tier 2:** scroll with `↑`/`↓`/`PgUp`/`PgDn` until **every line of the card has been viewed** — Enter stays disabled until you reach the bottom. Type the exact salient target and press `Enter` to confirm, `Ctrl+R` to reject, or `Esc` to cancel the turn.
- **Too-small terminal:** if the terminal is narrower than 40 columns or too short to display the modal frame and at least 5 body lines (or all lines of a shorter card), approval is disabled until you enlarge the terminal (`Ctrl+R` rejects, `Esc` cancels).

### Allowing an action that the reviewer blocked

Under `auto`, the TUI shows `Type /approve to review this action and allow it once.` below the last action that the reviewer blocked.

1. Type `/approve` when no turn is running. The agent is told to try the action again.
2. If it repeats the same action, you get its Effect Card. Nothing runs before you approve the card.
3. If the agent changes the action, the reviewer checks it as a new one.

If nothing is blocked, the TUI says `Nothing to approve`. `/approve` cannot release an action that `auto` always blocks, such as erasing a disk. `cvkeharness run` has no `/approve`.

## Expiry and single-use grants

- **Response window:** an approval request expires after **15 minutes** (`authority.MaxGrantTTL`). Answering after expiry rejects with `request expired`.
- **Grant lifetime:** interactive approvals mint a grant with a **10-second** TTL (`DefaultGrantTTL`) that is consumed immediately when the tool runs. Scheduled job approvals (`cvkeharness jobs approve`) mint a deferred grant capped at the request's remaining expiry (≤ 15 minutes).
- **Single-use enforcement:** each grant row in `state.db` is signed with HMAC-SHA256 using `authority.key`. Consumption atomically sets `consumed=1`, re-signs the row MAC, and records the grant ID in an in-process spent set (blocking in-process replay if `state.db` is restored). See [SECURITY.md](../SECURITY.md#known-limits-and-residual-risks) for the restore-across-restart caveat.

## Troubleshooting

- **`input is not a terminal` / actions skipped:** Run `cvkeharness run` on an interactive terminal, or use `cvkeharness tui`. `run --unattended` never prompts and never queues approvals.
- **Enter does nothing on a Tier 2 modal in the TUI:** Scroll to the bottom of the card (`PgDn` or `↓`) until the `Scroll to the end to enable confirmation` hint clears, and verify your typed target matches character-for-character (no pasting).
- **Modal says terminal is too small:** Widen the terminal to at least 40 columns and increase its height; you can still press `Ctrl+R` to reject or `Esc` to cancel.
- **`Approval disabled: no unambiguous host or resource name`:** The action had no valid 3–64 character printable ASCII target for Tier 2 re-typing. Narrow the request or perform the change directly via the appropriate CLI tool.
