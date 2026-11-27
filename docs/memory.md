# Operational Memory

CvkeHarness stores operational memory in `~/.cvkeharness/state.db` scoped strictly to an operator-enrolled target ID and environment.
Every target record, memory item, and per-target seal is authenticated with HMAC-SHA256 using `~/.cvkeharness/authority.key`.
Tainted sessions can never inject live memories directly: tainted writes are demoted to `candidate`/`untrusted` and excluded from recall until you confirm them.

> **v2 change:** v2.0 stores operational memory in SQLite only. Legacy v1 markdown files (`guidance.md`, `targets.md`, `playbooks.md`) are not read.

## Enrolling and binding a target

Operational memory is disabled until you enroll a target and bind it in `~/.cvkeharness/config.yaml`:

```sh
# 1. Enroll a stable target ID and environment
cvkeharness memory targets add \
  --id app-staging-01 \
  --environment staging \
  --label "Staging application host"

# 2. Verify enrolled targets
cvkeharness memory targets
```

Then add `target:` to `~/.cvkeharness/config.yaml`:

```yaml
target:
  id: app-staging-01
  environment: staging
```

A target's `id` and `environment` are immutable once enrolled. When a session starts with a matching enrolled target whose MAC verifies, the TUI status bar and Effect Cards mark the target `(verified)` (and apply PROD Tier 2 rules if `environment` is a production name).

## Kinds, TTLs, and trust lifecycle

| Kind | Purpose | Agent write TTL | Operator write TTL |
| :--- | :--- | :--- | :--- |
| `fact` | Stable host/service facts (paths, ports, topology) | 7 days | Never expires |
| `caution` | Operational warnings and known hazards | 7 days | Never expires |
| `finding` | Short-lived diagnostic observations | 24 hours | Never expires |
| `playbook` | Step-by-step operational procedures | 30 days | Never expires |

### Trust levels and statuses

- **Trust:** `verified` (operator-authored or confirmed), `unverified` (untainted agent write), `untrusted` (tainted agent write).
- **Status:** `active` (eligible for recall if not expired), `candidate` (awaiting operator review; excluded from recall), `retired` (excluded from recall).

### What the model can and cannot write (`memory_remember`)

Agent writes are gated by the `memory.write` policy setting (which inherits `filesystem.overwrite` unless overridden in `security.overrides`).

| Session state | Kind | Resulting status / trust | Eligible for recall? |
| :--- | :--- | :--- | :--- |
| Operator CLI (`memory add`) | Any | `active` / `verified` | Yes |
| Clean (untainted) agent | `fact`, `finding` | `active` / `unverified` | Yes |
| Clean (untainted) agent | `playbook`, `caution` | `candidate` / `unverified` | No (until `memory confirm`) |
| **Tainted** agent | Any | `candidate` / `untrusted` | No (until `memory confirm`) |
| Unattended probe drift run | Any | Denied by taint lock | — |

Additional protections:
- The model **cannot** overwrite `verified` or `retired` entries and **cannot** launder an `untrusted` entry into `unverified`.
- Every body passes through secret masking before storage.
- Limits: 4,096 bytes per item body, 64 items per target, 2,048 items total, 256 enrolled targets, and 8,192 bytes default recall budget (`memory_recall`).

## CLI reference (`cvkeharness memory`)

The `memory` CLI works even when `config.yaml` needs repair, because record MACs depend only on `authority.key` and `state.db`.

```sh
# Target enrollment
cvkeharness memory targets [--json]
cvkeharness memory targets add --id <id> --environment <env> --label <label>

# Add an operator-verified memory (no expiry)
cvkeharness memory add --target app-staging-01 --kind caution \
  --text "Do not reload nginx during the 02:00 UTC backup window."

# List live items, or all items (including candidates, expired, retired, invalid).
# --all also lists rows of a target that fails its seal check, with a warning
# and FAILED in the INTEGRITY column; without --all such a target is refused.
cvkeharness memory list [--target <id>] [--kind <kind>] [--all] [--json]

# Inspect full metadata, provenance, taint, MAC validity, and recall eligibility
cvkeharness memory inspect <item-id> [--json]

# Promote a candidate/untrusted item to active/verified
cvkeharness memory confirm <item-id>

# Retire an item (excludes it from recall)
cvkeharness memory retire <item-id>

# Remove authenticated expired and retired items
cvkeharness memory prune

# Export all items (read-only) to JSON or safe indented Markdown
cvkeharness memory export [--target <id>] [--format json|md]

# Review remaining valid rows and re-seal a target after integrity failure (interactive TTY)
cvkeharness memory reseal <target-id>
```

## Integrity and per-target seals

Each memory item carries an HMAC-SHA256 MAC over its fields. In addition, each target maintains a **target seal** (`memory/target-items/v1`) covering `id`, `environment`, a monotonic `generation` counter, and the SHA-256 digest of all sorted `(id, mac, status)` rows for that target.

This detects single-row tampering, unauthorized deletions, and partial table rollbacks. If a target fails seal verification, recall refuses to serve tampered memory until you inspect the target (`cvkeharness memory export --target <id>` and `cvkeharness memory list --target <id> --all`) and explicitly run `cvkeharness memory reseal <target-id>` on a terminal (which discards invalid rows and writes a fresh seal). `memory targets` shows such a target as `FAILED`. The reseal card states how many entries it discards; discarding cannot be undone, so the card is marked irreversible whenever it discards any.

## Troubleshooting

- **`operational memory is disabled` notice on startup:** Enroll a target with `cvkeharness memory targets add` and set `target.id` and `target.environment` in `~/.cvkeharness/config.yaml`.
- **Target shows `(unverified)` in TUI or Effect Cards:** Confirm `target.id` and `target.environment` in `config.yaml` match `cvkeharness memory targets` exactly and that `VERIFICATION` is `valid`.
- **Agent saved a memory, but `memory_recall` does not return it:** `playbook`, `caution`, and all tainted writes are saved as `candidate` (excluded from recall). Inspect with `cvkeharness memory list --all` and promote trusted entries with `cvkeharness memory confirm <id>`.
- **Target seal integrity failure:** Export the current contents with `cvkeharness memory export --target <id>`, check for missing or altered rows, then run `cvkeharness memory reseal <id>` on a terminal.
