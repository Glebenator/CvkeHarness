# LLM Advisor (`llm_advisor` Profile)

The `llm_advisor` security profile attaches a brief, second-opinion review note from your configured `models.fast` model to interactive Effect Cards.
Its policy decisions and limits are **identical** to `reasonable` — the advisor can never approve, deny, or downgrade a prompt.
All advisor output is treated as untrusted text, masked for secrets, bounded to 600 bytes, and skipped completely in unattended or budgeted scheduled runs.

## How to enable it

Set `security.profile: llm_advisor` in `~/.cvkeharness/config.yaml` and configure a fast, inexpensive model under `models.fast` (if `models.fast` is omitted, CvkeHarness falls back to `models.primary`):

```yaml
version: 2

connections:
  main:
    provider: anthropic
    api_key: env://ANTHROPIC_API_KEY

models:
  primary:
    connection: main
    model: claude-sonnet-4-5
  fast:
    connection: main
    model: claude-haiku-4-5

security:
  version: 2
  profile: llm_advisor
```

## How it works

When an interactive action requires Tier 1 or Tier 2 approval under `llm_advisor`:

1. CvkeHarness sends the structured Effect Card metadata (never raw secrets) to `models.fast` with a strict **20-second** timeout and asks for up to **3 short sentences** summarizing risk and things to double-check.
2. The response is sanitized, masked, and capped at **600 bytes**.
3. The note appears on the Effect Card clearly labeled as untrusted:

```text
Advisor note (untrusted):
  Deletes the database file directly without a backup. Confirm you have a recent
  ↳ snapshot before proceeding.
```

## Safety guarantees

- **Policy parity:** `llm_advisor` has the exact same 26 policy values as `reasonable` (verified by the `advisor parity` invariant in `cvkeharness safety scorecard`).
- **No authority:** The advisor cannot auto-approve an action, skip a Tier 2 re-type prompt, override a policy `deny`, or clear session taint.
- **No silent blocking:** If `models.fast` is unreachable, slow (> 20 s), or returns an error, the Effect Card renders normally without an advisor note.
- **Skipped unattended:** When a turn runs with a token budget (`TokenBudget > 0`, as in scheduled probe diagnosis) or without an interactive operator, advisor calls are not made.
- **Prompt dump visibility:** Passing `--prompt-dump <file>` to `cvkeharness run` or `cvkeharness tui` logs masked advisor requests and responses alongside primary model calls.

## Troubleshooting

- **No `Advisor note (untrusted)` appears on cards:** Confirm `security.profile` is set to `llm_advisor` (check with `cvkeharness policy show`), verify `models.fast` works with `cvkeharness doctor`, and note that Tier 0 auto-allowed reads and scheduled/unattended runs do not call the advisor.
- **Effect Card takes several seconds to appear:** The advisor waits up to 20 seconds for `models.fast`. Point `models.fast` at a low-latency model, or switch `security.profile` back to `reasonable` to remove the extra round-trip.
- **Switching from `reasonable` to `llm_advisor` changes `policy_hash`:** Acknowledge the new hash with `cvkeharness policy ack` and repin any scheduled jobs with `cvkeharness jobs repin <id>`.
