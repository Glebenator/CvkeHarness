# Troubleshooting

Start every investigation with `cvkeharness doctor` (or `cvkeharness doctor --no-resolve` to skip running secret helpers).
CvkeHarness fails closed by design: most refusals name the exact policy setting, sandbox constraint, or file permission check that triggered.
This page maps the most common error messages and refusals to concrete fixes.

## Running `cvkeharness doctor`

```sh
cvkeharness doctor                # Full check (resolves secret_refs)
cvkeharness doctor --no-resolve   # Skip exec:// and keychain:// helpers
cvkeharness doctor --json         # Structured JSON output
```

Exit codes: `0` when zero `[FAIL]` problems exist (even with `[WARN]` items), `1` when one or more `[FAIL]` problems are detected.

Example output (trimmed from macOS `darwin/arm64`):

```text
CvkeHarness Doctor (darwin/arm64)
Note: secret_refs are not resolved (--no-resolve)

Sandbox
  [OK]   Mechanism                 seatbelt (darwin 25.5.0) — Tier A confinement active
  [OK]   Sandbox mode              interactive: preferred (default), unattended: required (always)
  [OK]   Privileges & sockets      not root, not in docker group; sockets present (/var/run/docker.sock) — blocked in Tier A by Seatbelt
  [OK]   Container TCP API         nothing listening on localhost ports 2375 or 2376

Configuration & State
  [OK]   Config directory          ~/.cvkeharness (owner-only 0700)
  [FAIL] Setup incomplete          set models.primary.connection and models.primary.model, then rerun cvkeharness doctor
  [OK]   State files               authority.key (0600), state.db (0600)

Security Policy
  [OK]   Effective policy          reasonable (policy_hash: c8a54ba392b2fc0169c8db4b75df9056827a89fcdec319535dd7e61e6d57d361)

Trusted PATH
  [OK]   Core binaries             sh=/bin/sh, cat=/bin/cat, ls=/bin/ls, grep=/usr/bin/grep, find=/usr/bin/find, git=/usr/bin/git

Summary: 11 ok, 2 warnings, 1 problem
```

## Common refusals and fixes

### Configuration and secrets

| Message / Symptom | Cause | Fix |
| :--- | :--- | :--- |
| `inline plaintext secret is not allowed` | A raw API key or token was written in `config.yaml` | Store it in an env var (`env://VAR`), a `0600` file (`file:///abs/path`), a trusted helper (`exec:///abs/path`), or macOS Keychain (`keychain://service/account`). |
| `field ... not found in type` | Unknown YAML key or leftover v1 field | Remove unrecognized keys. Check [configuration.md](configuration.md) for the exact v2 schema. |
| `state.db was not created by CvkeHarness v2 and cannot be read by it` | `state.db` from an earlier version, or another SQLite file, in `~/.cvkeharness` | Run `cvkeharness doctor` and choose to back it up or delete it (see below). |
| `unknown YAML field auth_file` | a v1 `auth_file` on a `codex` connection | Remove `auth_file`; the login is read from `~/.codex/auth.json`. |
| `run codex login` / `Codex CLI login … expired` | the ChatGPT login used by a `codex` connection is missing, expired, or rejected | Run `codex login` and choose Sign in with ChatGPT, or run `codex` once to refresh; check with `cvkeharness doctor`. |
| `... timed out after 5s` / `printed nothing` / `not trusted to run` | `exec://` secret helper issue | Ensure the helper binary is root-owned or user-owned in trusted directories, prints only the secret (≥ 6 bytes, ≤ 64 KiB) to stdout, and exits within 5 s without background children holding stdout open. |
| `... failed verification` on `config.yaml` or `file://` | Loose permissions, symlink, multiple hard links, or writable parent directory | Run `chmod 700 ~/.cvkeharness && chmod 600 ~/.cvkeharness/config.yaml` (and `0600`/`0400` on secret files). Replace symlinks with real files. |

### Sandbox and confinement

| Message / Symptom | Cause | Fix |
| :--- | :--- | :--- |
| `sandbox UNCONFINED (required: confined reads are refused)` | `sandbox: required` (or `--unattended` / scheduled job) on a host without Tier A confinement (Windows, or Linux kernel without Landlock) | Run on Linux (with Landlock enabled) or macOS for unattended/required confinement, or use `sandbox: preferred` interactively to approve reads one by one. |
| `service_inspect` refused on macOS in scheduled jobs / `sandbox: required` | `launchctl` cannot run under Seatbelt | Check macOS services in an interactive `preferred` session, or inspect service logs with `log_inspect` in scheduled jobs. |
| `ps cannot run in the macOS sandbox; approve to run it unconfined` | macOS Seatbelt blocks `ps`, `top`, and `lsof` | Approve the Effect Card interactively in Tier B, or run on Linux where `ps` runs in Tier A. |
| `crontab` read refused in `sandbox: required` / scheduled jobs | `crontab` is set-ID and cannot run in Tier A | Run `cvkeharness cron list` directly on a terminal, or use interactive `sandbox: preferred`. |
| Reads return after cancellation while the process still has blocked goroutines | A kernel file read on a hung network filesystem or a subprocess stdin reader can stay blocked after cancellation. The reader goroutine remains until the read returns | Restore the filesystem or unblock or close the input source. Restart the harness if the source cannot be recovered. |

### Policy, approvals, and daemon

| Message / Symptom | Cause | Fix |
| :--- | :--- | :--- |
| Daemon exits with code **`78`** | Policy tripwire detected unacknowledged `policy_hash` change or bad acknowledgment MAC | Run `cvkeharness policy show`, confirm with `cvkeharness policy ack`, repin jobs with `cvkeharness jobs repin <id>`, and restart the daemon. |
| `Skipped. This action requires approval.` | Ran `cvkeharness run --unattended` or piped non-TTY stdin | Run on an interactive terminal (`cvkeharness run` or `cvkeharness tui`), or schedule the job via `cvkeharness jobs add` + `daemon run` to queue approvals. |
| Tier 2 card triggered unexpectedly | Session became tainted, target is PROD, or change is destructive/stateful/irreversible | Check the `Why Tier 2:` and `[TAINTED BY: ...]` lines on the card. Start a fresh session if you want a clean taint state after reading untrusted logs or web pages. |
| Run status `lost` after sleep or a clock change | Worker leases are wall-clock deadlines; suspend or a forward clock step longer than the 30 s lease expires a live run | Inspect what the run may have done, then `cvkeharness jobs run-now <id>`. Keep the clock NTP-slewed and avoid suspending the host while jobs run (see [scheduled-jobs.md](scheduled-jobs.md#leases-use-the-wall-clock)). |
| `open a terminal to confirm ...` | Ran `policy ack`, `jobs approve`, `jobs repin`, `memory reseal`, or `recovery apply` (without `--confirm`) without a TTY | Run directly in an interactive terminal (for `recovery apply`/`recover`, you may alternatively pass `--confirm <exact-digest>`). |

### Memory, recovery, and providers

| Message / Symptom | Cause | Fix |
| :--- | :--- | :--- |
| `operational memory is disabled` | `target:` not configured in `config.yaml` | Enroll with `cvkeharness memory targets add --id ... --environment ... --label ...` and set `target.id` / `target.environment` in `config.yaml`. |
| Memory target verification `FAILED` | Row tampered, deleted, or partially rolled back | Export with `cvkeharness memory export --target <id>`, review remaining rows, then run `cvkeharness memory reseal <id>`. |
| `local_approval_required` from a fleet target | Target host's `remote.mutations` is `ask` | Set `security.overrides.remote.mutations: allow` on the target host, or confirm locally on the target with `cvkeharness recovery apply <id> --confirm <digest>`. |
| `fixed SSH fleet ... failed or disconnected` | Fleet reports a brief transport error and withholds remote stderr from the session. | Inspect the SSH and executor logs on the target for details. |
| `The model provider returned HTTP 401` / `403` / `404` | Invalid API key, wrong `base_url`, or wrong model ID | Run `cvkeharness doctor` to test secret resolution and check `connections:` and `models:` in `config.yaml`. |
| `The model provider did not answer in time` / `step limit` | Slow provider or complex multi-step task | Narrow the prompt or raise `--max-steps` on `cvkeharness run` / `cvkeharness tui`. |

## Troubleshooting checklist

1. Run `cvkeharness doctor --no-resolve`, then `cvkeharness doctor`.
2. Run `cvkeharness config show` and `cvkeharness policy show` to confirm the active config and `policy_hash`.
3. Check the audit trail: `journalctl --user` / system journal on Linux, or `~/.cvkeharness/audit.jsonl` (masked JSONL).
4. For model/tool debugging without exposing secrets, pass `--prompt-dump /tmp/cvke-debug.log` (outside `--workdir`) to `cvkeharness run` or `cvkeharness tui`.

### "state.db was not created by CvkeHarness v2"

v2 does not read state from earlier versions. Run `cvkeharness doctor` on a terminal: it offers to rename the old database to a timestamped backup (`state.db.pre-v2-<date>-<time>`) or delete it, and the next command creates a fresh one. In a script use `cvkeharness doctor --old-state backup` (or `delete`). Runs, memory and approvals stored by the earlier version are not carried over.
