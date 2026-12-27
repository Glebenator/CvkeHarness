# Scheduled Jobs and Daemon

CvkeHarness can run unattended scheduled prompts and deterministic probes through `cvkeharness daemon run`.
Every job is cryptographically pinned to its prompt, policy hash, tool allowlist (local read-only by default), schedule, probe spec, and enabled state.
If your security policy changes without operator acknowledgment, the daemon halts with exit code `78` and notifies your configured webhook.

## Managing jobs (`cvkeharness jobs`)

### Create a job

```sh
cvkeharness jobs add \
  --name disk-check \
  --schedule "every 15m" \
  --prompt "Check disk space and summarize any mount over 85%."
```

- **`--schedule`:** `every <duration>` (minimum `1m`, e.g. `every 15m`, `every 1h`) or one-shot `at <RFC3339>` (e.g. `at 2026-05-01T09:00:00Z`).
- **Default tool allowlist:** pins only local read-only tools (`file_read`, `file_search`, `log_inspect`, `service_inspect`, `memory_recall`).
  - Pass `--tools file_read,log_inspect` to narrow the allowlist (or `--tools ""` to disable all tools).
  - Any tool outside the local read-only set (including `web_search`, `web_fetch`, `shell`, `service_manage`, etc.) requires **`--allow-mutations`** (passing `--allow-mutations` without `--tools` pins all registered tools).
- **Mandatory sandbox:** scheduled runs always enforce `sandbox: required`. On macOS, `launchctl` cannot run under Seatbelt, so `service_inspect` is refused inside scheduled jobs (use `log_inspect` instead).

### All `jobs` subcommands

| Command | Purpose |
| :--- | :--- |
| `cvkeharness jobs add` | Schedule and pin a new job (`--name`, `--schedule`, `--prompt`, `--tools`, `--allow-mutations`, `--probe*`) |
| `cvkeharness jobs list [--json]` | List jobs, status, pin state, next UTC slot, and latest run outcome |
| `cvkeharness jobs show <id> [--json]` | Show full schedule, prompt, pin digests, mutating tool warnings, probe, and UTC-hour breaker usage |
| `cvkeharness jobs runs [job-id] [--json]` | List up to 50 recent runs (all jobs or one job) |
| `cvkeharness jobs pause <id>` | Pause future daemon claims (updates MAC'd `enabled` pin) |
| `cvkeharness jobs resume <id>` | Re-enable daemon claims (updates MAC'd `enabled` pin) |
| `cvkeharness jobs run-now <id>` | Queue an immediate run for the daemon |
| `cvkeharness jobs repin <id>` | Review and re-pin a job after a policy change or tool/probe update (interactive terminal required) |
| `cvkeharness jobs approvals [--json]` | List pending operator approvals queued by scheduled jobs |
| `cvkeharness jobs approve <id>` | Review Effect Card on a terminal and approve one queued action |
| `cvkeharness jobs reject <id>` | Reject a queued action (marks run `completed_with_refusals`) |
| `cvkeharness jobs remove <id>` | Delete an idle job and its history |

## Cryptographic pinning

Each job row in `state.db` carries an HMAC-SHA256 pin (`scheduler/job-pins/v2`) using `~/.cvkeharness/authority.key` over:

- `id`, `prompt_digest`, `pinned_policy_hash`, `tool_allowlist`, `schedule`, `probe_spec`, and `enabled`.

Before claiming a job, the daemon verifies the pin MAC and checks that `pinned_policy_hash` matches the active `policy_hash`. If the policy changed or a pin fails integrity verification, the job is not executed until you review and confirm it with `cvkeharness jobs repin <id>` (and `cvkeharness jobs resume <id>` if paused).

## Probes and circuit breaker

Attach a deterministic **probe** so the daemon only calls the LLM when a host check drifts:

```sh
cvkeharness jobs add \
  --name nginx-probe \
  --schedule "every 5m" \
  --probe '["/usr/bin/systemctl","is-active","nginx"]' \
  --probe-exit-code 0 \
  --probe-stdout '^active$' \
  --probe-timeout 5s \
  --prompt "Inspect recent nginx logs and explain why nginx is not active."
```

- `--probe` takes a JSON array with an absolute executable path (up to 64 args, no shell). Probes run inside the **Tier A** sandbox with an 8 KiB output cap and timeout ≤ `1m` (default `5s`).
- Probes have no network by default (`--probe-network none`). `--probe-network loopback` lets the probe connect to this machine only, for example `--probe '["/usr/bin/curl","-fsS","http://127.0.0.1:8080/health"]'`; other hosts are refused. On macOS, Seatbelt's loopback rule also matches the machine's own interface addresses. The setting is part of the pinned probe (shown on `jobs show`; changing it needs `jobs repin`). It is macOS-only: Linux's sandbox filters TCP by port, not address, so `jobs add` refuses it there.
- If the probe exits with `--probe-exit-code` (default `0`, range `0..255`) and stdout matches optional RE2 `--probe-stdout` (≤ 512 bytes), no model call is made.
- On drift, the daemon starts a **tainted** diagnosis run (`scheduled_probe`), which engages the taint lock (all non-read actions are denied unattended).
- **Per-job UTC-hour circuit breaker:** before the first model request, the daemon reserves against UTC-hour limits configured in `config.yaml` (or overridden per probe job with `--probe-runs-per-hour` / `--probe-tokens-per-hour`, never above the config caps):
  - `scheduler.probe_runs_per_hour`: default `3` (probe-triggered runs only)
  - `scheduler.tokens_per_hour`: default `300000` (every job, probe or not)

## Token budget

Every scheduled run, probe-triggered or not, reserves at most `scheduler.tokens_per_run` model tokens (input plus output, default `100000`, minimum `256` if set), less if the job's hourly allowance (`scheduler.tokens_per_hour`) has less left. Each request asks for at most 8192 completion tokens, never more than the budget left. A run that spends its budget fails with `Run stopped at its N-token budget (scheduler.tokens_per_run). Raise it in config.yaml.`; the message names `scheduler.tokens_per_hour` when the hourly cap set the budget.

## Deferred approvals and run statuses

When an untainted scheduled job with `--allow-mutations` requests an action that policy gates with `ask`, the run transitions to `waiting_approval` and queues a signed approval request (up to `scheduler.approvals_per_run`, default `5` per run):

1. Inspect pending requests: `cvkeharness jobs approvals` (or open **2 Approvals** / **3 Jobs** in `cvkeharness tui`).
2. Approve once: `cvkeharness jobs approve <approval-id>` on a terminal. Approving mints a single-use grant (TTL ≤ 15 minutes) and re-queues the job **from its prompt** so the next run can consume that exact grant.
3. Reject: `cvkeharness jobs reject <approval-id>`.

Every action the run already executed, approved or run without a card under `approval.allowed_changes: run`, is journaled in order. The replay serves those results instead of running them again only while the model repeats them in the same order; a replay that skips, reorders or changes an earlier action before reaching the newly approved one fails closed with `action_replay` and runs nothing further, so inspect the target before using `jobs run-now`.

### Jobs under the `auto` profile

The reviewer model does not approve anything in a scheduled job. Local reads run. A job that pins `shell` can also run project commands in the project sandbox without asking. Every other action is queued for you as described above. Once a job has read untrusted content, actions outside the sandbox are denied.

On macOS, a daemon that launchd starts gets a short `PATH`. Jobs may then not find tools that your shell adds, such as `node` from nvm. Set `PATH` under `EnvironmentVariables` in the launchd file, or let the job start its commands with `PATH=<folder>:$PATH`.

The project sandbox works on macOS only, so on Linux a job queues project commands too. See [The `auto` profile](security-profiles.md#the-auto-profile).

### Run statuses

| Status | Meaning |
| :--- | :--- |
| `queued` | Waiting for a daemon worker to claim |
| `running` | Actively executing under a worker lease (30 s lease, 10 s heartbeat, 10 m run timeout) |
| `succeeded` | Completed cleanly with no refused tool calls |
| `completed_with_refusals` | Finished, but one or more tool calls were refused or rejected |
| `failed` | Failed due to provider error, sandbox/policy error, or breaker/pin error |
| `waiting_approval` | Paused awaiting operator decision via `jobs approve` / `jobs reject` |
| `cancelled` | Cancelled before completion |
| `lost` | Worker lease expired before completion (e.g., daemon crash, power loss, sleep, or a clock jump). Summary: `Lost: the worker stopped mid-run and may have partly acted. Inspect the target, then run "cvkeharness jobs run-now <id>".` |

### Leases use the wall clock

A worker's lease is a deadline stored in `state.db` as wall-clock time (`lease_until`), because every daemon process on the machine must read the same value; a process's monotonic clock means nothing to another process. The daemon renews the 30 s lease every 10 s while a run is in progress. As a result:

- **Clock jumps forward** (NTP step, manual change) or **sleep/suspend** longer than the lease make a live run's lease look expired. The next claim marks that run `lost`, invalidates its pending and approved cards, and the worker that held it stops at its next heartbeat (`ErrLeaseLost`); it may already have performed some actions.
- **Clock jumps backward** extend leases and delay schedules by the size of the jump; a crashed worker's job is reclaimed that much later.
- Schedules (`every <duration>`, `at <time>`) and the UTC-hour breaker windows use the same wall clock.

Keep the clock NTP-synced with slewing rather than stepping, and avoid suspending a host while jobs run. After a `lost` run, inspect the target before `jobs run-now`.

## Running the daemon and service units

```sh
cvkeharness daemon run [--workdir /srv/narrow-dir]
cvkeharness daemon status [--json]
cvkeharness daemon unit              # launchd plist on macOS, systemd user unit on Linux
cvkeharness daemon unit --systemd    # Print Linux systemd user unit on any Unix host
```

### Linux (`systemd --user`)

Real output from `cvkeharness daemon unit --systemd`:

```ini
# Save as ~/.config/systemd/user/cvkeharness-scheduler.service.
# systemctl --user daemon-reload
# systemctl --user enable --now cvkeharness-scheduler.service
[Unit]
Description=CvkeHarness job scheduler

[Service]
WorkingDirectory=%h
ExecStart="/path/to/cvkeharness" daemon run
UMask=0077
StateDirectoryMode=0700
LimitCORE=0
KillMode=control-group
LockPersonality=yes
RestrictSUIDSGID=yes
# Approved Tier B actions need the user's normal filesystem and privilege access.
Restart=on-failure
RestartPreventExitStatus=78
# Optional: let systemd pass the provider key to the daemon.
# LoadCredential=provider-key:%h/.cvkeharness/secrets/provider-key
# systemd copies it into this unit's credentials directory (%d, exported to
# the daemon as $CREDENTIALS_DIRECTORY). config.yaml cannot expand %d, so set
#   api_key: file:///run/user/1000/credentials/cvkeharness-scheduler.service/provider-key
# Inside the directory $CREDENTIALS_DIRECTORY names, the daemon accepts a
# credential owned by root or by you with mode 0400 or 0440 (or yours with
# 0600); anywhere else the file must be yours with mode 0400 or 0600 like
# any file:// secret.

[Install]
WantedBy=default.target
```

> **Tip:** Generated units use `WorkingDirectory=%h` (systemd) or `$HOME` (launchd). For a tighter default read scope, set `WorkingDirectory` to a dedicated directory or pass `--workdir /path/to/dir` to `daemon run`.
> **Note on systemd `LoadCredential=`:** `daemon unit` prints your own uid in place of `1000`. A `file://` secret inside the service's credentials directory gets the systemd-credential rule (owned by root or by you with mode `0400` or `0440`, or by you with `0600`) only when `$CREDENTIALS_DIRECTORY` names exactly that directory, directly under `/run/credentials/` (system manager) or `/run/user/<your uid>/credentials/` (user manager; derived from the effective uid, never from `$XDG_RUNTIME_DIR`). Anywhere else, including a user-manager credential owned by you, the ordinary `file://` rule applies (owned by you, mode `0400` or `0600`). The user-manager location follows systemd's documented `$CREDENTIALS_DIRECTORY` semantics but was not verified against a live user manager for this release; if the daemon refuses the key, run `cvkeharness doctor` under the unit to see which rule refused it.

### macOS (`launchd`)

Save the XML printed by `cvkeharness daemon unit` to `~/Library/LaunchAgents/com.cvkeharness.scheduler.plist` and load it with:

```sh
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.cvkeharness.scheduler.plist
launchctl kickstart gui/$(id -u)/com.cvkeharness.scheduler
```

Daemon service units are unsupported on Windows; run `cvkeharness daemon run` directly if needed (note: unattended runs still require a Tier A sandbox and are refused on Windows).

## Policy tripwire (exit 78) and webhooks

On startup and before every job claim, `daemon run` verifies that the active `policy_hash` matches the MAC-signed acknowledgment in `scheduler_policy_ack`. If they disagree or the MAC fails:

1. The daemon records a `policy.tripwire` audit event.
2. It sends a notification webhook (`reason_code: "policy_changed"`).
3. It exits with status **`78`** (`RestartPreventExitStatus=78` prevents systemd from restarting it in a loop).

To recover: inspect `cvkeharness policy show`, run `cvkeharness policy ack`, repin jobs with `cvkeharness jobs repin <id>`, and restart the daemon.

### Webhook payload and HMAC signature

When `notifications.webhook.url` is configured (HTTPS, or loopback `http://`), the daemon sends an HTTP `POST` (`Content-Type: application/json`, 1 s timeout per attempt, up to 2 attempts within 2 s):

```json
{
  "schema": "cvkeharness.notification/1",
  "job_id": "job-1234abcd",
  "status": "failed",
  "reason_code": "policy_changed",
  "timestamp": "2026-04-17T12:00:00Z"
}
```

(For daemon-wide tripwires, `job_id` is `""`.)

The daemon assigns a fresh `Idempotency-Key` header to each delivery and reuses it on retry. The receiver must deduplicate by that key before processing the event. A gateway can return HTTP 503 after the receiver has already processed the first attempt.

When `notifications.webhook.secret_ref` is configured, each request includes:

```text
X-Cvkeharness-Signature: sha256=<lowercase-hex-hmac-sha256-of-raw-body>
```

Failed webhook deliveries are logged as `notification.webhook_failed` audit events and reported in `cvkeharness daemon status`.

## Troubleshooting

- **Daemon exits immediately with code `78`:** Run `cvkeharness policy show` and `cvkeharness policy ack` on a terminal before starting the daemon.
- **`tool "..." requires --allow-mutations`:** Either drop the mutating/network tool from `--tools`, or explicitly pass `--allow-mutations` to `jobs add` / `jobs repin`.
- **Job stuck with `pins_stale` or `pins_integrity_failed`:** Run `cvkeharness jobs repin <id>` on a terminal; if the probe pin failed integrity, pass a replacement `--probe` (or `--probe '[]'` to remove it).
- **`service_inspect` fails in macOS scheduled jobs:** `launchctl` cannot run inside Seatbelt and scheduled runs force `sandbox: required`. Use `log_inspect` in macOS scheduled jobs, or check services interactively.
- **Webhook not arriving:** Check `cvkeharness daemon status` for the last webhook error and verify your URL uses `https://` (or loopback `http://`).
