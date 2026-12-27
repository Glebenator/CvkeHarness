# Security Policy and Threat Model

CvkeHarness lets an LLM propose shell commands and DevOps tool calls against your host and enrolled remote targets. Security enforcement is implemented in deterministic Go code — never by trusting the model to obey its system prompt.

## Threat model

### Trusted
- **The operator** sitting at the terminal who reviews Effect Cards, edits `~/.cvkeharness/config.yaml`, and acknowledges policy changes.
- **`root` and the host OS kernel** enforcing filesystem permissions, Landlock/seccomp (Linux), or Seatbelt (macOS).
- **The `cvkeharness` binary** and trusted system binaries on the fixed `PATH` (`/usr/bin`, `/bin`, `/usr/sbin`, `/sbin`, plus platform system directories).

### Untrusted
- **Model output** from both the primary model and the Fast advisor model (`llm_advisor`), and the `auto` reviewer model. All model arguments are parsed, validated, and classified as untrusted input.
- **Tool output from third-party-writable sources**, including logs (`/var/log`, `*.log`), shared temp directories (`/tmp`, `/var/tmp`, `/dev/shm`), files owned by other users or writable by group/others, and directories listed in `taint.untrusted_roots`.
- **Web content** returned by `web_search` and `web_fetch`.
- **Remote hosts**, including SSH command output and free-form remote diagnostics from fleet targets.
- **Other local OS users** on the same host (who must not be able to read `~/.cvkeharness`, plant binaries in `PATH`, or tamper with secret files).

## Security property

> **Every side-effecting tool call is classified before execution, evaluated against an operator-chosen policy lattice (`deny > ask > allow`), authorized either as a confined read-only Tier 0 action, by a human-approved single-use cryptographic grant bound to the exact arguments and active policy hash, by the reviewer model's verdict or the project sandbox (only under `auto`), or (only under `approval.allowed_changes: run`, which `minimal` ships) as an audited change every effect of which the policy allows and no floor holds back, and executed with secret-scrubbed environments and masked outputs.**

How each stage is enforced:

1. **Configuration & secrets (`config/`):** Strict YAML decoding (`KnownFields(true)`, schema `version: 2`, max 1 MiB) from `~/.cvkeharness/config.yaml` only. Plaintext secrets are rejected. `env://` variables are scrubbed from every child process (including `exec://` secret helpers) and forbidden in `env_passthrough`. Resolved secrets (minimum 6 bytes) are registered with the output masker before use.
2. **Effect classification (`internal/shell/`, `tools/`):** Every tool implements `Effects(rawArgs)` before execution. `shell` parses commands with both Bash and POSIX parsers (refusing hidden control/format bytes and, except under `auto`, parse differentials; `auto` judges both readings and the stricter one decides) and only admits a narrow direct-execution read subset without a shell interpreter.
3. **Policy evaluation (`securitypolicy/`):** Every emitted effect is checked against the active profile plus overrides using the monotonic lattice `deny > ask > allow`. Empty effect sets and unknown settings fail closed. The active configuration compiles to a deterministic SHA-256 `policy_hash`. The hash excludes classifier code, so upgrading the binary can change how an action is classified while keeping the same hash.
4. **Approval & single-use grants (`approval/`, `authority/`):** Actions requiring approval render an Effect Card on the terminal (with secret masking, terminal-escape sanitization, and invisible-character revelation such as `<U+200B>`). On approval, the local authority mints a single-use HMAC-SHA256 grant in `state.db` binding tool name, canonical arguments, `policy_hash`, and expiry, then consumes it atomically when the tool runs.
5. **Confinement & hermetic execution (`internal/sandbox/`, `internal/proc/`):** Local read-only actions execute in **Tier A** confinement. Human-approved mutations execute in **Tier B** with a minimal allowlisted environment, private `0700` `TMPDIR`, process-group termination on timeout/cancel, and non-interactive `sudo -n` only.
6. **Taint lock (`agent/taint.go`):** Once untrusted content enters the session, an append-only taint record engages for the remainder of the session.
7. **Audit trail (`authority/audit.go`):** Policy denials, approval decisions, changes run without approval (`tool.ran_unapproved`), grant consumption/tamper events, recovery outcomes, and policy tripwires are written to the Linux systemd journal socket (`/run/systemd/journal/socket`) when available, or `~/.cvkeharness/audit.jsonl` (`0600`) otherwise. If a required approval audit write, or the audit write of a change about to run without approval, fails, the action does not run. Explicit audit calls return delivery errors to their callers. The authority counts automatic grant audit delivery failures separately after the grant transaction.

CLI Tier 1 single-key approval uses an interactive terminal with raw input. Paste framing requires a terminal that supports bracketed paste on the prompt's output. The broker rejects framed pastes and input with extra bytes already queued. A terminal that sends an unframed single-character paste can make it look like a keypress. When raw input is unavailable, the prompt asks for `a` followed by Enter.

## Confinement: Tier A vs Tier B

### Tier A (confined local reads)

Tier A is used for verified read-only tool executions (`shell` direct-exec read subset, `file_read`/`file_search` helpers where applicable, `log_inspect`, `service_inspect` on Linux, and scheduled job probes).

| Platform | Mechanism | What Tier A blocks | What Tier A does NOT block |
| :--- | :--- | :--- | :--- |
| **Linux** | Pure-Go **Landlock** (self re-exec helper `__sandbox-exec`) + hand-assembled classic **seccomp-BPF** (`amd64`, `arm64`) | Sets `no_new_privs` (disables setuid helpers such as `sudo`/`ping`). Grants read-only access only to explicit planned paths plus system runtime libraries and a private `0700` `TMPDIR`. Withholds `~/.cvkeharness`, credential directories (`.ssh`, `.aws`, `.kube`, etc.), and protected files. Seccomp blocks metadata writes (`fchmod*`, `fchown*`, `utimensat`, `*xattr*`, `file_setattr`), `io_uring_*`, and foreign ABIs (`i386`/`x32`). For `Local` specs, seccomp blocks `socket()` for all families and restricts `socketpair` to `AF_UNIX` streams. Under `euid 0`, denies `/sys/kernel/{security,debug,tracing}`, `/sys/firmware`, `/sys/fs/pstore` and reduces capabilities to `CAP_DAC_OVERRIDE`. Below Landlock ABI 3, seccomp also blocks `truncate(2)` and `O_RDONLY\|O_TRUNC` opens. | Below Landlock ABI 9, Landlock cannot mediate `connect()` on pathname Unix sockets: for non-`Local` Tier A commands, a writable container socket (e.g., `/var/run/docker.sock` if you are in the `docker` group or `root`) remains reachable. Credential-named files deeper than direct children of a granted whole directory or created after planning are not withheld by Landlock. `/proc` is granted whole (Landlock denies `PTRACE_MODE_READ` across domains, protecting `environ`/`mem`/`fd`, while `cmdline`/`stat` remain readable). On Linux architectures other than `amd64` and `arm64`, non-`Local` Tier A specs run under Landlock alone. The seccomp restrictions in this row do not apply there. Those architectures refuse `Local` specs. |
| **macOS** | **Seatbelt** via `/usr/bin/sandbox-exec` (SBPL with `-D` path parameters) | Denies all filesystem writes except a private `0700` `TMPDIR`, `/dev/null`, `/dev/tty`, and `/dev/dtracehelper`. Blocks `user-preference-write`, `ipc-posix-shm-write-create`, `lsopen`, `appleevent-send`, `job-creation`, `system-fsctl`, `file-mount`, cross-process `process-info*` and `signal`, sensitive Mach services (`lsd`, `appleevents`, `secd`, `securityd`, `SecurityServer`, `pasteboard`, `sysmond`), protected directories, credential filename regexes, and container engine sockets. For `Local` specs, blocks all network access (`(deny network*)`). | Seatbelt does **not** block `sysctl(KERN_PROCARGS2)`, so confined processes can read command-line arguments of other processes running as your user. For non-`Local` specs, outbound localhost TCP (such as `127.0.0.1:2375/2376`) is reachable. `ps`, `top`, `lsof`, and `launchctl` cannot operate inside Seatbelt. Tier A also permits standard macOS and Homebrew CA bundles and certifi bundles in specific Homebrew and system Python installation paths. |
| **Windows** | None (`Available: false`) | No OS confinement available. | Everything runs unconfined if approved. |

### Tier B (human-approved mutations)

Tier B runs **UNCONFINED** (no Landlock or Seatbelt) because approved mutations legitimately modify files, services, packages, or containers. Tier B still enforces `internal/proc` hygiene:

- Minimal allowlisted environment: fixed trusted `PATH`, private `0700` `TMPDIR`, `HOME`/`USER` from the OS user database, safe locale vars (`LANG`, `LC_*`, `TZ`, `NO_COLOR`, `TERM`), and optional `env_passthrough` (which rejects `LD_*`, `DYLD_*`, `GIT_*`, shell startup hooks, managed vars, and any `env://` secret variable).
- On Unix, timeout or operator cancellation sends termination to the dedicated process group. Linux and macOS can kill remaining group members before reaping the leader. Other Unix platforms clean up after reaping and have a process-group reuse window. Windows uses a Job Object when it can attach one. Descendants that leave the group or run under an identity the executor cannot signal can survive.
- Privilege escalation uses `sudo -n` (non-interactive) only.

## Sandbox degradation matrix

CvkeHarness v2.0 has two sandbox modes: **`preferred`** (default for interactive sessions) and **`required`**. There is **no `off` mode** in v2.0. Unattended sessions (`cvkeharness run --unattended` and all scheduled jobs) **always force `sandbox: required`**.

| OS / Confinement State | `sandbox` Mode | Interactive (`tui` / `run`) | Unattended (`run --unattended` / `daemon`) |
| :--- | :--- | :--- | :--- |
| **Linux** (Landlock ABI 3–6 + seccomp on `amd64`/`arm64`) | `preferred` or `required` | Tier A reads run **confined** (Tier 0). `crontab` reads cannot run in Tier A (`preferred`: prompt UNCONFINED; `required`: **refused**). | Tier A reads run **confined** (Tier 0). Non-confinable commands (`crontab`) are **refused**. |
| **Linux** (Landlock ABI 1–2 + seccomp on `amd64`/`arm64`) | `preferred` or `required` | Tier A reads run **confined** (seccomp closes the ABI < 3 `truncate`/`O_TRUNC` gap; ABI < 4 TCP bind/connect mitigated by seccomp `socket()` deny for `Local` specs). | Same as interactive; non-confinable commands are **refused**. |
| **Linux** (no Landlock kernel support, or unsupported arch for `Local`) | `preferred` | Tier A unavailable: adds `commands.unknown` and **prompts UNCONFINED** for every read command. | Always forced to `required` → **refused**. |
| **Linux** (no Landlock kernel support) | `required` | Confined reads are **refused** (no approval card shown). | **Refused**. |
| **macOS** (Seatbelt `/usr/bin/sandbox-exec` available) | `preferred` | Tier A reads run **confined** (Tier 0). `launchctl` (`service_inspect`), `ps`, `top`, `lsof`, and `crontab` cannot run in Seatbelt → **prompt UNCONFINED**. | Always forced to `required` → Tier A reads run **confined**; `service_inspect` (`launchctl`) and `crontab` are **refused**. |
| **macOS** (Seatbelt available) | `required` | Tier A reads run **confined**. `service_inspect` (`launchctl`) and `crontab` are **refused**. | Tier A reads run **confined**; `service_inspect` and `crontab` are **refused**. |
| **macOS** (`/usr/bin/sandbox-exec` unavailable) | `preferred` | **Prompts UNCONFINED** for every read command. | **Refused**. |
| **macOS** (`/usr/bin/sandbox-exec` unavailable) | `required` | **Refused**. | **Refused**. |
| **Windows** (no native Tier A confinement) | `preferred` | **Prompts UNCONFINED** for every read command. | **Refused**. |
| **Windows** | `required` | **Refused**. | **Refused**. |

## Approval tiers

- **Tier 0 (auto-allowed, no prompt):** Verified read-only actions (`Confined` or `DryRun`), non-empty effects all equal to `commands.read`, no listed changes (unless `DryRun`), non-PROD target, untainted session, and not irreversible.
- **A policy `allow` is not an approval.** The only calls that run on an `allow` with no prompt are verified reads: all effects `commands.read`, and the call is a confined `shell` read, a local read-only typed tool (`file_read`, `file_search`, `log_inspect`, `service_inspect`, `memory_recall`), a read action of `recovery_manage`/`recovery_fleet` (journal and host listings, `inspect`), or a verified dry run (`package_manage plan`, recovery `prepare`). Every other allowed call (any change, unconfined step, network or remote call, memory write) is approved once at its card's tier, exactly like an `ask`, under every profile except `minimal`; unattended runs queue it for `cvkeharness jobs approve`.
- **`minimal` runs the changes it allows without asking.** It ships `approval.allowed_changes: run` and is meant for disposable machines and labs only. A change whose every effect the policy allows runs with no card and no grant (the `shell` tool only for the exact execution digest it reviewed), attended and unattended, is audited as `tool.ran_unapproved`, and its activity line says `ran without approval (minimal profile)`. Floors that still ask (`agent/allowed_change.go`): a tainted session (the taint lock is unchanged: ask attended, deny unattended), scheduled changes (`system_cron_manage` `add`/`update`/`remove` and any `autonomy.scheduled_changes` effect), an irreversible or unknown-reversibility change on a PROD or suspicious target, a change touching a critical system path, and any read that is not a verified read (unattended runs still require the sandbox for reads). A silent change runs at Tier B like an approved one. Any other profile can opt in with the override `approval.allowed_changes: run`.
- **`auto` lets a sandbox and a second model decide.** Project commands run in the project sandbox (macOS only) with no card and no grant. Most other calls go to a reviewer model. Its approval mints the same single-use grant and is audited as `approval.decided` with the channel `reviewer`. Code checks each verdict: critical risk always goes to a person, and high risk needs a quote from a message the user typed. A call goes to a person, not the reviewer, when it touches credentials, scheduled work, or a PROD target in a risky way. The reviewer never sees the agent's text or tool output, and it is not used without a terminal or in unattended runs. Home wipes, disk erasure and access to `~/.cvkeharness` are always blocked. `auto` ignores `approval.allowed_changes: run`. See [docs/security-profiles.md](docs/security-profiles.md#the-auto-profile).
- **Tier 1 (single-key `a`):** Unconfined reads and routine non-destructive mutations on non-PROD targets in a clean (untainted) session. CLI flushes pending input and uses raw single-key entry where supported. Other CLI terminals require Enter. TUI enforces a 150 ms input guard and rejects pasted text. Any key other than `a` rejects.
- **Tier 2 (re-type exact salient target + Enter):** High-contrast warning banner; operator must type the exact highlighted target name (printable ASCII, 3–64 characters, never a generic word like `yes`/`ok`/`approve`; pasting disabled in TUI, and all card lines must be scrolled into view in TUI before Enter activates). Triggered whenever **any** of these conditions holds:
  - **PROD target environment** (`prod`, `production`, `prd`, `live` as words or `-`/`_`-delimited suffixes, excluding `non-*`/`pre-*` prefixes).
  - **Suspicious environment label** (non-printable, non-ASCII, or double-space characters).
  - **Tainted session** (any untrusted content read earlier in the session).
  - **Destructive delete** (`filesystem.delete`, `remote.database_destructive`, `system.raw_devices`, or a destructive change action).
  - **Stateful change** (changes marked `Stateful`, such as container volumes/databases).
  - **Privilege escalation, credential access, scheduled persistence, or unrecoverable critical system-path mutations.**
  - **Explicitly irreversible or unclassified actions.**
  - **Tool-forced Tier 2** (for example `system_cron_manage` `add`, `update`, and `remove`, or digest-bound `recovery_manage` / `recovery_fleet` operations).

## Taint and the taint lock

Every session maintains an append-only taint list (up to 32 sources) that is **never cleared** during the session.

**What taints a session:**
- `web_search` and `web_fetch` results.
- `log_inspect` (systemd journal and log files) and `service_inspect` (`status` action).
- `file_read`, `file_search`, and `shell` reading (not only writing, appending to or redirecting output into) files under `/var/log`, `/Library/Logs`, `~/Library/Logs`, any `*.log` / `*.log.*` filename, shared temp directories (`/tmp`, `/var/tmp`, `/dev/shm`, world-writable/sticky directories), or any directory under `taint.untrusted_roots`. Linux and macOS also classify files and ancestor directories owned by another user or writable by group/others. Windows skips those ownership and permission checks.
- Remote outputs (`ssh`, `recovery_fleet`), `package_manage` transaction transcripts, `system_cron_manage` unmanaged entries, `recovery_manage` NGINX glob include errors, approved `shell` commands with network/remote/unknown/script effects (a classified local write such as `echo A >> notes` or `touch f` does not count), and scheduled probe drift runs (`scheduled_probe`).

Under `auto`, taint does not stop work in the project sandbox, and commands that ran there do not add taint by themselves. They still do when they read system logs, log files outside the project, shared temp directories or `taint.untrusted_roots`, or when they were given network access. The reviewer can still approve calls in a tainted interactive session, but medium risk then also needs a quote from the user. Unattended sessions keep the denial below for everything outside the sandbox.

**What the taint lock enforces under the other profiles:**
- Local `commands.read` remains allowed by policy.
- `memory.write` is not escalated by the lock (except in unattended probe runs), but it is never a verified read: each write is approved once (Tier 2 in a tainted session), and the memory store automatically demotes any tainted write to `status=candidate, trust=untrusted` so it is excluded from recall until the operator runs `cvkeharness memory confirm <id>`.
- **All other effects** (filesystem mutations, service/package/container/cron changes, outbound network, remote access, privilege escalation, credential access, unknown commands, scripts):
  - **Interactive sessions:** escalated to `ask` + **Tier 2** re-type confirmation (even if the active profile would otherwise `allow` them).
  - **Unattended sessions:** escalated to **`deny`**. In scheduled probe drift runs, any denied non-read action ends the turn immediately (`ErrProbeActionDenied`). The queued approval card of a `shell` command whose output would taint a still-clean unattended run says so in its reason, so the operator knows approving it locks the rest of the run.

## State integrity

`~/.cvkeharness/authority.key` (32 random bytes, mode `0600`) provides the HMAC-SHA256 key used to authenticate security-critical records inside `~/.cvkeharness/state.db`.

**Authenticated (MAC'd) records:**
- **`authority_grants`:** grant ID, tool name, canonical arguments digest, `policy_hash`, expiry, and `consumed` state. Consuming or revoking a grant updates `consumed=1` and re-signs the row MAC.
- **`scheduler_jobs` pins (`scheduler/job-pins/v2`):** job ID, `prompt_digest`, `pinned_policy_hash`, `tool_allowlist`, `schedule`, `probe_spec`, and `enabled` (pause/resume state).
- **`scheduler_approvals`:** queued approval requests, card payload, decision, and associated grant ID.
- **`scheduler_policy_ack`:** acknowledged `policy_hash` checked by the daemon tripwire on startup and before every job claim.
- **`memory_targets`, `memory_items`, and `memory_target_seals`:** per-target enrollment (`id`, `environment`), per-item body/metadata/trust/status MAC, and a per-target seal (`memory/target-items/v1`) covering monotonic `generation` and a SHA-256 digest of all `(id, mac, status)` rows for that target (detecting single-row tampering, deletions, and partial rollbacks).
- **Recovery manifests (`recovery_operations`, `recovery_batches`):** immutable JSON plan manifests bound by SHA-256 digest to target identity and `policy_hash` (not HMAC-keyed, verified against live target identity, policy hash, and file fingerprints).

**Not covered by MACs:**
- **Whole-database consistent rollback:** restoring an older consistent copy of `state.db` together with the same `authority.key` passes all row MACs and target seals.
- **Non-pinned scheduling columns:** `next_run_at`, `last_manual_at`, and worker lease columns in `scheduler_jobs` / `scheduler_runs` are mutable operational fields outside the pin MAC.
- **Audit logs (`audit.jsonl`):** append-only local file, not cryptographically chained; on Linux, use the systemd journal for system-managed retention.
- **Managed OS crontab blocks:** `# cvkeharness:v2 begin/end` markers in the user's crontab are not signed.

## Known limits and residual risks

If cleanup fails while publishing `authority.key`, an owner-only key staging file can remain in the private state directory.

1. **Same-user trust boundary:** `authority.key`, `state.db`, and `config.yaml` belong to the operator's OS user. Any approved UNCONFINED Tier B command — or any other process running as your user — can read `authority.key`, forge database records, or edit `config.yaml`. Cross-user broker isolation is planned for v2.1.
   *Mitigation:* Do not approve untrusted Tier B commands; keep `sandbox: required` if you want no accidental unconfined reads; run CvkeHarness under a dedicated OS user for high-value hosts.
2. **Same-user PTY driving of CLI confirmations:** Another process running as your user can allocate a pseudo-terminal (PTY) and interactively drive `cvkeharness policy ack` or `cvkeharness jobs approve`.
   *Mitigation:* Same as above — treat your OS user account as the trust boundary and do not run untrusted code as the same user.
3. **Policy tripwire detects rather than prevents:** If `config.yaml` is edited while the daemon runs, the tripwire halts the daemon with exit code **78** and fires the configured notification webhook, but it cannot stop the edit itself or alert you if no webhook is configured.
   *Mitigation:* Configure `notifications.webhook` pointing at an external receiver (HTTPS with `secret_ref` HMAC verification) and monitor daemon exits.
4. **Third-party repositories under your user look like clean local files:** A cloned Git repository owned by your user with normal `0644`/`0755` permissions is not automatically flagged as third-party-writable by file ownership/mode checks.
   *Mitigation:* Add untrusted checkout directories to `taint.untrusted_roots` in `config.yaml` or use `extra_strict` when inspecting untrusted repositories.
5. **Whole-database rollback and scheduling column edits:** Restoring a consistent backup of `state.db` is not detected. Separately, modifying unpinned scheduling columns (`next_run_at`, `last_manual_at`, or lease columns) can shift or repeat runs of an already pinned, enabled job.
   *Mitigation:* Protect `~/.cvkeharness` permissions (`0700`) and treat your user account as trusted; pause jobs (`cvkeharness jobs pause <id>`) when not actively needed.
6. **Scheduler leases use wall-clock time:** Worker leases (30 s default), heartbeats (10 s), and grant expirations compare against wall-clock `time.Now()`. Large backward or forward clock jumps can delay failover or expire leases/grants early.
   *Mitigation:* Keep host NTP/chrony synchronized and avoid manual wall-clock steps while the daemon is active.
7. **macOS Tier A command-line visibility, localhost TCP, and `launchctl`:** On macOS, Seatbelt cannot block `sysctl(KERN_PROCARGS2)` (confined programs can see other same-user processes' command-line arguments) and allows localhost TCP for non-`Local` commands (so unauthenticated `127.0.0.1:2375/2376` container APIs are reachable). In addition, `launchctl` cannot run under Seatbelt, so `service_inspect` is refused in `sandbox: required` / unattended runs and prompts UNCONFINED in interactive `preferred` mode.
   *Mitigation:* Never pass secrets in process command-line arguments; keep unauthenticated container APIs off localhost; inspect macOS services interactively or read their logs with `log_inspect` in scheduled jobs.
8. **Platform test coverage (Linux kernels/arches and Windows):** Linux Landlock confinement was exercised on one kernel and architecture (**LinuxKit 6.12 `arm64`, Landlock ABI 6**); older Landlock ABIs were emulated in unit tests, and `amd64` was not exercised on a live host. **Windows** is compile-and-unit-test only; no native OS confinement was exercised.
   *Mitigation:* Run `cvkeharness doctor` on your target Linux kernel/arch before relying on unattended runs; treat Windows as unconfined (`preferred` prompts on every read, unattended runs are refused).
9. **Generated daemon units default to `WorkingDirectory=$HOME`:** `cvkeharness daemon unit` generates `WorkingDirectory=%h` (systemd) or `<string>$HOME</string>` (launchd), which gives jobs a working directory of your home directory.
   *Mitigation:* Edit the generated unit's `WorkingDirectory` or pass `--workdir /path/to/narrow/dir` to `cvkeharness daemon run` to tighten the default read scope.
10. **Fleet delegation and login shell:** Enrolling a fleet controller SSH key delegates authority to that controller inside the target's configured recovery roots and security policy — there is no interactive approval prompt on the target once `remote.mutations: allow` is set. OpenSSH also invokes the `authorized_keys` forced command (`cvkeharness recovery fleet-dispatch`) through the target account's login shell.
    *Mitigation:* Enroll a dedicated non-interactive target user whose home directory (and shell startup files) lies **outside** `recovery.roots`, pin exact target identities (`expected_target`), and keep target `recovery.roots` as narrow as possible.
11. **`compose_manage` daemon trust, tag pinning, and `.env` limits:** Passing `DOCKER_HOST`, `DOCKER_CONTEXT`, or `DOCKER_CONFIG` via `env_passthrough` makes `compose_manage` trust the referenced container daemon/config. Mutable image tags are resolved and pinned to digests at review time (so the registry is trusted at that moment). `.env` files are refused if they set `COMPOSE_*`, `DOCKER_*`, or `BUILDKIT_*` keys that select the project, files, profiles, engine or platform (a `COMPOSE_PROJECT_NAME` equal to the reviewed project and progress/parallelism tuning variables are accepted). Compose resolves the project from a private snapshot of the verified files, so the snapshot (not the live project files) is what Compose reads; a Compose CLI that cannot read `~/.cvkeharness` (for example a confined snap package) cannot resolve projects. The Compose environment masker skips values shorter than 4 bytes and values of accepted project-name and tuning settings.
    *Mitigation:* Avoid passing `DOCKER_*` variables in `env_passthrough` unless you control the target daemon; pin immutable image digests in your Compose files; keep secrets ≥ 6 characters and outside Compose `.env` where possible.
12. **`package_manage` Btrfs pre-change snapshots:** Creating a pre-change Btrfs snapshot on Linux requires Btrfs snapshot privileges (typically `root` or `CAP_SYS_ADMIN` / appropriate subvolume permissions), and restoring a root filesystem snapshot after a bad upgrade is a manual operator procedure.
    *Mitigation:* Test your snapshot permissions and restore runbook in staging before relying on automated pre-change snapshots for root filesystems.
13. **System cron self-scheduling detection and unsigned blocks:** `system_cron_manage` refuses commands that invoke `cvkeharness` or the resolved binary path, but a renamed copy of the binary or a command name computed dynamically at runtime is not detected as self-scheduling (the Tier 2 Effect Card still displays the exact command). Managed `# cvkeharness:v2` crontab blocks are not cryptographically signed.
    *Mitigation:* Always review the full command and environment lines on the Tier 2 Effect Card before re-typing the target; audit user crontabs periodically with `cvkeharness cron list --include-unmanaged`.
14. **Grant restore-across-restart within 15-minute TTL:** Consuming or revoking a grant marks `consumed=1` in `state.db` (re-signing its MAC) and records its ID in an in-process `spentGrants` set shared per database realpath (`authority/spent.go`). If `state.db` is restored to an unspent snapshot while the same `cvkeharness` process is running, replay is blocked and logged as `grant.tamper`. However, `spentGrants` is **in-memory only**: if `state.db` is restored *after* a process restart while a previously consumed grant is still within its 15-minute TTL (or 10-second interactive grant TTL), the restarted process has an empty `spentGrants` set and will accept the restored unspent row.
    *Mitigation:* Keep interactive grants short-lived (default 10 s), protect `~/.cvkeharness/state.db`, and do not restore old `state.db` snapshots while active grants may still be unexpired.
15. **NGINX `trusted_owners` by username on macOS static builds:** On macOS builds compiled without cgo (`CGO_ENABLED=0`), Go's `os/user.Lookup` cannot resolve Open Directory usernames, so `recovery.services[].trusted_owners` entries specified by name fail to resolve and refuse the reference.
    *Mitigation:* Specify numeric UIDs (e.g. `"70"` instead of `"_www"`) in `trusted_owners` on macOS static builds.
16. **Vendored bubbletea has no `go.sum` line:** The TUI uses a patched copy of `github.com/charmbracelet/bubbletea` through a `replace` directive, so `go.sum` records no checksum for it; its provenance and every patch are recorded in `third_party/bubbletea/PATCHES.md`.
    *Mitigation:* Review `third_party/bubbletea/` changes like first-party code and compare it with the upstream release named in `PATCHES.md` when updating it.
17. **`state.db` rollback across a restart:** Restoring an older `state.db` after a process restart brings back grants that were consumed within their 15-minute life, older journal rows, and an older but authentic job row (so an auto-paused job can come back enabled). See also item 14.
    *Mitigation:* Protect `~/.cvkeharness` (`0700`), do not restore `state.db` backups while the daemon or a session may hold live grants, and re-check `cvkeharness jobs list` after any restore.
18. **VERIFIED is a label check, not machine identity:** A card is marked verified when the configured target label is enrolled with a valid MAC; it does not prove which machine the harness is running on (a copied `~/.cvkeharness` carries the enrollment with it).
    *Mitigation:* Keep `~/.cvkeharness` private to the host and user it was enrolled on, and treat the target label as operator configuration rather than proof of location.
19. **Compose value masking is literal:** `compose_manage` masks the literal values it reads from `.env` and `env_file` entries; escaped values and values composed from `${...}` references inside `.env` are not masked when Compose prints them expanded.
    *Mitigation:* Keep credentials as plain literal values (at least 6 characters) in environment files, or out of Compose environment files entirely.
20. **Paste guards depend on bracketed paste:** The TUI and CLI tell typed from pasted input only when the terminal supports bracketed paste; a terminal without it delivers a paste as typed keys, so the Tier 2 "type, do not paste" rule cannot be enforced there.
    *Mitigation:* Approve Tier 2 actions from a terminal with bracketed paste enabled; most modern terminal emulators support it.
21. **`minimal` runs allowed changes without a human:** A model, or untrusted content steering it before the session is marked tainted, can make any change `minimal` allows that no floor catches: work-directory file writes and deletes, service restarts, package installs and removals, container and cloud changes, outbound network, remote `ssh` commands. Changes run silently in an unattended job are journaled for replay, so a job resumed after a later approval returns their recorded results instead of repeating them.
    *Mitigation:* Use `minimal` only on disposable machines and labs; pin `approval.allowed_changes: ask` (or pick `less_strict`) anywhere you cannot rebuild, and review `tool.ran_unapproved` audit events.
22. **Windows prompt dump file permissions:** `--prompt-dump` relies on the directory ACL and does not enforce owner-only access. A local writer who can change the destination can replace the file between the path check and open.
23. **Homebrew versions:** Homebrew applies formula names without pinning their versions. CvkeHarness checks the installed keg versions and removals against the reviewed manifest after a successful command. It reports a verification failure or mismatch after the package state may already have changed.
24. **ChatGPT subscription connections use an undocumented endpoint:** A `codex` connection signs in with the Codex CLI's ChatGPT login and calls an OpenAI endpoint that is not a documented public API. It can change or stop working without notice, and using it is subject to your agreement with OpenAI. CvkeHarness reads the access token from `~/.codex/auth.json` in its own process at request time, masks it in all output, and never stores, copies, or refreshes it; tools still cannot read `~/.codex`.
    *Mitigation:* Use an API-key connection where you need a supported interface; keep `~/.codex/auth.json` owner-only.
25. **`auto` is not a safe way to run untrusted code:** The reviewer is a model and misses some cases. Linux and Windows have no project sandbox yet, so approved commands run unconfined there. On macOS, a sandboxed script can delete uncommitted work in the project, change outside files that were already hard-linked into the project (for example by pnpm), and start a server that may be reachable from the local network. Text from an untrusted source can reach a project file through the sandbox and be used by a later command.
    *Mitigation:* Use a separate machine or a virtual machine for code you do not trust; commit often; pick a reviewer from another model family; review `approval.decided` audit events with the channel `reviewer`.

## Reporting a vulnerability

Please do not open a public issue. Report privately through [GitHub private vulnerability reporting](https://github.com/Glebenator/CvkeHarness/security/advisories/new).

Include the version or commit, your security profile and relevant overrides, and the smallest input that reproduces the problem. Redact credentials, hostnames, and other private operational data.

### In scope
- Actions that run without the approval the active security profile requires
- Shell parsing or classification gaps that let a denied effect through
- Confinement escapes in Tier A (Landlock/seccomp or Seatbelt) or the `auto` project sandbox outside the documented limits above
- Credential leaks into prompts, audit logs, exports, prompt dumps, or SQLite state
- Operational-memory poisoning that bypasses the review lifecycle or integrity checks
- `web_fetch` reaching localhost, private, link-local, or metadata addresses

### Out of scope
- Behavior that the selected profile allows and a human operator approved, including everything `less_strict` or `minimal` stops denying, and the changes `minimal` (or `approval.allowed_changes: run`) runs without approval outside the documented floors
- Commands a human operator approved
- A wrong verdict from the `auto` reviewer model that the checks in code allow
- Model output quality or refusals that cause no policy bypass
