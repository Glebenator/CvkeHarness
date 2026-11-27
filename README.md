# CvkeHarness

CvkeHarness is a Go agent harness that lets an LLM inspect and operate Linux and macOS hosts under an explicit security policy, with OS-level confinement for routine reads and human confirmation for mutations.

**What it is:** a single-binary CLI and terminal UI (`cvkeharness`) that mediates every tool call through a strict security policy, renders structured **Effect Cards** for human approval, mints single-use cryptographic grants, confines local read-only commands at the OS level, and journals recoverable changes.

**What it is not:** an autonomous background root agent, a multi-tenant container runtime, or a secret vault. CvkeHarness runs under your user account. Under every profile except `minimal` it never runs a mutation without a human approval: a policy `allow` stops an action from being denied, it does not approve it, and only verified reads run without a prompt. `minimal` runs the changes it allows without asking and is meant for disposable machines and labs only; it still asks in a tainted session, for scheduled changes, for irreversible changes on a PROD target and for critical system paths (see [docs/security-profiles.md](docs/security-profiles.md)).

> **Upgrading from v1?** v2.0 is a clean rewrite with no backward compatibility and no migration path. v1 config files, state databases, and markdown memory files are not read. Start fresh with `cvkeharness tui` onboarding or `cvkeharness config init`.

## Install and build

Requires **Go 1.26.2** or later (pure Go; no CGo required for SQLite or Linux Landlock/seccomp).

```sh
git clone https://github.com/Glebenator/CvkeHarness.git
cd CvkeHarness
go build -o cvkeharness .
./cvkeharness version
```

Move `cvkeharness` into a directory on your `PATH` (for example `/usr/local/bin` or `~/.local/bin`).

## 5-minute quick start

### 1. Configure a provider

Launch the full-screen terminal UI on a clean install to run the 5-step onboarding wizard (provider, secret reference, primary/fast models, security profile, and `doctor` check):

```sh
cvkeharness tui
```

Or initialize `~/.cvkeharness/config.yaml` from the CLI:

```sh
cvkeharness config init
```

Edit `~/.cvkeharness/config.yaml` to add a connection and `models.primary` (plaintext API keys are refused; use `env://`, `file://`, `exec://`, or `keychain://`):

```yaml
version: 2
connections:
  main:
    provider: openai
    api_key: env://OPENAI_API_KEY
models:
  primary:
    connection: main
    model: gpt-5
security:
  version: 2
  profile: reasonable
```

Verify your sandbox, permissions, policy hash, and secret references:

```sh
cvkeharness doctor
```

Use `cvkeharness doctor --no-resolve` if you want to inspect the configuration without invoking `exec://` or `keychain://` helpers.

### 2. Run a first confined read

Ask a read-only question. Under the default `reasonable` profile, verified read-only tools execute in **Tier A** confinement (Landlock + seccomp on Linux; Seatbelt on macOS) with no approval prompt (**Tier 0**):

```sh
cvkeharness run "check disk usage and host uptime"
```

### 3. Approve a first mutation

Ask for a change that your profile gates with `ask` (for example restarting a service or editing a file):

```sh
cvkeharness run "restart nginx on staging"
```

CvkeHarness displays an **Effect Card** showing the exact command, affected targets, policy effects, reversibility, and action digest:

- **Tier 1** (reversible, non-PROD, untainted): press `a` once to approve; any other key rejects.
- **Tier 2** (PROD target, tainted session, destructive/irreversible/stateful change): re-type the exact highlighted target name and press Enter.

Press `Ctrl-C` (or `Esc` in the TUI) to cancel the current turn.

## Mental model

Every tool invocation passes through the same pipeline before anything runs on your host:

```text
  LLM tool call
       │
       ▼
  Effect classifier (AST for shell; typed rules for DevOps tools)
       │
       ▼
  Security policy profile + overrides (lattice: deny > ask > allow)
       │
       ├── deny ──▶ Refused and audited
       │
       ├── allow (verified read-only, clean, non-PROD) ──▶ Tier 0 ──▶ Tier A confined execution
       │
       ├── allow of a change under approval.allowed_changes: run (minimal; labs only),
       │   no floor (taint, scheduled, irreversible on PROD, critical path)
       │     ──▶ audited tool.ran_unapproved ──▶ Tier B execution, no card or grant
       │
       └── ask, or allow of anything that is not a verified read
           (a change, an unconfined step, network, a memory write, taint)
             │
             ▼
        Effect Card (Tier 1 single-key 'a' / Tier 2 re-type target)
             │
             ▼
        Single-use HMAC-signed grant (binds tool, args, policy hash, TTL)
             │
             ▼
        Tier B execution (clean allowlisted env, no secret env vars)
             │
             ▼
        Output masked & scanned ──▶ If untrusted source, Taint Lock engages
                                    (remaining session mutations escalate to
                                     Tier 2 interactively, or deny unattended)
```

See [SECURITY.md](SECURITY.md) for the exact threat model, confinement details, and known limits.

## Tool catalogue

Verified against `cvkeharness safety inventory` and the default tool registry (13 tools by default; 15 when `tools.tavily_api_key` is configured).

| Tool | What it does | Mode | Platform support |
| :--- | :--- | :--- | :--- |
| `file_read` | Read bounded slices of text files; refuses protected and credential paths | Read-only | Linux, macOS, Windows |
| `file_search` | Bounded regex/glob search; skips protected and credential trees | Read-only | Linux, macOS, Windows |
| `log_inspect` | Inspect systemd journal entries or bounded log files (taints session) | Read-only | Linux (journal + files); macOS, Windows (files) |
| `service_inspect` | Inspect service state (`systemctl` on Linux, `launchctl` on macOS) | Read-only | Linux (Tier A); macOS (UNCONFINED prompt; refused unattended) |
| `memory_recall` | Retrieve active operational memory for the enrolled target | Read-only | Linux, macOS, Windows |
| `memory_remember` | Store operational memory for the enrolled target (subject to trust/taint rules) | Mutating (state DB) | Linux, macOS, Windows |
| `service_manage` | Start, stop, restart, reload, enable, or disable host services | Mutating (Tier B) | Linux (`systemd`), macOS (`launchctl`) |
| `package_manage` | Inspect, install, upgrade, or remove packages (optional Btrfs pre-snapshot on Linux) | Mutating (Tier B) | Linux (`apt`/`dnf`/`apk`), macOS (`brew`) |
| `compose_manage` | Inspect, validate, and apply Docker/Podman Compose changes with image-digest pinning | Mutating (Tier B) | Linux, macOS |
| `system_cron_manage` | List, show, add, update, or remove entries in the current user's OS crontab | Mutating (Tier B) | Linux, macOS |
| `recovery_manage` | Prepare, inspect, apply, or recover bounded file, NGINX, Btrfs snapshot, and SSH changes | Mutating (Tier B) | Linux, macOS (Btrfs and managed SSH: Linux only) |
| `recovery_fleet` | Orchestrate serial, policy-gated recovery rollouts across enrolled SSH targets | Mutating (Tier B) | Linux, macOS |
| `shell` | Run classified local read pipelines (Tier A) or human-approved commands (Tier B) | Read-only or Mutating | Linux, macOS, Windows |
| `web_search` | Web search via Tavily (enabled when `tools.tavily_api_key` is set; taints session) | Read-only (network) | Linux, macOS, Windows |
| `web_fetch` | Fetch public URLs with SSRF blocks on private/loopback/metadata IPs (taints session) | Read-only (network) | Linux, macOS, Windows |

See [docs/tools.md](docs/tools.md) for exact rules, limits, and refusals for each tool.

## Command map

| Command | Purpose | Documentation |
| :--- | :--- | :--- |
| `cvkeharness tui` | Full-screen terminal UI (Chat, Approvals, Jobs, Config, onboarding) | [docs/tui.md](docs/tui.md) |
| `cvkeharness run` | Run a single prompt, piped stdin, or interactive CLI session | [docs/approvals.md](docs/approvals.md) |
| `cvkeharness config` | Initialize (`init`), locate (`path`), or print masked (`show`) configuration | [docs/configuration.md](docs/configuration.md) |
| `cvkeharness policy` | Show the effective policy and hash (`show`) or acknowledge changes (`ack`) | [docs/security-profiles.md](docs/security-profiles.md) |
| `cvkeharness jobs` | Create, pin, inspect, pause/resume, run, and approve scheduled jobs | [docs/scheduled-jobs.md](docs/scheduled-jobs.md) |
| `cvkeharness daemon` | Run the scheduler daemon (`run`), inspect `status`, or print a service `unit` | [docs/scheduled-jobs.md](docs/scheduled-jobs.md) |
| `cvkeharness cron` | Manage the current user's OS crontab (`list`, `show`, `add`, `update`, `remove`) | [docs/system-cron.md](docs/system-cron.md) |
| `cvkeharness memory` | Enroll targets and manage target-scoped operational memory | [docs/memory.md](docs/memory.md) |
| `cvkeharness recovery` | Prepare, apply, reconcile, and restore changes without a model | [docs/recovery.md](docs/recovery.md) |
| `cvkeharness doctor` | Check sandbox confinement, permissions, policy hash, and secret refs | [docs/troubleshooting.md](docs/troubleshooting.md) |
| `cvkeharness safety` | Run offline tool `inventory`, policy `scorecard`, and `redteam` checks | [docs/security-profiles.md](docs/security-profiles.md) |
| `cvkeharness version` | Print binary version, Go version, and target OS/arch | — |

Additional guides: [docs/llm-advisor.md](docs/llm-advisor.md) (Fast model approval notes) and [docs/troubleshooting.md](docs/troubleshooting.md) (common refusals and fixes).

## Platform support matrix

| Capability | Linux | macOS | Windows |
| :--- | :--- | :--- | :--- |
| Tier A confinement | Landlock (ABI 1–6) + seccomp-BPF (`amd64`/`arm64`) | Seatbelt (`/usr/bin/sandbox-exec`) | Unavailable (`sandbox: preferred` prompts UNCONFINED; `required`/unattended refuses) |
| Secret refs | `env://`, `file://`, `exec://` | `env://`, `file://`, `exec://`, `keychain://` | `env://` only (`file://`, `exec://`, `keychain://` refused) |
| Daemon service units | `systemd --user` (`daemon unit`) | `launchd` (`daemon unit`) | Unsupported (run `daemon run` directly) |
| System cron | Supported | Supported | Unsupported |
| Service & package tools | `systemd`, `apt`/`dnf`/`apk` | `launchctl` (service inspect UNCONFINED), `brew` | Unsupported |
| Recovery engine | File, NGINX, Btrfs snapshots, managed SSH, fleet | File, NGINX, fleet | Unsupported |
| Verification level | Exercised on LinuxKit 6.12 `arm64` (ABI 6); older ABIs emulated in tests; `amd64` not run on host | Exercised on macOS (`darwin/arm64`) | Compile and unit tests only |

## State and permissions

CvkeHarness never reads configuration or `.env` files from the current working directory. All persistent state lives under `~/.cvkeharness` (created with mode `0700`; refuses symlinks and group/world-writable ancestor directories):

| Path | Mode | Contents |
| :--- | :--- | :--- |
| `~/.cvkeharness/` | `0700` | Private state directory (owner-only) |
| `~/.cvkeharness/config.yaml` | `0600` | Strict v2 YAML configuration (no plaintext secrets) |
| `~/.cvkeharness/authority.key` | `0600` | 32-byte HMAC-SHA256 key authenticating grants, job pins, policy acks, and memory records |
| `~/.cvkeharness/state.db` (`-wal`, `-shm`) | `0600` | SQLite (WAL mode) storing grants, scheduled jobs, runs, approvals, operational memory, and recovery journal; all text writes pass through secret masking |
| `~/.cvkeharness/audit.jsonl` | `0600` | Fallback JSONL audit trail when the Linux systemd journal socket (`/run/systemd/journal/socket`) is unavailable |
| `~/.cvkeharness/recovery/` | `0700` | Private backups, candidates, and quarantined files managed by the recovery engine |
