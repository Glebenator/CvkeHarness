# CvkeHarness

CvkeHarness is a Go agent harness that lets an LLM inspect and operate Linux and macOS hosts under an explicit security policy, with OS-level confinement for eligible read subprocesses and default human confirmation for mutations.

**What it is:** a single-binary CLI and terminal UI (`cvkeharness`) that mediates every tool call through a strict security policy, renders structured **Effect Cards** for human approval, mints single-use cryptographic grants, confines local read-only commands at the OS level, and journals recoverable changes.

CvkeHarness runs under your user account. With the default `approval.allowed_changes: ask`, policy-allowed changes still require approval. The `minimal` profile sets `approval.allowed_changes: run` and is meant for disposable machines and labs only. The `auto` profile runs project work in a sandbox and lets a second model approve or block most other actions. Other profiles can opt in to `run` with that override; `auto` ignores it. Tainted sessions, scheduling changes, irreversible changes on PROD targets and critical system paths still have approval floors. Scheduled runs refuse most changes after taint. See [security profiles](docs/security-profiles.md).

> **Upgrading from v1?** v2.0 is a clean rewrite with no backward compatibility and no migration path. v1 config files, state databases, and markdown memory files are not read. Start fresh with `cvkeharness tui` or `cvkeharness config init`.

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

Launch the terminal UI:

```sh
cvkeharness tui
```

Press `Enter` in **Chat** to open **Config › Connection**. Use `↑` and `↓` to choose a provider and `Enter` to open a field. For a local setup, select **Ollama** or **LM Studio**, choose a tool-capable model installed on that server, then select **Save changes**. For an API provider, supply the key through the protected key field, an environment variable or a private file.

Return to **Chat** with `1`. Use `↑` and `↓` to choose a draft, press `Enter` to edit the request, then press `Enter` again to send it. Try `/project` to explore a codebase, `/plan` to prepare a change or `/docker` to inspect container health. The drafts ask the model to make no changes. The active policy governs every tool call.

Chat renders Markdown as replies arrive. In colour mode, press `Esc` after a reply and use `n` or `p` to browse sections, code, wide tables and links. Press `Enter` to fold a section or code block, `y` to copy code or a URL, or `m` to toggle [Markdown source](docs/tui.md#reading-markdown-replies). Press `i` to resume typing.

Use `←` and `→` to navigate between tabs and Jobs sections. While typing, these keys move the cursor and `Tab` changes tabs. See the [terminal guide](docs/tui.md) for history, tool details and approval controls.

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

Supported providers: `openai` (and OpenAI-compatible gateways), `openrouter`, `anthropic`, `ollama` and `lmstudio` (local, no key), and `codex` (existing ChatGPT subscription through the Codex CLI login; `provider: codex` with no `api_key`; run `codex login` first). See [docs/configuration.md](docs/configuration.md).

Verify the sandbox, permissions, policy hash, and secret references:

```sh
cvkeharness doctor
```

Use `cvkeharness doctor --no-resolve` to inspect the configuration without invoking `exec://` or `keychain://` helpers. (In the TUI's **4 Config** tab, the doctor checks `env://` and `file://` references by default and waits for `v` before running helpers.)

### 2. Run a first confined read

Ask a read-only question. The default `reasonable` profile allows verified local reads such as these on a clean, non-PROD target. Eligible subprocesses run in **Tier A** confinement without an approval prompt. In-process tools such as `file_read` use guarded file access.

```sh
cvkeharness run "check disk usage and host uptime"
```

### 3. Approve a first mutation

Ask for a change that your profile gates with `ask` (for example restarting a service or editing a file):

```sh
cvkeharness run "restart nginx on staging"
```

CvkeHarness displays an **Effect Card** showing the exact command, affected targets, policy effects, reversibility, and action digest:

- **Tier 1** covers reversible or recoverable changes on non-PROD, untainted targets. Press `a` to approve, followed by Enter if the CLI asks for a line.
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
       ├── allow (verified local read, clean, non-PROD) ──▶ Tier 0
       │     ──▶ guarded in-process read, verified dry run, or Tier A subprocess
       │
       ├── allow of a change under approval.allowed_changes: run (minimal; labs only),
       │   no floor (taint, scheduling changes, irreversible on PROD, critical path)
       │     ──▶ audited tool.ran_unapproved ──▶ Tier B execution, no card or grant
       │
       ├── auto profile: project work ──▶ project sandbox (macOS), no card
       │   most other calls ──▶ reviewer model: approve, block, or ask you
       │
       └── ask, or allow of anything that is not a verified read
           (a change, an unconfined step, network, a memory write, taint)
             │
             ▼
        Effect Card (Tier 1 approve with 'a' / Tier 2 re-type target)
             │
             ▼
        Single-use HMAC-signed grant (binds tool, args, policy hash, TTL)
             │
             ▼
        Tool execution (Tier B subprocesses use a clean allowlisted env)
             │
             ▼
        Output masked & scanned ──▶ If untrusted source, Taint Lock engages
                                    (remaining session mutations escalate to
                                     Tier 2 interactively, or deny unattended)
```

See [SECURITY.md](SECURITY.md) for the exact threat model, confinement details, and known limits.

## Tool catalogue

The base registry has nine tools. Configuring `target` adds two operational memory tools. Opening a configured recovery engine adds two recovery tools on Linux or macOS. A resolvable `tools.tavily_api_key` adds two web tools. `cvkeharness safety inventory` checks the registry with memory and recovery fixtures, with and without Tavily.

| Tool | What it does | Mode | Platform support |
| :--- | :--- | :--- | :--- |
| `file_read` | Read bounded slices of text files; refuses protected and credential paths | Read-only | Linux, macOS, Windows |
| `file_search` | Bounded regex/glob search; skips protected and credential trees | Read-only | Linux, macOS, Windows |
| `log_inspect` | Inspect systemd journal entries or bounded log files under `/var/log` (taints session) | Read-only | Linux (journal + files); macOS (files) |
| `service_inspect` | Inspect service state (`systemctl` on Linux, `launchctl` on macOS) | Read-only | Linux (Tier A); macOS (UNCONFINED prompt; refused unattended) |
| `memory_recall` | Retrieve active operational memory for the enrolled target | Read-only | Linux, macOS, Windows |
| `memory_remember` | Store operational memory for the enrolled target (subject to trust/taint rules) | Mutating (state DB) | Linux, macOS, Windows |
| `service_manage` | Start, stop, restart, enable, or disable services; Linux also supports `reload` and `daemon-reload` | Mutating (Tier B) | Linux (`systemd`), macOS (`launchctl`) |
| `package_manage` | Plan, install, upgrade, or remove packages (optional Btrfs root snapshot when recovery is available) | Plan or mutation | Linux (`apt`/`dnf`), macOS (`brew`) |
| `compose_manage` | Plan, apply (`up`), restart, or stop Docker Compose v2 services; `up` pins image digests | Plan or mutation | Linux, macOS |
| `system_cron_manage` | List, show, add, update, or remove entries in the current user's OS crontab | Read or mutation | Linux, macOS |
| `recovery_manage` | Prepare, inspect, apply, or recover bounded file, NGINX, Btrfs snapshot, and SSH changes | Mutating (Tier B) | Linux, macOS (Btrfs and managed SSH: Linux only) |
| `recovery_fleet` | Orchestrate serial, policy-gated recovery rollouts across enrolled SSH targets | Mutating (Tier B) | Linux, macOS |
| `shell` | Run classified local reads, allowlisted SSH reads, or approved commands | Read or mutation | Linux, macOS |
| `web_search` | Web search via Tavily (enabled when `tools.tavily_api_key` is set; taints session) | Read-only (network) | Linux, macOS, Windows |
| `web_fetch` | Fetch public URLs through Tavily after checking the submitted URL and query (taints session) | Read-only (network) | Linux, macOS, Windows |

See [docs/tools.md](docs/tools.md) for exact rules, limits, and refusals for each tool.

## Command map

| Command | Purpose | Documentation |
| :--- | :--- | :--- |
| `cvkeharness tui` | Full-screen terminal UI (Chat, Approvals, Jobs, Config) | [docs/tui.md](docs/tui.md) |
| `cvkeharness run` | Run a single prompt, piped stdin, or interactive CLI session | [docs/approvals.md](docs/approvals.md) |
| `cvkeharness config` | Initialize (`init`), locate (`path`), or print masked (`show`) configuration | [docs/configuration.md](docs/configuration.md) |
| `cvkeharness policy` | Show the effective policy and hash (`show`) or acknowledge changes (`ack`) | [docs/security-profiles.md](docs/security-profiles.md) |
| `cvkeharness jobs` | Add, repin, inspect, pause, resume, queue immediate runs, and review queued job approvals | [docs/scheduled-jobs.md](docs/scheduled-jobs.md) |
| `cvkeharness daemon` | Run the scheduler daemon (`run`), inspect `status`, or print a service `unit` | [docs/scheduled-jobs.md](docs/scheduled-jobs.md) |
| `cvkeharness cron` | Manage the current user's OS crontab (`list`, `show`, `add`, `update`, `remove`) | [docs/system-cron.md](docs/system-cron.md) |
| `cvkeharness memory` | Enroll targets and manage target-scoped operational memory | [docs/memory.md](docs/memory.md) |
| `cvkeharness recovery` | Prepare, apply, reconcile, and restore changes without a model | [docs/recovery.md](docs/recovery.md) |
| `cvkeharness doctor` | Check sandbox confinement, permissions, policy hash, and secret refs | [docs/troubleshooting.md](docs/troubleshooting.md) |
| `cvkeharness safety` | Run the offline tool `inventory`, policy `scorecard` and `redteam` checks, or measure the reviewer model with `reviewer`, which calls it | [docs/security-profiles.md](docs/security-profiles.md) |
| `cvkeharness version` | Print binary version, Go version, and target OS/arch | — |

Additional guides: [docs/llm-advisor.md](docs/llm-advisor.md) (Fast model approval notes) and [docs/troubleshooting.md](docs/troubleshooting.md) (common refusals and fixes).

## Platform support matrix

| Capability | Linux | macOS | Windows |
| :--- | :--- | :--- | :--- |
| Tier A confinement | Landlock, with seccomp-BPF on `amd64` and `arm64`; other architectures refuse local Tier A specs | Seatbelt (`/usr/bin/sandbox-exec`) | Unavailable. Eligible subprocess reads require UNCONFINED approval in interactive `preferred` mode and are refused in `required` mode |
| Project sandbox (`auto` profile) | Not yet. The reviewer checks project commands, and approved ones run unconfined | Seatbelt | Not yet. The `shell` tool cannot run commands |
| Secret refs | `env://`, `file://`, `exec://` | `env://`, `file://`, `exec://`, `keychain://` | `env://`, `file://` (owner-only file; `exec://`, `keychain://` refused) |
| Daemon service units | `systemd --user` (`daemon unit`) | `launchd` (`daemon unit`) | Unsupported (run `daemon run` directly) |
| System cron | Supported | Supported | Unsupported |
| Service & package tools | `systemd`, `apt`/`dnf` | `launchctl` (service inspect UNCONFINED), `brew` | Unsupported |
| Recovery engine | File, NGINX, Btrfs snapshots, managed SSH, fleet | File, NGINX, fleet | Unsupported |
| Build and vet coverage | `amd64`, `arm64` | `amd64`, `arm64` | `amd64`, `arm64` |

## State and permissions

CvkeHarness loads its own configuration from the user profile. The Compose tool separately reads project environment files. The paths below are defaults. Recovery can use a separate database with `--state`, and `--prompt-dump` takes an explicit file path. The modes shown are Unix modes. Windows relies on profile ACLs.

| Path | Mode | Contents |
| :--- | :--- | :--- |
| `~/.cvkeharness/` | `0700` | Private state directory (owner-only) |
| `~/.cvkeharness/config.yaml` | `0600` | Strict v2 YAML configuration (no plaintext secrets) |
| `~/.cvkeharness/keys/` | `0700` (`0600` files) | Pasted API keys saved from the TUI (referenced as `file://` in `config.yaml`) |
| `~/.cvkeharness/authority.key` | `0600` | 32-byte HMAC-SHA256 key authenticating grants, job pins, policy acks, and memory records |
| `~/.cvkeharness/state.db` (`-wal`, `-shm`) | `0600` | SQLite (WAL mode) storing grants, scheduled jobs, runs, approvals, operational memory, and the recovery journal |
| `~/.cvkeharness/audit.jsonl` | `0600` | Fallback JSONL audit trail when events cannot be delivered to the Linux systemd journal socket (`/run/systemd/journal/socket`), and on non-Linux systems |
| `~/.cvkeharness/recovery/` | `0700` | Private backups, candidates, and quarantined files managed by the recovery engine alongside its database |
