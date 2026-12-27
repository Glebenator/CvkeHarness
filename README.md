# CvkeHarness

CvkeHarness is a single-binary CLI and terminal UI (`cvkeharness`) for developers and operators who want an LLM to inspect and manage a machine under explicit rules. Every tool call is checked against a security policy before it runs.

It runs under your user account. Eligible read commands run in an OS sandbox on Linux and macOS. Changes ask for approval by default, or follow your chosen profile.

## Install and build

Requires Go 1.26.2 or later (no CGo).

```sh
git clone https://github.com/Glebenator/CvkeHarness.git
cd CvkeHarness
go build -o cvkeharness .
./cvkeharness version
```

Move `cvkeharness` onto your `PATH`, such as `/usr/local/bin` or `~/.local/bin`.

## First session

Run `cvkeharness tui` to choose a provider and save a key, or set up `~/.cvkeharness/config.yaml` from the CLI (plaintext keys are rejected; use `env://`, `file://`, `exec://`, or `keychain://`):

```sh
cvkeharness config init
export OPENAI_API_KEY="your-key"
```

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

Providers: `openai` (and compatible gateways), `openrouter`, `anthropic`, `ollama`, `lmstudio`, and `codex`, which uses your ChatGPT plan (Linux and macOS). To sign in, run `cvkeharness tui`, open **Config › Connection** and choose **ChatGPT plan**; it needs the Codex CLI. Check your setup and run a read-only prompt:

```sh
cvkeharness doctor
cvkeharness run "check disk usage and host uptime"
```

## Permissions and profiles

Local reads run without asking. In most profiles, each change shows a card with the exact command and what it affects. Press `a` to approve it once. For riskier changes, such as deletes or anything on a PROD target, you retype the target instead.

- `extra_strict`: local reads only; denies scripts, overwrites, deletes, privilege escalation, packages, containers, cron, and credentials.
- `reasonable` (default): local reads run; changes ask; denies raw devices and credentials.
- `llm_advisor`: same policy as `reasonable`, plus a short note from a second model on each card.
- `less_strict`: wider limits, denies only raw devices, still asks once per change.
- `minimal`: runs allowed changes without asking (for disposable machines; a few high-risk changes still ask).
- `auto`: project work runs in a macOS sandbox without asking. A second model (`models.reviewer`) approves or blocks other actions and asks when unsure. Home wipes, disk erasure, and `~/.cvkeharness` access are always blocked; credentials, scheduled changes, and risky PROD changes still ask a person. Linux and Windows have no project sandbox yet. `auto` is not safe for untrusted code, and the reviewer has not been evaluated on a real model yet.

## Supported platforms

| Capability | Linux | macOS | Windows |
| :--- | :--- | :--- | :--- |
| Read sandbox (Tier A) | Landlock (+ seccomp on `amd64`/`arm64`) | Seatbelt | None (prompts unconfined; refused unattended) |
| Project sandbox (`auto`) | Not yet (approved calls run unconfined) | Seatbelt | Not yet (`shell` unavailable) |
| Secret refs | `env://`, `file://`, `exec://` | `env://`, `file://`, `exec://`, `keychain://` | `env://`, `file://` |
| Tools and daemons | `systemd`, `apt`/`dnf`, Compose, cron, recovery | `launchd`/`launchctl`, `brew`, Compose, cron, recovery (no Btrfs/SSH) | `file_read`, `file_search`, memory, web; no daemon units |

Builds and `go vet` cover `amd64` and `arm64` on Linux, macOS, and Windows.

## Read more

- [SECURITY.md](SECURITY.md): threat model, confinement, taint lock, and known limits
- [Configuration](docs/configuration.md): providers, secret refs, reviewer setup, and state files
- [Security profiles](docs/security-profiles.md): profile matrix, overrides, [`auto`](docs/security-profiles.md#the-auto-profile), and `cvkeharness safety`
- [Approvals](docs/approvals.md): Effect Cards, tiers, and single-use grants
- [Tools](docs/tools.md) and [Terminal UI](docs/tui.md): built-in tools, drafts, and keybindings
- [Scheduled jobs](docs/scheduled-jobs.md), [System cron](docs/system-cron.md), [Memory](docs/memory.md), [Recovery](docs/recovery.md), [LLM advisor](docs/llm-advisor.md)
- [Troubleshooting](docs/troubleshooting.md): `cvkeharness doctor` and common refusals
