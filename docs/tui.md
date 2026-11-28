# Terminal UI (`cvkeharness tui`)

`cvkeharness tui` opens a full-screen interactive terminal interface with four workspace views: **Chat**, **Approvals**, **Jobs**, and **Config**.
A persistent top status bar always shows your active target, sandbox mechanism, taint state, and security profile hash, even while approval modals are open.
If `~/.cvkeharness/config.yaml` is missing or incomplete, the TUI automatically opens the 5-step onboarding wizard.

## Launching the TUI

```sh
cvkeharness tui
cvkeharness tui --workdir /srv/myapp --max-steps 20
```

Flags:
- `--workdir <dir>`: working directory for tools (defaults to current directory; protected paths are refused).
- `--max-steps <n>`: maximum primary model requests per turn (default `12`).
- `--prompt-dump <path>`: append masked model requests and responses (primary and advisor) to a private file outside `--workdir`.

`cvkeharness tui` requires an interactive TTY on both stdin and stdout. Use `cvkeharness run` for pipes or non-interactive runs.

## Persistent top status bar

Every screen keeps a top chrome bar visible:

```text
[web-01 · STAGING] [SANDBOX: SEATBELT] [TAINT: CLEAN] [PROFILE: reasonable · c8a54ba3]
[1 Chat] · 2 Approvals (1) · 3 Jobs · 4 Config                           claude-sonnet
```

- **Target badge:** host name and environment (`PROD` highlighted in alert style; `(unverified)` if not enrolled in `memory targets`).
- **Sandbox badge:** `[SANDBOX: LANDLOCK]`, `[SANDBOX: SEATBELT]`, or alert `[SANDBOX: UNCONFINED]`.
- **Taint badge:** `[TAINT: CLEAN]` or `[TAINT: TAINTED (N) · <first source>]`.
- **Profile badge:** active profile enforced by the live Authority plus the first 8 hex characters of `policy_hash` (or `[SESSION BLOCKED]` if a session rebuild failed).

## Views and keybindings

### Global navigation

| Key | Action |
| :--- | :--- |
| `1`–`4` (outside text input) or `Alt+1`–`4` | Jump to **1 Chat**, **2 Approvals**, **3 Jobs**, or **4 Config** |
| `Tab` / `Shift+Tab` | Cycle to next / previous view |
| `F1` (or `?` outside a draft) | Toggle the keyboard shortcuts overlay |
| `Esc` / `Ctrl+C` | Cancel running turn (second `Ctrl+C` exits) |
| `q` (when idle and not typing) | Quit |

### 1 Chat

Streamed assistant answers, collapsible tool call cards, inline approval notifications, and multi-line draft input.

| Key / Command | Action |
| :--- | :--- |
| `Enter` | Send message |
| `Ctrl+J` / `Alt+Enter` | Insert newline in draft |
| `PgUp` / `PgDn` | Scroll transcript (pauses auto-follow) |
| `End` / `Ctrl+G` | Jump to bottom and resume auto-follow |
| `[` / `]` or `Ctrl+P` / `Ctrl+N` | Select previous / next tool call card |
| `e` / `Ctrl+E` | Expand or collapse selected tool call card |
| `/clear` | Clear the visible transcript (keeps conversation history) |
| `/exit` or `/quit` | Exit the TUI |

### 2 Approvals

Aggregates pending approvals from both the active Chat session and scheduled jobs waiting in `state.db`. The tab badge shows the total count.

| Key | Action |
| :--- | :--- |
| `↑`/`↓` or `j`/`k` | Select a pending approval |
| `Enter`, `Space`, or `o` | Open its Effect Card modal (see [approvals.md](approvals.md)) |

In an Effect Card, `Ctrl+E` expands the effect list and `Ctrl+T` lists every taint source (the card shows the first three, then `+N more`).

### 3 Jobs (Scheduled jobs, Blocked work, and Recovery)

Polls `state.db` every 5 seconds and organizes background work into three sections:

1. **Scheduled jobs:** status, next UTC slot, pinned policy hash, pinned tools, probe status, and UTC-hour circuit breaker usage.
2. **Blocked work:** scheduled runs waiting for operator approval (`Enter` opens the Effect Card modal).
3. **Recovery:** recorded recovery operations (`committed`, `ready`, `outcome_unknown`, etc.).

| Key | Section | Action |
| :--- | :--- | :--- |
| `←`/`→` or `s` | All | Switch between Scheduled jobs, Blocked work, and Recovery |
| `↑`/`↓` or `j`/`k` | All | Move selection |
| `r` | All | Refresh immediately |
| `p` | Scheduled jobs | Pause or resume selected job |
| `x` or `Enter` | Scheduled jobs | Queue an immediate `run-now` |
| `Enter` | Blocked work | Open the pending Effect Card modal |
| `i` or `Enter` | Recovery | Inspect operation manifest details |
| `R` | Recovery | Restore/recover operation via an Effect Card modal |

### 4 Config (and Doctor)

Displays the active configuration summary, policy hash, and live `cvkeharness doctor` checks.

| Key | Action |
| :--- | :--- |
| `r` | Refresh config and re-run `doctor --no-resolve` |
| `v` | Verify configured secret references (runs `exec://` and `keychain://` helpers) |
| `p` | Change the active security profile (with confirmation modal) |
| `w` | Open the 5-step setup wizard |

> **Profile switching in the TUI:** Changing the profile with `p` clears `security.overrides`, warns how many pinned jobs and running daemons will be affected by the new `policy_hash`, writes `config.yaml`, and immediately rebuilds the live session.

## Onboarding wizard

When `config.yaml` is missing, unreadable, or lacks `models.primary`, `cvkeharness tui` opens the 5-step setup wizard automatically (you can also launch it anytime with `w` in **4 Config**):

1. **Provider:** choose `openai`, `anthropic`, `openrouter`, `lmstudio`, or ChatGPT subscription (`codex`, which uses the Codex CLI login and replaces the key step with a sign-in status) (plus optional `base_url`, not for `codex`). `↑`/`↓` move the focus; `Space` selects the focused provider, and `Enter` selects it and continues. Moving down to the Base URL field keeps the selected provider, so an OpenAI-compatible gateway stays `openai`.
2. **Secret reference:** configure `env://`, `file://`, `exec://`, or `keychain://` (plaintext keys are rejected).
3. **Models:** set `models.primary` and optional `models.fast`.
4. **Security profile:** pick from the 5 profiles (`reasonable` default).
5. **Review & Save:** preview masked YAML, save `~/.cvkeharness/config.yaml` (`0600`), and run `doctor`. If an existing `config.yaml` is present, it is backed up first to `config.yaml.bak-YYYYMMDD-HHMMSS`.

## Troubleshooting

- **`cvkeharness tui requires an interactive terminal`:** Run `tui` directly in a terminal emulator or SSH TTY; use `cvkeharness run` for pipes and scripts.
- **Colors look broken or terminal does not support ANSI:** Set `NO_COLOR=1` or `TERM=dumb` to force plain monochrome output.
- **Status bar shows `[SESSION BLOCKED]`:** A session rebuild after editing configuration failed. Switch to **4 Config** and press `r` or `v` to inspect the failing `doctor` check.
- **Daemon warning banner in 3 Jobs:** `The scheduler daemon is not running — start it with cvkeharness daemon run`. Scheduled jobs are stored in `state.db` but only execute while `cvkeharness daemon run` is active.
