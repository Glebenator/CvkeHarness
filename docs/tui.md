# Terminal UI (`cvkeharness tui`)

`cvkeharness tui` opens a full-screen interactive terminal interface with four workspace views: **Chat**, **Approvals**, **Jobs**, and **Config**.
A persistent top status bar shows the active target, sandbox mechanism, taint state, security profile hash, and connection status, even while approval modals are open.
With no config yet (or a config that fails to load), the TUI still opens on **1 Chat** with a clear action to connect a model, while **Approvals**, **Jobs**, and **Config** remain usable.

## Launching the TUI

```sh
cvkeharness tui
cvkeharness tui --workdir /srv/myapp --max-steps 20
```

Flags:
- `--workdir <dir>`: working directory for tools (defaults to current directory; protected paths are refused).
- `--max-steps <n>`: maximum primary model requests per turn (default `24`).
- `--prompt-dump <path>`: append masked model requests and responses (primary and advisor) to a private file outside `--workdir`.

`cvkeharness tui` requires an interactive TTY on both stdin and stdout. Use `cvkeharness run` for pipes or non-interactive runs.

## Persistent top status bar

Every screen keeps a top chrome bar visible:

```text
[web-01 · STAGING] [SANDBOX: SEATBELT] [TAINT: CLEAN] [PROFILE: reasonable · c8a54ba3] ● Working
[1 Chat] · 2 Approvals (1) · 3 Jobs · 4 Config                           claude-sonnet
```

- **Target badge:** host name and environment (`PROD` highlighted in alert style; `(unverified)` if not enrolled in `memory targets`).
- **Sandbox badge:** `[SANDBOX: LANDLOCK]`, `[SANDBOX: SEATBELT]`, or alert `[SANDBOX: UNCONFINED]`.
- **Taint badge:** `[TAINT: CLEAN]` or `[TAINT: TAINTED (N) · <first source>]`.
- **Profile badge:** active profile enforced by the live Authority plus the first 8 hex characters of `policy_hash` (or `[SESSION BLOCKED]` if a session rebuild failed).
- **Connection status:** dot plus state (`○ Not set up`, `● Saved, not checked`, `○ Checking`, `● Key works`, `● Working`, `● Rejected`, `● Not reachable`, or `● Can't connect`; prefixed with `ok:`, `warning:`, or `error:` in plain mode). `Working` drops to `Can't connect` when a chat request is refused with HTTP 401 or 403.

## Views and keybindings

### Global navigation

| Key | Action |
| :--- | :--- |
| `1`–`4` (outside text input) or `Alt+1`–`4` | Jump to **1 Chat**, **2 Approvals**, **3 Jobs**, or **4 Config** |
| `Tab` / `Shift+Tab` | Cycle to next / previous view |
| `c` (on Approvals, Jobs, or Config) | Open **Config › Connection** to connect or edit a model |
| `F1` (or `?` outside text input) | Toggle the keyboard shortcuts overlay |
| `Esc` (in Chat) / `Ctrl+C` (anywhere) | Cancel running turn (second `Ctrl+C` exits). On other tabs `Esc` goes to that tab, for example to close a list on **Config › Connection** |
| `q` (when idle and not typing) | Quit. If a save is in progress, the TUI quits when it finishes |

### 1 Chat

Streamed assistant answers, collapsible tool call cards, inline approval notifications, and multi-line draft input.

| Key / Command | Action |
| :--- | :--- |
| `Enter` | Send message (or open **Config › Connection** when not connected or broken; while Chat can't send, the input takes only `/` commands) |
| `Ctrl+J` / `Alt+Enter` | Insert newline in draft |
| `PgUp` / `PgDn` | Scroll transcript (pauses auto-follow) |
| `End` / `Ctrl+G` | Jump to bottom and resume auto-follow |
| `[` / `]` or `Ctrl+P` / `Ctrl+N` | Select previous / next tool call card |
| `e` / `Ctrl+E` | Expand or collapse selected tool call card (when not connected and input is empty, `e` shows the `config.yaml` edit note) |
| `/connect` | Open **Config › Connection** (works while disconnected or during a turn) |
| `/clear` | Clear the visible transcript (keeps conversation history) |
| `/exit` or `/quit` | Exit the TUI (after a save in progress finishes) |

### 2 Approvals

Aggregates pending approvals from both the active Chat session and scheduled jobs waiting in `state.db`. The tab badge shows the total count.

| Key | Action |
| :--- | :--- |
| `↑`/`↓` or `j`/`k` | Select a pending approval |
| `Enter`, `Space`, or `o` | Open its Effect Card modal (see [approvals.md](approvals.md)) |
| `c` | Open **Config › Connection** |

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
| `c` | All | Open **Config › Connection** |
| `p` | Scheduled jobs | Pause or resume selected job |
| `x` or `Enter` | Scheduled jobs | Queue an immediate `run-now` |
| `Enter` | Blocked work | Open the pending Effect Card modal |
| `i` or `Enter` | Recovery | Inspect operation manifest details |
| `R` | Recovery | Restore/recover operation via an Effect Card modal |

### 4 Config (and Doctor)

Displays the active configuration summary, policy hash, operational memory status, and live `cvkeharness doctor` checks. By default, the TUI doctor resolves `env://` and `file://` secret references and skips `exec://` and `keychain://` helpers until `v` is pressed.

| Key | Action |
| :--- | :--- |
| `c` | Open **Config › Connection** to connect or edit a model |
| `r` | Refresh config and re-run doctor (`env://` and `file://` checked). If `config.yaml` was edited by hand, or Chat isn't connected, Chat reconnects with the file as it is now; during a turn or a pending approval this waits until it ends |
| `v` | Check `exec://` and `keychain://` secret helpers too |
| `p` | Change the active security profile (with confirmation modal) |

> **Profile switching in the TUI:** Changing the profile with `p` clears `security.overrides`, warns how many pinned jobs and running daemons will be affected by the new `policy_hash`, writes `config.yaml`, and immediately rebuilds the live session.

## Connecting a model

Model setup and editing live on **Config › Connection**. Open it from anywhere:

- When no model is connected, press `Enter` with empty input in **1 Chat** to open **Config › Connection** (or press `e` with empty input to see the path to edit `config.yaml` by hand).
- When the saved connection is broken, press `Enter` with empty input in **1 Chat** to open **Config › Connection** and fix it.
- Type `/connect` in **1 Chat** at any time, including while a turn is running.
- Press `c` from **2 Approvals**, **3 Jobs**, or **4 Config**.

The Connection page edits the connection bound to `models.primary`:

1. **Provider:** choose **OpenAI API** (including OpenAI-compatible gateways), **Anthropic API**, **OpenRouter**, or **LM Studio** (local server, no key). Providers whose standard environment variable is already set in the TUI process show `Key found in environment`; LM Studio shows whether it is reachable on port 1234. An existing `provider: codex` connection keeps working and appears read-only with editable model IDs.
2. **API key:** pick **Paste key** (masked input written to an owner-only file under `~/.cvkeharness/keys/` and referenced as `file://`), **Environment variable** (shows whether the variable is visible to the running TUI process), or **File** (absolute path, `~` allowed; checked as soon as it's entered with the same rules used to read the key, so a file that can't be read, such as an empty file or one other users can change, blocks **Save changes**). Plaintext keys are never written to `config.yaml`.
3. **Models:** **Primary model** and **Fast model** open an inline filterable list fetched from the provider; typing any full model ID is always allowed. The Fast row can also pick a model from another existing connection in `config.yaml`.
4. **Save changes:** edits stay in an in-memory draft until **Save changes** (with **Discard changes** available). Saving checks the key against the provider before writing `config.yaml`: a rejected key is not saved, and an unreachable host saves as `Saved, not checked` with **Check again**. Before overwriting an existing `config.yaml`, a backup is written to `config.yaml.bak-YYYYMMDD-HHMMSS` (rewriting `config.yaml` does not preserve comments). If `config.yaml` changed on disk since the page loaded, saving stops and offers **Reload**.

If `config.yaml` parses with validation errors, **Config › Connection** opens prefilled with a banner listing each problem by field label so it can be fixed in place. If the YAML cannot be parsed, the page shows the parse error with **Start fresh** (opens provider selection; saving a new connection keeps a backup of the current file) and **Edit config.yaml**.

## Troubleshooting

- **`cvkeharness tui requires an interactive terminal`:** Run `tui` directly in a terminal emulator or SSH TTY; use `cvkeharness run` for pipes and scripts.
- **Colors look broken or terminal does not support ANSI:** Set `NO_COLOR=1` or `TERM=dumb` to force plain monochrome output.
- **Status bar shows `[SESSION BLOCKED]`:** A session rebuild after editing configuration failed. Switch to **4 Config** and press `r` or `v` to inspect the failing `doctor` check.
- **Daemon warning banner in 3 Jobs:** `The scheduler daemon is not running — start it with cvkeharness daemon run`. Scheduled jobs are stored in `state.db` but only execute while `cvkeharness daemon run` is active.
