# Terminal UI (`cvkeharness tui`)

`cvkeharness tui` opens a full-screen interactive terminal interface with four workspace views: **Chat**, **Approvals**, **Jobs**, and **Config**.
A persistent single-row top status bar shows the active target, sandbox state, security profile, connection status, and any active taint or session block, even while approval modals are open.
With no config yet (or a config that fails to load), the TUI still opens on **1 Chat** with a direct action to connect a model, while **Approvals**, **Jobs**, and **Config** remain usable.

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

## Persistent top chrome and footer

Every screen keeps a single-row top status bar, tab bar with integrated accent underline rail (`━`), and a bottom keycap footer visible:

```text
 web-01 · Staging   ● Sandbox on   Profile Reasonable                   ● Working
  1 Chat   2 Approvals (1)   3 Jobs   4 Config                    ◆ claude-sonnet
──━━━━━━──────────────────────────────────────────────────────────────────────────
```

- **Target:** host name and environment (`Production` highlighted as a danger chip; `environment not set` or `unverified` if not enrolled in `memory targets`).
- **Sandbox:** `● Sandbox on` (Seatbelt or Landlock) or warning `▲ Sandbox off`.
- **Profile:** active profile enforced by the live Authority (or danger chip `Session blocked` if a session rebuild failed).
- **Taint:** shown only when the session has read untrusted content (`▲ Tainted` in color mode, `warning: tainted` in plain mode).
- **Connection status:** right-aligned state (`○ Not set up`, `● Saved, not checked`, `○ Checking`, `● Key works`, `● Working`, `● Rejected`, `● Not reachable`, or `● Can't connect`; prefixed with `ok:`, `warning:`, or `error:` in plain mode). `Working` drops to `Can't connect` when a chat request is refused with HTTP 401 or 403.
- **Responsive fallback:** at narrower widths down to 60 columns, lower-priority status items drop gracefully so target, alerts, and connection state stay readable. In `NO_COLOR=1` or `TERM=dumb` plain mode, segments use `|` separators with ASCII-safe chrome.

## Views and keybindings

All advertised shortcuts work natively on a MacBook keyboard without function keys or `PgUp`/`PgDn`/`Home`/`End`. External-keyboard aliases (`PgUp`, `PgDn`, `Home`, `End`, `F1`, `Alt+1`–`4`) remain supported as silent aliases.

### Global navigation

| Key | Action |
| :--- | :--- |
| `1`–`4` (outside text input) | Jump to **1 Chat**, **2 Approvals**, **3 Jobs**, or **4 Config** |
| `←` / `→` | Navigate through Chat, Approvals, Scheduled, Blocked, Recovery and Config. Editors, pickers and dialogs keep their own arrow controls. |
| `Tab` / `Shift+Tab` | Next or previous main tab, including while typing. `Shift+→` and `Shift+←` also work. |
| `c` (on Approvals, Jobs, or Config) | Open **Config › Connection** to connect or edit a model |
| `?` (outside text input) or `/help` (in Chat) | Toggle the full-body inline Keyboard Shortcuts view (`Esc` or `?` closes) |
| `Esc` (in Chat) / `Ctrl+C` (anywhere) | Cancel running turn (second `Ctrl+C` exits). On other tabs `Esc` goes to that tab, for example to close a list on **Config › Connection** |
| `q` (when idle outside the ready Chat composer and other editors) | Quit. If a save is in progress, the TUI quits when it finishes |

### 1 Chat

The opening screen shows the working directory, change policy and up to five draft prompts at a time. The list scrolls as you move. Choose one with `↑` or `↓` and press `Enter` to load its text, or type a request directly. Review and edit the draft before pressing `Enter` to send. You can also load a draft later from the command palette.

| Draft | What the model will help with |
| :--- | :--- |
| `/project` | Project structure, entry points, build and test instructions |
| `/plan` | Proposed change, dependencies, impact, verification and rollback |
| `/health` | Uptime, CPU, memory, disk and failed services |
| `/docker` | Docker and Compose health, restarts and errors |
| `/disk` | Storage pressure, inodes and large directories |
| `/logs` | Recent service failures and likely causes |
| `/updates` | Pending updates from local metadata and reboot needs |

The drafts ask the model to make no changes. They do not alter the active policy or enforce a separate read-only mode. Tool availability depends on the host and model.

The composer expands to six lines as you type. You can draft a follow-up while a turn runs. It stays in the composer until you send it after the current turn finishes. At 116 columns or wider, the sidebar shows session details, scheduler status when available, tool outcomes, pending approvals and token usage.

| Key / Command | Action |
| :--- | :--- |
| `Enter` | Send message (or open **Config › Connection** when not connected or broken; while Chat can't send, the input accepts only `/` commands) |
| `↑` / `↓` | Recall previous or next visible prompt at the first or last visual line. Down past the newest restores your unfinished draft. Recalled text uses the masked transcript. |
| `←` / `→` | Move the cursor in a nonempty draft |
| `Ctrl+B` | Toggle the wide sidebar with an empty composer or in transcript mode |
| `Shift+Enter` or `Ctrl+J` | Insert newline in draft |
| `/` | Open inline command palette above the composer (`↑`/`↓` choose, `Enter` run, `Esc` dismiss) |
| `Ctrl+U` / `Ctrl+D` | Scroll transcript up / down half a page (pauses auto-follow) |
| `Esc` then `↑`/`↓` or `j`/`k` | Focus transcript to scroll line by line (`g` top, `G` bottom and resume follow, `i` return to typing) |
| `Ctrl+G` | Jump to bottom and resume auto-follow |
| `[` / `]` or `Ctrl+P` / `Ctrl+N` | Select previous / next tool call card |
| `e` / `Ctrl+E` | Use `Ctrl+E` to fold a tool, or press `e` after selecting a tool or entering transcript mode. When disconnected, `e` shows the config file path. |
| `/connect` | Open **Config › Connection** (works while disconnected or during a turn) |
| `/approve` | Under the `auto` profile, review the last action that the reviewer blocked and allow it once. Works between turns. See [approvals.md](approvals.md#allowing-an-action-that-the-reviewer-blocked). |
| `/help` | Open inline Keyboard Shortcuts view |
| `/clear` | Clear the transcript and prompt recall list. The model retains the conversation. |
| `/approvals`, `/jobs`, `/config` | Switch directly to another tab |
| `/exit` or `/quit` | Exit the TUI (after a save in progress finishes) |

#### Activity lines under `auto`

| Line | Meaning |
| :--- | :--- |
| `project sandbox` | The command ran in the project sandbox without asking. |
| `project sandbox with network` | The command ran in the sandbox with network access after approval. |
| `unconfined` | The command ran without a sandbox. |
| `approved by reviewer: <reason>` | The reviewer model approved the action. |
| `blocked by reviewer: <reason>` | The reviewer model blocked the action, and it did not run. |

#### Reading Markdown replies

In colour mode, assistant replies have a vertical bar in the left margin. Chat formats headings, emphasis, strikethrough, lists, tasks, quotes, links, tables and code. Tool events and approval cards have their own controls. Markdown cannot create an approval or run a command.

After the turn finishes, press `Esc` to browse. Press `i` or `Esc` to return to the composer.

| Key | Action in the transcript |
| :--- | :--- |
| `n` / `p` | Select the next or previous section heading, code block, wide table or web link. A pointer marks the selected block. |
| `Enter` or `Space` | Fold or expand the selected code block or section. A section ends at the next heading of equal or higher rank. |
| `←` / `→` | Pan a selected wide table. Use `Tab` or `Shift+Tab` to change tabs while the table has focus. |
| `y` | Copy the selected code or URL to the clipboard on the machine running CvkeHarness. Code retains its indentation without visual line wraps. |
| `o` | Open the selected HTTP or HTTPS URL in the default browser on macOS or Linux. The status line shows the selected destination. |
| `m` | Toggle all replies between rendered Markdown and masked source. |

Chat displays link destinations without fetching them. Images appear as text and HTML stays literal. Both display modes and clipboard actions use the sanitized transcript. Plain mode (`NO_COLOR=1` or `TERM=dumb`) always shows source and leaves Markdown shortcuts disabled.

During streaming, Chat updates Markdown at most every 50 ms at a fixed width, reuses completed blocks where possible and reparses the reply at completion. Code uses the language from its opening fence. Unknown languages and blocks over 32 KiB retain their code layout without syntax highlighting. Replies over 256 KiB, with more than 4,096 line breaks, or with more than 64 pipe characters on a line fall back to wrapped source to bound layout work.

### 2 Approvals

Aggregates pending approvals from both the active Chat session and scheduled jobs waiting in `state.db`. The tab bar shows the live pending count badge. Each entry renders as a 2-line scannable row with padded `High-risk` / `Approve once` chips and right-aligned expiry; at `100` columns or wider, a docked preview panel shows the selected card's target, reversibility, command, and reason before opening the modal.

| Key | Action |
| :--- | :--- |
| `↑`/`↓` or `j`/`k` | Select a pending approval |
| `Enter`, `Space`, or `o` | Open its Effect Card modal (see [approvals.md](approvals.md)) |
| `c` | Open **Config › Connection** |

Inside an Effect Card modal:
- **Tier 1 (`Approve once`):** `a` approves once; `r` or `Esc` rejects.
- **Tier 2 (`High-risk`):** scroll to the end with `↑`/`↓` or `Ctrl+U`/`Ctrl+D`, type the exact salient target name (`Ctrl+W` clears input; pasted confirmation text is refused), and press `Enter` to confirm (`Ctrl+R` rejects).
- **Details:** `Ctrl+E` expands or collapses the effect list; `Ctrl+T` lists every taint source.

### 3 Jobs (Scheduled, Blocked, and Recovery)

Polls `state.db` every 5 seconds, shows a full-width warning banner when the scheduler daemon is stopped, and organizes background work into three sub-tabs with an integrated underline rail:

1. **Scheduled:** job list plus a surface detail panel showing prompt, pinned policy hash, pinned tools, probe command, last probe status, and a continuous UTC-hour circuit breaker meter.
2. **Blocked:** scheduled runs waiting for operator approval (`Enter` opens the Effect Card modal).
3. **Recovery:** recorded recovery operations (`committed`, `ready`, `outcome_unknown`, etc.) with a surface preview panel and a full-body inline manifest inspect view.

| Key | Section | Action |
| :--- | :--- | :--- |
| `←`/`→`, `h`/`l`, or `s` | All | Move between Scheduled, Blocked, and Recovery. Arrows continue to the adjacent main tab at either end. `h`, `l` and `s` wrap within Jobs. |
| `↑`/`↓` or `j`/`k` | All | Move selection |
| `r` | All | Refresh immediately |
| `c` | All | Open **Config › Connection** |
| `p` | Scheduled | Pause or resume selected job |
| `x` or `Enter` | Scheduled | Queue an immediate `run-now` (with confirmation modal) |
| `Enter` | Blocked | Open the pending Effect Card modal |
| `i` or `Enter` | Recovery | Open full-body inline operation manifest inspect view (`Esc` returns) |
| `R` | Recovery | Restore/recover operation via an Effect Card modal |

### 4 Config (and Doctor)

Displays a titled hairline **Settings** section (`Primary model`, `Fast model`, `Reviewer model`, `Connection`, `Security profile`, `Sandbox`, `Memory`) with inline `c Edit` / `p Change` hints, followed by live `cvkeharness doctor` diagnostics. Doctor lists problems and warnings first and collapses passing checks into a single `▸ ✓ N checks passed (d to show all)` row. By default, doctor resolves `env://` and `file://` secret references and skips `exec://` and `keychain://` helpers until `v` is pressed.

| Key | Action |
| :--- | :--- |
| `c` | Open **Config › Connection** to connect or edit a model |
| `p` | Open the inline security profile picker under **Security profile** (`↑`/`↓` choose, `Enter` opens the confirmation modal, `Esc` or `p` closes) |
| `r` | Refresh config and re-run doctor (`env://` and `file://` checked). If `config.yaml` was edited by hand, or Chat isn't connected, Chat reconnects with the file as it is now; during a turn or a pending approval this waits until it ends |
| `v` | Check `exec://` and `keychain://` secret helpers too |
| `d` | Show or hide passing doctor checks |
| `↑` / `↓`, then `Enter` | Select Connection, Security profile or Doctor. Enter opens the selected editor or toggles passing checks. Continue down to scroll longer reports. |
| `Ctrl+U` / `Ctrl+D` | Scroll Config and Doctor by half a page |

> **Profile switching in the TUI:** Changing the profile with `p` opens an inline picker, then asks for confirmation before clearing `security.overrides`, warning how many pinned jobs and running daemons are affected by the new `policy_hash`, writing `config.yaml` with a timestamped backup, and rebuilding the live session.

## Connecting a model

Model setup and editing live on **Config › Connection**. Open it from anywhere:

- When no model is connected, press `Enter` with empty input in **1 Chat** to open **Config › Connection** (or press `e` with empty input to see the path to edit `config.yaml` by hand).
- When the saved connection is broken, press `Enter` with empty input in **1 Chat** to open **Config › Connection** and fix it.
- Type `/connect` in **1 Chat** at any time, including while a turn is running.
- Press `c` from **2 Approvals**, **3 Jobs**, or **4 Config**.

The Connection page edits the connection bound to `models.primary`. Use `←` and `→` inside a URL, model filter, variable name or key file path to fix a typo. `Ctrl+A` and `Ctrl+E` jump to either end. The masked key field supports backspace and `Ctrl+U` to clear.

1. **Provider:** choose **ChatGPT plan** (see [below](#using-a-chatgpt-plan)), **OpenAI API** (including OpenAI-compatible gateways), **Anthropic API**, **OpenRouter**, **LM Studio** or **Ollama** (local servers, no key). [Local Ollama setup](configuration.md#local-ollama) uses a tool-capable model on port 11434 by default. Providers whose standard environment variable is already set in the TUI process show `Key found in environment`; LM Studio shows whether it is reachable on port 1234.
2. **API key:** pick **Paste key** (masked input written to an owner-only file under `~/.cvkeharness/keys/` and referenced as `file://`), **Environment variable** (shows whether the variable is visible to the running TUI process), or **File** (absolute path, `~` allowed; checked as soon as it's entered with the same rules used to read the key, so a file that can't be read, such as an empty file or one other users can change, blocks **Save changes**). Plaintext keys are never written to `config.yaml`.
3. **Models:** **Primary model** and **Fast model** open an inline filterable list fetched from the provider; type to filter it. `Enter` takes the highlighted row, which is the first match, or the model whose ID you typed in full. To use an ID that the list lacks, type it and choose the last row, `Use "…" as typed`. If nothing matches or the provider has no list, `Enter` uses the text as typed. The Fast row can also pick a model from another existing connection in `config.yaml`. **Reviewer model** works the same way. The `auto` profile uses it, and it shows `Uses Fast` until you set it. A different model family from Primary works best.
4. **Save changes:** edits stay in an in-memory draft until **Save changes** (with **Discard changes** available). Saving checks the key against the provider before writing `config.yaml`: a rejected key is not saved, and an unreachable host saves as `Saved, not checked` with **Check again**. Before overwriting an existing `config.yaml`, a backup is written to `config.yaml.bak-YYYYMMDD-HHMMSS` (rewriting `config.yaml` does not preserve comments). If `config.yaml` changed on disk since the page loaded, saving stops and offers **Reload**.

### Using a ChatGPT plan

**ChatGPT plan** uses the ChatGPT login of the Codex CLI, so it needs no API key. In `config.yaml` it is `provider: codex`. It isn't offered on Windows, where the login can't be read safely.

1. Install the Codex CLI if it isn't on your `PATH`.
2. Choose **ChatGPT plan** under **Provider**. The **Sign-in** row shows the state of the login and the next step.
3. Press `Enter` on **Sign-in**. CvkeHarness hands the terminal to `codex login` and checks the login again when it ends. Over SSH it uses `codex login --device-auth` if the installed version offers it. If you cancel, the page says so and keeps your changes.
4. Choose a model and save.

| Sign-in | What to do |
| :--- | :--- |
| `Signed in` | Nothing. `Enter` asks before it signs in again. |
| `Signed in, expires in …` | Run `codex` once to renew the login, or sign in again. |
| `Not signed in`, `Expired` | Press `Enter` to sign in. |
| `API-key mode` | Press `Enter` to sign in with ChatGPT. This replaces the API key that the Codex CLI uses. |
| `Can't read the login` | Follow the text under the row. |

- The model list comes from `models_cache.json`, which the Codex CLI keeps next to its login. It is marked as cached and can be out of date. You can type any model ID. Without a usable list, type the full ID.
- **Save changes** needs a working sign-in when you choose or change a ChatGPT model for Primary, Fast or Reviewer, and otherwise saves nothing. Other changes save without it. A save doesn't contact ChatGPT, so with a ChatGPT primary model the page shows `Saved, not checked` until your first message.
- Sign-in waits while a turn is running or an approval is pending. If you leave the page or start another action before `codex login` opens, it doesn't open.
- CvkeHarness doesn't start a `codex` that is inside the project folder.

If `config.yaml` parses with validation errors, **Config › Connection** opens prefilled with a banner listing each problem by field label so it can be fixed in place. If the YAML cannot be parsed, the page shows the parse error with **Start fresh** (opens provider selection; saving a new connection keeps a backup of the current file) and **Edit config.yaml**.

## Troubleshooting

- **`cvkeharness tui requires an interactive terminal`:** Run `tui` directly in a terminal emulator or SSH TTY; use `cvkeharness run` for pipes and scripts.
- **Colors look broken or terminal does not support ANSI:** Set `NO_COLOR=1` or `TERM=dumb` to force plain monochrome output.
- **Status bar shows `Session blocked`:** A session rebuild after editing configuration failed. Switch to **4 Config** and press `r` or `v` to inspect the failing `doctor` check.
- **Daemon warning banner in 3 Jobs:** `Scheduler daemon is not running. Start with: cvkeharness daemon run`. Scheduled jobs are stored in `state.db` but only execute while `cvkeharness daemon run` is active.
