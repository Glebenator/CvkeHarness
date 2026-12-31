# TUI setup and ChatGPT sign-in redesign

Date: 2 Dec 2026 · Branch: `harness-v2` · Mockups: [2026-12-02-tui-setup-mockups.html](2026-12-02-tui-setup-mockups.html) (open in a browser; frames A–I are referenced below) · Revision 2, after reviews by GPT 6.2 Sol and Gemini 4 Neon

## Why

The operator could not get past setup. Driving `cvkeharness tui` on a clean home showed a chain of dead ends:

- Setup is a 5-step wizard that replaces the Chat tab, so nothing else can be explored until it succeeds.
- It saves configs that cannot work. Step 2 accepts `env://ANTHROPIC_API_KEY (not currently set)`, and a variable exported later is never visible to the running process.
- Chat then reports `build provider for connection "anthropic": api_key: REDACTED`, because the secret masker removes everything after `api_key:`, including the reason.
- The Config tab's doctor reports "0 problems" at the same moment, because it runs without resolving secrets.
- Relaunching offers only "back up & create new", and the wizard starts blank. Changing one value means redoing all five steps.
- Text is cut off at 100 columns exactly where it matters: profile descriptions, errors and the ChatGPT option.
- The first chat opens with an alarming "operational memory is disabled…" notice.

The ChatGPT subscription connection (`provider: codex`) reads the Codex CLI's `auth.json` and calls the undocumented `chatgpt.com/backend-api/codex` endpoint. OpenAI now offers an official **Sign in with ChatGPT** for open-source and local apps. It is self-serve, uses the public Responses API, and lists the account's models. The operator wants to use it instead.

The operator also wants the TUI to follow their design system, "My Design Language" (claude.ai artifact `RoYmAertfg6KgnQgcCw17L`). It covers voice, colour tokens, status display, inline feedback, designed states and avoiding modals except for confirmations.

## Goals

1. The TUI always opens. With no working connection, or a config that fails to load, every tab still works and Chat shows one clear action (frame A).
2. Connection setup is one editable page, prefilled from `config.yaml`, reachable from anywhere (frames B, D, E).
3. Nothing is saved that is known not to work without saying so. Every key or sign-in is checked in place, with three outcomes: works, rejected, or saved but not checked.
4. Every error says what failed, why, and what to do. The real reason is never hidden by masking, and secret values are never shown.
5. ChatGPT plans connect through the official Sign in with ChatGPT flow, including over SSH (frames B, C, D, F).
6. The status bar, copy and colours follow the design language (frame I), and the UI works at 80×24 and with no colour (frames G, H).

## Non-goals

- Redesigning the approval card, the Jobs tab or the transcript, beyond copy and colour consistency.
- Managing many connections in the UI. Config can still hold several. The page edits the connection bound to `models.primary`; the Fast row can pick a model from that connection or from any other existing connection (see Part 1).
- Editing the security profile on the Connection page. It stays in Config with its existing confirmation.
- Migrating v1 or the old `codex` connection. v2 has no backward compatibility; old `provider: codex` configs are repaired on the Connection page (see "Broken configs").
- A device-code sign-in. OpenAI does not offer one to third-party apps.
- `cvkeharness login chatgpt` / `logout chatgpt`. Deferred; sign-in over SSH covers remote hosts, and the auth package is built so a CLI wrapper is easy later.
- Writing to macOS Keychain. Existing `keychain://` references keep working read-only.

## Anti-goals (failure even if it technically works)

- Any path that leaves the operator stuck: a screen whose only exits are quitting or starting over. This includes a config that fails to load.
- Showing a secret, token or pasted key, or any part of one, in the UI, logs, audit trail, errors, process arguments or transcript.
- Letting the agent's own tools read the stored ChatGPT tokens or pasted keys.
- Counts or statuses that disagree between Setup, Config and the status bar.
- Swapping the active connection or revoking tokens while a turn or approval is in progress.

## Constraints

- **Terminal:** Bubble Tea and Lipgloss. Must work at 80×24 and in plain mode (`NO_COLOR`, `TERM=dumb`). Must not truncate at a fixed 100 columns.
- **Security posture:** plaintext keys are never written to `config.yaml`. `~/.cvkeharness` is already a protected path (`internal/protected/protected.go`), so agent tools cannot read it. Secrets are never passed as command-line arguments (`internal/doctor/doctor.go:391` already warns about this).
- **Sign in with ChatGPT rules,** from OpenAI's docs (`developers.openai.com/siwc/token-sharing-open-source`, the cookbook, and `llms-full.txt`):
  - **Who can use it:** Plus and Pro plans only. The feature is labelled preview. Open-source and local apps are self-serve.
  - **Registration:** dynamic. The first authorize request uses `client_id=dynamic_agent_client` plus `agent_name_hint`, and the callback returns the issued `client_id` (`oaiapp_…`), which must be saved. A per-installation `ext_agent_host_id` is generated once and reused.
  - **Authorize request:** PKCE S256, a random `state` and a random `nonce`. Scopes are `openid profile email offline_access resource.invoke chatgpt.tokens.use.direct`, with `resource=https://api.openai.com/v1`.
  - **Redirect:** a loopback redirect on `127.0.0.1` only, never `localhost`. Any port is allowed, but the redirect URI must match exactly between the authorize and token requests.
  - **Endpoints:** authorize at `https://auth.openai.com/api/accounts/authorize`, token at `https://auth.openai.com/api/accounts/oauth/token`, keys at `https://auth.openai.com/.well-known/jwks.json`; the revocation endpoint comes from `/.well-known/openid-configuration`.
  - **ID token:** verify the signature against the JWKS, and `iss`, `aud`, `exp` and `nonce`, before storing anything. On later sign-ins, check that the identity and granted scopes match.
  - **Tokens:** access tokens last 1 hour. Refresh tokens last 30 days and rotate on every refresh, so access token, expiry, scopes and refresh token are replaced together.
  - **Requests:** `POST https://api.openai.com/v1/responses` with a bearer token, and `stream: true` and `store: false` are required. `temperature`, `top_p`, `max_output_tokens`, `metadata`, `user`, `previous_response_id`, `prompt` and system-role input items are rejected; use `instructions`. Function tools are supported in the format the SIWC docs give.
  - **Models:** `GET /v1/models`, keeping entries with `visibility == "list"`.
  - **Errors:** `subscription_sharing_usage_limit_exceeded` (429): pause, never retry, link to `https://chatgpt.com/settings/usage`, never guess a reset time. `…_usage_unavailable` (503): retry with backoff. `…_user_not_eligible` (403): explain, don't loop OAuth. `…_invalid_user` (401). `…_route_not_supported` / `…_unsupported_capability`. Refresh errors `invalid_grant`, `refresh_token_expired` and `refresh_token_reused` mean sign in again.
  - **UX guidance:** the button says "Continue with ChatGPT". A confirmation after the first sign-in that the ChatGPT plan will be used. A "Using ChatGPT plan" indicator near the composer, with "Manage usage" linking to the ChatGPT usage settings. "Manage usage" becomes the primary action when the limit is reached. Links that are shown or copied never carry `id_token_hint`.
  - **Not yet verified:** some details came from page summaries rather than exact text: the refresh request parameters, the revocation request, whether `include: ["reasoning.encrypted_content"]` is accepted, and the per-app weekly cap. **Verify these against `github.com/openai/sign-in-with-chatgpt-devkit` before implementing Part 2.**

## Approaches considered

**Setup shape**

1. *Keep the wizard, fix its bugs.* Least work, but it keeps the gate and the redo-everything problem. Rejected.
2. *A connect dialog over any screen,* as Crush and OpenCode do. Familiar, but the design language says to avoid modals except for confirmations, and a dialog is cramped at 80×24.
3. **Chosen: a full page, Config › Connection, reachable from every tab.** It follows the design language's "edit in place, context stays visible", works at 80×24, and doubles as the editing screen later.

**ChatGPT plan**

1. *Keep reading the Codex CLI login.* No new auth code, but it depends on another tool's private file format and an undocumented endpoint. Rejected by the operator.
2. **Chosen: the official Sign in with ChatGPT, as a new `chatgpt` provider** that replaces `codex`.

**Pasted keys**

1. *macOS Keychain, file elsewhere.* Writing with `/usr/bin/security add-generic-password -w <key>` puts the key in process arguments, and Keychain can prompt for unlock over SSH. Rejected.
2. **Chosen: a private file under `~/.cvkeharness/keys/` on every OS,** through the shared owner-only file helper. One code path; protected from agent tools.

## Design

### Part 1: never stuck (setup page, honest errors)

**Startup.** `cmd/tui.go` no longer swaps the onboarding view into the Chat slot. Chat always mounts. With no usable connection, Chat shows a designed empty state (frame A): an apricot brand shape, "Not connected", one sentence, the primary action "Connect a model", and a tertiary "Edit config.yaml instead". The input is disabled with a reason, and the footer shows the Connect key. The Jobs tab opens the state store even without a session (it already can; the header must say why something is missing, not "state store unavailable"). A state database from another install no longer exits the TUI: Chat and Jobs show the cause and the action, and state operations stay blocked.

**Getting to the page.** Enter from Chat's empty state, `c` on Approvals, Jobs and Config, and `/connect` typed in Chat all open Config › Connection, including while the composer is disabled and during a turn. The `w` key and the `OnboardingView` wizard are removed.

**The Connection page.** One page, prefilled from the current config.
- With no connection yet, it lists providers as rows with full descriptions (frame B). A provider whose standard key variable (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `OPENROUTER_API_KEY`) is set in this process gets a "Key found in environment" note, and its key row preselects that variable. The primary button follows the selected row: "Continue with ChatGPT" (Part 2), or "Continue" for the API-key providers.
- With a connection, it shows editable rows: Provider, then Account or API key, Base URL (only for OpenAI-compatible and LM Studio), Primary model, Fast model, and read-only rows for Security profile ("Change in Config") and Sandbox (frame D).
- Each row checks itself and shows its result in place, as a status dot plus words.
- Edits are a draft held in memory. Switching tabs keeps the draft; the page shows "Unsaved changes" and offers "Discard changes". Nothing on disk or in the session changes until "Save changes".
- **"Save changes" is the one commit point.** It checks the key (below), then writes the config, then rebuilds the session through the existing `OnConfigReady` path. A rejected key saves nothing. While a turn is running or an approval is open, the button says why it waits (`Shell.busyReason()`), and the draft is kept.
- The result appears next to the button ("✓ Saved. Chat is ready." with "1 Go to chat"), and the backup path appears there as a quiet note, never as a warning in Chat.

**Connection status.** One function computes the connection's status, and Setup, Config, the status bar and Chat all render it: "Not set up", "Saved, not checked", "Key works", "Rejected", "Not reachable", "Limit reached" (Part 2). A successful chat request upgrades "Key works" to "Working".

**ChatGPT in Part 1.** Part 1 does not offer ChatGPT for new connections. An existing `codex` connection keeps working and shows as a read-only provider row ("ChatGPT via Codex CLI login · replaced by Sign in with ChatGPT soon"); its models stay editable by typing. No new Codex UI is built.

**API keys (frame E).** Three ways to supply a key:
- **Paste key.** Fully masked input; no characters are ever shown. Written to `~/.cvkeharness/keys/<connection-id>` through the shared owner-only file helper (mode 0600 on Unix, an owner-only ACL on Windows), and referenced as `file://`. `file://` references to these files are accepted on Windows.
- **Environment variable.** Shows "Not set in this process" when this process can't see it, with the explanation.
- **File.** `~` is expanded, and the path is checked for existence and owner-only permissions at entry.

**Checking a key.** Each provider uses an endpoint that requires the key and costs no usage:
- OpenAI and Anthropic: their `/v1/models`.
- OpenRouter: `GET /api/v1/key` (its model list is public, so it can't check a key).
- OpenAI-compatible: `{base_url}/models`; a 404 means "saved, not checked".
- LM Studio: `/v1/models`, no key.

Results:
- **Works:** "✓ Key works · N models available".
- **Rejected:** "✗ <provider> rejected the key (<status> <short reason>). Not saved." with "Paste again".
- **Unreachable:** "▲ Saved, not checked. Couldn't reach <host> (<reason>)." with "Check again".

**Saving.** "Save changes" loads the current config, changes the edited fields, takes a timestamped backup (the helper moves out of `onboarding.go:523` into a shared function, also used by the profile switcher), and writes with `Config.SaveToDir`. If the file changed on disk since the page loaded, saving stops and says so, with "Reload". If writing fails, the old file and the running connection stay. Comments and key order in `config.yaml` are not preserved; the line under the button says so the first time ("Rewrites config.yaml; comments aren't kept. Backup: …").

**Broken configs.** When `config.yaml` doesn't load:
- **The YAML parses but fails validation** (for example a leftover `provider: codex`): a new lenient loader returns the parsed config and the list of problems. The Connection page opens prefilled from it, with a danger banner naming each problem by field label. Saving replaces the broken connection, and the normal validation must pass before writing.
- **The YAML doesn't parse:** the page shows the parse error with its line, "Edit config.yaml" and "Start fresh", which backs up the file and opens provider selection.
- In both cases the other tabs keep working.

**Split connections.** The Provider and key rows always belong to the Primary connection. The Fast row lists models from the Primary connection first. Below them it lists other connections already in `config.yaml`, for example "LM Studio · local-model", so a hand-made mix such as ChatGPT primary with LM Studio fast is shown and kept. Changing the Primary provider never removes other connections, and the old connection's entry and stored key stay until removed by hand. If one of them fails, the message names which connection.

**Models.** The Primary and Fast rows open an inline, filterable list (frame D). Lists from OpenAI and OpenRouter are filtered to chat models. Typing an ID that isn't listed is always allowed, and a provider without a model list falls back to typing. Loading and failure states each get their own line. For LM Studio the list comes live, and the provider row shows "Running on port 1234" or "Not reachable at localhost:1234".

**Honest errors.**
- Secret-resolution and provider-build errors must reach the UI with their reason intact. Today `secrets.Mask` turns `api_key: env://X failed to resolve: …` into `api_key: REDACTED`. Fix it in two places:
  - At the source: errors about a secret reference name the reference and the reason, and contain no secret values.
  - At the matcher: `maskAssignments` (`internal/secrets/assignments.go`) leaves a value alone when it is a secret reference (`env://`, `file://`, `keychain://`, `exec://`). Literal values are still masked.
- Chat with a broken saved connection shows a danger banner with the cause and a "Fix connection" action, keeps history visible, and disables the input with a reason.
- The Config tab's doctor resolves `env://` and `file://` references by default, since they need no helpers, so its count matches reality. `exec://` and `keychain://` references still wait for `v`, and their row says "Not checked; press v to check" instead of counting as OK.
- The "operational memory is disabled…" first-chat notice is removed from Chat. It becomes an info row in Config ("Memory: off · Enroll a target to turn it on").

**Copy.** Sentence case. No "your". No exclamation marks; the warning marker is `▲` plus a word. Buttons are verb + object. Errors follow the pattern what failed + why + action. No internal names such as `connections.p.base_url` in user-facing errors; map them to the field label. Gemini 4 Neon writes the copy for the new and changed screens against these rules.

### Part 2: Sign in with ChatGPT

**Config.** Provider `chatgpt` replaces `codex`. A `chatgpt` connection has no `api_key` and no `base_url`. Config stores only non-secret identity: the issued `client_id` and the account `sub`, so the right stored sign-in can be found. Validation rejects `provider: codex` with "The codex connection was replaced by Sign in with ChatGPT. Reconnect in Config › Connection.", which the Broken configs path turns into a prefilled repair.

**Credential store.**
- **File and access:** `~/.cvkeharness/chatgpt/<client_id>.json`, through the shared owner-only file helper. The helper moves out of `authority/private_unix.go` and `private_windows.go`, and the Windows side gains read-write and truncate. The directory is protected, so agent tools cannot read it.
- **Contents:** the access, refresh and ID tokens, expiry, granted scopes, and a `plan_confirmed` flag. The host ID sits in `~/.cvkeharness/host-id`, generated once.
- **Locking:** the TUI and the scheduler daemon share one rotating refresh token. Every reread, refresh, write and sign-out holds an exclusive OS lock on a separate `<client_id>.lock` (flock on Unix, LockFileEx on Windows). Writes go to a temp file followed by a rename.
- **Masking:** every token loaded is registered with `secrets.RegisterLiteral`.

**Sign-in flow (frame C).**
1. Listen on `127.0.0.1:0` before opening the browser, and use the port it got in the redirect URI.
2. Build the authorize URL as listed under Constraints, and open the system browser. When `SSH_CONNECTION` or `SSH_TTY` is set, don't try to open a browser. Lead instead with "Signing in over SSH", the line `ssh -L <port>:127.0.0.1:<port> <host>` with the real port, and the full link.
3. Show "Waiting for sign-in in the browser…" with a spinner. Offer `o` to open the browser again and `y` to copy the link (OSC 52, falling back to showing the full link). Esc cancels and closes the listener; there is a 10-minute timeout.
4. On callback, check `state`, exchange the code, verify the ID token, save the issued `client_id`, store the tokens, then fetch `/v1/models`.
5. Outcomes appear in place of the spinner:
   - signed in as `<email> · <plan>`
   - sign-in didn't finish, with "Try again"
   - signed in, but the plan isn't eligible, with "Use an API key"
   - the identity doesn't match the saved one, with "Use this account"
6. **The first time a plan is used,** a confirmation follows sign-in (frame D note). It says "Use the ChatGPT plan for chats in CvkeHarness?" and explains that usage counts against the plan, with "Use ChatGPT plan" or "Cancel". It sets `plan_confirmed`. This is the one new modal; the design language allows modals for confirmations, and OpenAI's guidelines ask for it.

**Provider.** A new `provider/chatgpt.go` speaks the public Responses API. Reuse the Responses streaming from `provider/codex.go` where the formats match, then delete `codex.go`, `config/codex.go`, `internal/doctor/codex.go` and their tests. Fixes carried in:
- **Request shape:** system messages go into `instructions`. `MaxTokens` and `Temperature` are not sent. `store: false` and `stream: true` are set. Tools use the SIWC declaration format.
- **Completion:** only `response.completed` counts as success. `response.incomplete` is an error with its reason (today `provider/codex.go:398` accepts it).
- **Error codes:** `provider.APIError` gains a `Code` field (today `provider/http.go` drops `error.code`). The `subscription_sharing_*` codes and refresh errors map to typed errors, which the TUI renders as in frames C and F.
- **Retries:** `internal/httputil` stops retrying a 429 that carries `subscription_sharing_usage_limit_exceeded` (today it retries every 429 three times).
- **Refresh:** when the access token has under 5 minutes left, or once on a 401, under the lock.
- **Budgeted jobs:** because the output cap can't be sent, the scheduler refuses to run a job with a token budget on a `chatgpt` connection. The job gets a clear error, and Jobs shows it.

**Plan UX (frame F).**
- "Using ChatGPT plan · /usage Manage usage" sits under the Chat input whenever the active connection is `chatgpt`.
- When the limit is reached, Chat shows a warning banner with "Manage usage" as the primary action. The unsent message is kept, and the input says it's paused.
- `/usage`, and `u` on the Connection page, open `https://chatgpt.com/settings/usage`.
- `s` signs out after a confirmation that names what stops: it revokes the refresh token and deletes the stored tokens, which also stops scheduled jobs on this connection. It keeps the `client_id` and host ID. It waits while a turn is running.

**Doctor.** It replaces the codex login check with a check that the ChatGPT sign-in exists, is refreshable, and when it expires. The doctor never refreshes on its own unless asked, so it cannot race the daemon. `config init`'s template and the README point to Config › Connection instead of `codex login`.

### Part 3: status bar, theme, and copy pass

- **Status bar (frame I).** One format at every width; segments drop in a fixed order as space runs out (environment label first).
  - Host, then environment, then "● Sandbox on" or "● Sandbox off · reads ask first", then "Profile Reasonable", then connection status on the right.
  - Taint appears only when tainted, as a warning chip.
  - Model and "ChatGPT plan" go on the tab row.
- **Theme.** Replace the Primer colours in `internal/tui/styles.go` with the design tokens:
  - `ink` / `ink-muted` for text.
  - `accent` / `accent-subtle` for selection and tabs.
  - `success` / `warning` / `danger` and their subtle backgrounds.
  - `surface-sunken` for the status bar.
  - `brand-apricot` only for the empty-state shape.
  - Text pairs must reach 4.5:1 contrast. The light active tab (accent on accent-subtle, 4.49:1) uses `ink` text with an accent underline instead.
  - Use the terminal's detected colour profile instead of forcing ANSI256. `cmd/tui.go` must pass a renderer bound to the real output. Today `NewTheme` falls back to `lipgloss.NewRenderer(io.Discard)`, which would detect no colour.
- **Plain mode (frame H).** `>` marks focus, brackets mark buttons and the active tab, and every status has a word ("ok:", "warning:", "error:").
- **Copy and fit.** F1 help becomes an inline view that wraps instead of truncating. The profile picker becomes an inline list on the Config page that wraps descriptions. Approvals' empty state drops "your". Jobs' header explains a missing state store with a cause and an action.

## Delivery order

1. **Part 1** first: it removes the dead end for every provider.
2. **Part 2**, after verifying the unverified Sign in with ChatGPT details against the devkit.
3. **Part 3** last, since it touches every view's styles and goldens.

Each part updates the golden snapshots in `internal/tui/testdata` (80×24 and 100×30, plus 60×20 where they exist), `docs/tui.md`, `docs/configuration.md` and the README quick start.

## Testing

- **Golden snapshots** for frames A, B, C (each outcome), D, E (each outcome), F, G and H, at 80×24 and 100×30.
- **Unit tests:**
  - the masking fix (the reason survives, values don't)
  - env var "not set in this process", and environment key detection
  - `~` expansion
  - each provider's key check against a fake HTTP server
  - the model list and filter
  - LM Studio unreachable
  - the lenient loader on a `codex` config
  - a save conflict, and a failed write that keeps the old file
  - the busy guard on save
- **Sign-in tests** against a fake authorize, token and JWKS server:
  - PKCE, state and nonce checks
  - a bad ID-token signature, issuer, audience and expiry
  - client-id persistence and identity mismatch
  - the lock under concurrent refresh from two processes
  - `refresh_token_reused` → sign in again
  - each `subscription_sharing_*` mapping, and no retry on the limit
  - `response.incomplete` → error
  - the SSH branch with the real port
- **Provider round trip** against a fake Responses server: a function call and its result, the limit and recovery from it, and a budgeted job refused.
- **Terminal acceptance tests** in a PTY: start with no config, a broken config and a `codex` config; repair each on the Connection page; send one message to a fake provider.
- **A protected-path test** proving agent tools cannot read `~/.cvkeharness/chatgpt/` or `~/.cvkeharness/keys/`.
- **Manual end to end:** a real Plus/Pro sign-in on macOS, plus one over SSH with port forwarding.

## Calls made in this doc (not explicitly decided by the operator)

- **Setup lives at Config › Connection,** opened by `c`, `/connect` and the Chat empty state. The wizard and `w` are removed.
- **ChatGPT tokens go in a locked, owner-only file under `~/.cvkeharness`, not Keychain.** The refresh token rotates and is shared with the daemon.
- **Pasted API keys go to an owner-only file under `~/.cvkeharness/keys/` on every OS.** (Changed after review: the macOS Keychain write would put the key in process arguments.)
- **The Fast row can use another existing connection.** Changing the provider never deletes connections or stored keys.
- **Part 1 has no ChatGPT row for new connections;** an existing `codex` connection keeps working read-only until Part 2. (Changed after review: no throwaway Codex UI.)
- **Saving rewrites `config.yaml`** after a backup, with a conflict check. Comments are not preserved.
- **The doctor resolves `env://` and `file://` by default;** `exec://` and `keychain://` wait for `v`.
- **Key checks use a provider-specific endpoint that requires the key** and costs no usage. (Changed after review: OpenRouter's model list is public.)
- **The new provider ID is `chatgpt`, shown as "ChatGPT plan".** The old `codex` provider is deleted, and old configs are repaired on the Connection page.
- **The first-use plan notice is a confirmation right after sign-in.** (Changed after review: OpenAI's guidelines ask for it, and the design language allows modals for confirmations.)
- **The security profile is shown, not edited, on the Connection page.** (Changed after review.)
- **`cvkeharness login/logout chatgpt` is deferred.** (Changed after review.)
- **Budgeted jobs can't run on a `chatgpt` connection** until an output cap is possible.

## Left to the builder

- Internal structure of the Connection view, and how it shares code with the existing Config view.
- Exact spinner, timeout and backoff values within the ranges above.
- How plain mode is threaded through the new components.
- Whether to keep `OnboardingView`'s secret-like input guards (`onboarding_guard.go`) as a shared helper. The guards themselves must stay.
