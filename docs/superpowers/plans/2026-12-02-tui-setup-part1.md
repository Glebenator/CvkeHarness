# TUI Setup Part 1 (Never Stuck) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The TUI always opens, setup becomes one prefilled page at Config › Connection, keys are checked before saving, and errors show their real reason.

**Architecture:** A new TUI-free package `internal/connection` holds the provider catalog, connection status, key checks, model lists and key storage. `ConfigView` gains a `ConnectionPage` sub-page that edits a draft and commits it with one "Save changes". The Shell always mounts `ChatView`, which renders a not-connected empty state or a broken-connection banner. The onboarding wizard is deleted.

**Tech Stack:** Go 1.26, Bubble Tea v1.3, Lipgloss v1.1, `gopkg.in/yaml.v3`, `creack/pty` for terminal tests.

**Spec:** `docs/superpowers/specs/2026-12-02-tui-setup-design.md` (Part 1). Mockups: `docs/superpowers/specs/2026-12-02-tui-setup-mockups.html`, frames A, B, D, E, G, H.

## Global Constraints

- Module path `github.com/glebenator/cvkeharness`. No new third-party dependencies.
- Code comments: a one-line file-purpose header only. No explanatory comments.
- v2 has no backward compatibility: delete old paths, don't keep shims.
- Plaintext keys never go in `config.yaml`, process arguments, logs, errors, the transcript, or on screen. Pasted-key input shows only `•`, never trailing characters.
- Pasted keys are written to `~/.cvkeharness/keys/<connection-id>` through `internal/privfile`, referenced as `file://<abs path>`.
- Copy: sentence case; no "your"; no exclamation marks; warning marker is `▲` plus words; buttons are verb + object; errors are what failed + why + action; never internal field paths like `connections.p.base_url` in UI text (use the row label).
- Every new screen must render within 80×24 and in plain mode (`theme.Plain`), with no line wider than the frame (`clampFrame`).
- Status is always a dot plus a word (`●`/`○` + text; plain mode `ok:`/`warning:`/`error:`).
- Part 1 does not add ChatGPT for new connections. An existing `codex` connection keeps working and shows read-only.
- Tests run with `go test ./...`; golden files update with `go test ./internal/tui -run TestGoldenSnapshots -update`.

## Review Focus

1. **A `config.yaml` that fails validation or fails to parse at startup.** Expect the TUI to open, Chat to show the broken banner, and Config › Connection to offer repair. Test: Task 9 PTY test `TestTUIStartsWithBrokenConfig`, plus Task 6 `TestLoadForRepairCodexLeftover` style cases.
2. **Saving while a turn is running or an approval is open.** Expect the save to wait with the busy reason, and the draft to be kept. Test: Task 8 `TestConnectionSaveWaitsWhileBusy`.
3. **`config.yaml` edited by hand while the page is open.** Expect the save to stop with "config.yaml changed on disk" and "Reload". Test: Task 3 `TestSaveWithBackupDetectsConflict`.
4. **Env var named in the config but not visible to this process.** Expect "Not set in this process" on the key row and in Chat's broken banner, never `REDACTED`. Test: Task 2 `TestSafeLineKeepsSecretReferenceErrors` and Task 7 `TestKeyRowEnvNotSet`.
5. **Narrow terminals (80×24, 60×20) and plain mode on every new screen.** Expect no overflow and status words in plain mode. Test: Task 7 and Task 5 goldens at 80×24 and plain, plus Task 10 resize test extension.

---

### Task 1: Shared owner-only file helper

**Files:**
- Create: `internal/privfile/privfile_unix.go`, `internal/privfile/privfile_darwin.go`, `internal/privfile/privfile_posix.go`, `internal/privfile/privfile_windows.go`, `internal/privfile/privfile.go`
- Delete (move): `authority/private_unix.go`, `authority/private_darwin.go`, `authority/private_posix.go`, `authority/private_windows.go`
- Move tests: `authority/private_darwin_test.go`, `authority/private_windows_test.go` → `internal/privfile/`
- Modify: `authority/key.go:21-22,58,80`, `authority/audit.go:133`, `config/secretref.go:270-296`
- Test: `internal/privfile/privfile_test.go`, `config/secretref_test.go`

**Interfaces:**
- Produces:
  - `privfile.Open(path string, flags int) (*os.File, error)`: today's `openPrivate` semantics. Flags: `os.O_RDONLY`, `privfile.CreateNew` (= `os.O_WRONLY|os.O_CREATE|os.O_EXCL`), `privfile.Append` (= `os.O_WRONLY|os.O_CREATE|os.O_APPEND`).
  - `privfile.WriteFile(path string, data []byte) error`: creates `path`'s parent with `0700` if missing, writes a temp file in the same dir via `Open(tmp, CreateNew)`, syncs it, and renames it over `path`.
  - `privfile.ReadFile(path string, limit int) ([]byte, error)`: `Open(path, O_RDONLY)` plus a capped read.

- [ ] **Step 1: Write failing tests**
  - `TestWriteFileCreatesOwnerOnly`: after `WriteFile(dir/"keys/a", []byte("k1234567"))`, on Unix the mode is `0600` and the parent dir is `0700`. `ReadFile` returns the bytes.
  - `TestWriteFileReplacesExisting`: a second `WriteFile` call replaces the content.
  - `TestOpenRejectsGroupReadable` (Unix): after `chmod 0640`, `Open(path, O_RDONLY)` errors.
  - In `config/secretref_test.go`, a Windows-only test, `TestResolveFileWindowsOwnerOnly`: a file written by `privfile.WriteFile` resolves. On Windows, a file with an inherited DACL fails with "expected an owner-only file DACL".
- [ ] **Step 2:** Run `go test ./internal/privfile/ ./authority/ ./config/`. Expect a compile failure (package missing).
- [ ] **Step 3: Implement the package.**
  - Move `openPrivate`, `checkPrivateACL` and `checkPrivateHandle` verbatim into `internal/privfile` as `Open`. The Windows branch checks `flags == CreateNew` where it checked `createKey`.
  - Authority calls `privfile.Open`.
  - In `resolveFile`, the Windows branch stops refusing: it reads with `privfile.ReadFile(path, MaxSecretFileBytes)` and trims `\r\n`. The Unix branch is unchanged.
- [ ] **Step 4:** Run `go test ./internal/privfile/ ./authority/ ./config/`. Expect PASS. Also run `GOOS=windows go vet ./internal/privfile/ ./authority/ ./config/`, which must succeed.
- [ ] **Step 5: Commit.** Message: "Move owner-only file helpers to internal/privfile and accept owner-only file:// secrets on Windows".

### Task 2: Masking keeps secret-reference errors readable

**Files:**
- Modify: `internal/secrets/assignments.go:20-90`
- Test: `internal/secrets/secrets_test.go`, `internal/tui/snapshot_test.go` (hostile-strings test still passes)

**Interfaces:**
- Produces: no new API. `secrets.Mask` leaves an assignment value alone when it starts with `env://`, `file://`, `keychain://` or `exec://`, and the reference token contains no registered literal.

- [ ] **Step 1: Write failing tests**
  - `TestMaskKeepsSecretReferenceValues`. These inputs come back unchanged:
    - `build provider for connection "anthropic": api_key: env://ANTHROPIC_API_KEY: environment variable ANTHROPIC_API_KEY is not set; export ANTHROPIC_API_KEY or change this secret_ref to file://, exec://, or keychain://`
    - `api_key: file:///home/u/.cvkeharness/keys/anthropic`
  - `TestMaskStillMasksLiterals`. These still contain `REDACTED`:
    - `api_key: sk-ant-abc123def456`
    - `token=env-but-not-a-ref`
  - `TestSafeLineKeepsSecretReferenceErrors` in `internal/tui`: `SafeLine` of the first input above does not contain `REDACTED`.
- [ ] **Step 2:** Run `go test ./internal/secrets/ ./internal/tui/ -run 'Mask|SafeLine'`. Expect FAIL.
- [ ] **Step 3: Implement.** In `maskAssignments`, after `assignmentValue` returns `from, end`, skip the replacement when `s[from:end]` (trimmed of quotes) has one of the four scheme prefixes. Do the same in the YAML scalar branch. The trailing text after the reference stays subject to the rest of `Mask`.
- [ ] **Step 4:** Run `go test ./internal/secrets/ ./internal/tui/ ./config/ ./internal/doctor/`. Expect PASS.
- [ ] **Step 5: Commit.** Message: "Keep secret-reference values visible when masking assignments".

### Task 3: Config repair loader and save-with-backup

**Files:**
- Create: `config/repair.go`
- Modify: `internal/tui/config_view.go:271-282` (profile switcher uses `SaveWithBackup`)
- Test: `config/repair_test.go`

**Interfaces:**
- Produces:
  - `config.LoadForRepair(dir string) (cfg *Config, problems []string, err error)`. It reads like `LoadFromDir`.
    - If strict decoding succeeds, it returns `cfg` and also runs `Validate` and `CheckReady`. Each failure becomes one entry in `problems`, with the `"<path>: "` prefix stripped.
    - If YAML parsing or strict decoding fails, it returns `cfg == nil` and `err`; the error includes the line when yaml.v3 gives one.
    - `ErrNoConfig` passes through.
  - `config.FileHash(dir string) (string, error)`: SHA-256 hex of `config.yaml`; `""` with nil error when the file is missing.
  - `config.SaveWithBackup(dir string, cfg *Config, expectHash string, now time.Time) (backupPath string, err error)`.
    - If `FileHash(dir) != expectHash`, it returns `ErrConfigChanged`.
    - Otherwise, when a file exists, it copies it to `config.yaml.bak-<UTC 20060102-150405>` with `O_EXCL` and mode `0600` (logic moved from `internal/tui/onboarding.go:501-541`), then calls `cfg.SaveToDir(dir)`.
    - On a write failure the original file is untouched; `SaveToDir` is already atomic.
  - `var ErrConfigChanged = errors.New("config.yaml changed on disk since this page loaded")`.

- [ ] **Step 1: Write failing tests**
  - `TestLoadForRepairCodexLeftover`: a config whose `connections.c.provider` is unsupported (e.g. `"gemini"`) returns non-nil `cfg` with 1 problem containing `provider`.
  - `TestLoadForRepairMissingKey`: an `anthropic` connection without `api_key` returns 1 problem containing `api_key`.
  - `TestLoadForRepairBadYAML`: `"models: [\n"` returns nil `cfg`, and `err` mentions `line`.
  - `TestSaveWithBackupWritesBackup`: backup content equals the old file; the new file loads.
  - `TestSaveWithBackupDetectsConflict`: rewriting the file after taking the hash returns `ErrConfigChanged`; the file is unchanged.
  - `TestSaveWithBackupNoExistingFile`: returns `""` backup and the file is created.
- [ ] **Step 2:** Run `go test ./config/ -run 'Repair|SaveWithBackup'`. Expect FAIL.
- [ ] **Step 3:** Implement in `config/repair.go`. Change the profile switcher closure to compute `FileHash` when the picker opens and call `SaveWithBackup`.
- [ ] **Step 4:** Run `go test ./config/ ./internal/tui/`. Expect PASS.
- [ ] **Step 5: Commit.** Message: "Add a repair loader and conflict-checked save with backup".

### Task 4: Doctor resolves env and file references by default

**Files:**
- Modify: `internal/doctor/doctor.go:62-80,130-140,652-720`, `internal/tui/config_view.go:125-143,174-181,322-326`
- Test: `internal/doctor/doctor_test.go`, `internal/tui/config_test.go`

**Interfaces:**
- Produces: `doctor.Options.SkipHelpers bool`. When `NoResolve` is false and `SkipHelpers` is true, `env://` and `file://` references are resolved. `exec://` and `keychain://` references get `StatusWarning` with the message `"<ref> not checked; press v to check"` and do not count as OK. `ConfigView.RefreshCmd(noResolve bool)` becomes `RefreshCmd(verifyHelpers bool)`: false means `SkipHelpers: true`. Every existing caller that passed `true` (`ViewFocusedMsg`, `ConfigReloadedMsg`, `r`, the profile save, the Shell) now passes `false`; `v` passes `true`.

- [ ] **Step 1: Write failing tests**
  - `TestDoctorSkipHelpersResolvesEnv`: a config with `env://CVKE_TEST_UNSET` and `SkipHelpers: true` yields a `StatusProblem` whose message contains `not set`.
  - `TestDoctorSkipHelpersLeavesKeychain`: a `keychain://a/b` reference yields `StatusWarning` with `press v to check`.
  - `TestConfigViewDefaultRefreshResolvesEnv` in tui: `RefreshCmd(false)` with an injected `RunDoctor` receives `SkipHelpers` semantics. Assert through `ConfigOptions.RunDoctor`'s new signature `func(ctx context.Context, verifyHelpers bool) doctor.Report`.
- [ ] **Step 2:** Run `go test ./internal/doctor/ ./internal/tui/ -run 'SkipHelpers|DefaultRefresh'`. Expect FAIL.
- [ ] **Step 3:** Implement. Replace the Config page note with "Checked env:// and file:// references. Press v to also run exec:// and keychain:// helpers." or, after `v`, "Ran secret helpers too."
- [ ] **Step 4:** Run `go test ./internal/doctor/ ./internal/tui/`. Expect PASS. Update `config_doctor_*` goldens with `-update` and review the diff.
- [ ] **Step 5: Commit.** Message: "Resolve env and file secret references in the TUI doctor by default".

### Task 5: Connection package (catalog, status, env detection, key store)

**Files:**
- Create: `internal/connection/catalog.go`, `internal/connection/status.go`, `internal/connection/keystore.go`
- Test: `internal/connection/catalog_test.go`, `internal/connection/keystore_test.go`

**Interfaces:**
- Produces:
  - `type Provider struct { ID, Label, Description, EnvVar, DefaultBaseURL, HintModel string; Keyless, EditableBaseURL bool }`.
  - `func Providers() []Provider` returns, in order:
    | ID | Label | Description | EnvVar | Notes |
    |---|---|---|---|---|
    | `openai` | OpenAI API | API key, or any OpenAI-compatible gateway | `OPENAI_API_KEY` | `EditableBaseURL` |
    | `anthropic` | Anthropic API | API key from the Anthropic console | `ANTHROPIC_API_KEY` | |
    | `openrouter` | OpenRouter | One API key for many providers | `OPENROUTER_API_KEY` | |
    | `lmstudio` | LM Studio | Local server on this machine. No key. | none | `Keyless`, `EditableBaseURL`, `DefaultBaseURL "http://localhost:1234/v1"` |

    `codex` is not listed.
  - `func ProviderByID(id string) (Provider, bool)`: also returns `{ID: "codex", Label: "ChatGPT via Codex CLI login", Description: "Replaced by Sign in with ChatGPT soon"}` for `codex`, so existing configs render.
  - `func DetectEnvKeys(lookup func(string) (string, bool)) map[string]bool`: provider ID → its `EnvVar` is set and non-empty.
  - `type State int` with constants `NotSetUp, SavedNotChecked, Checking, KeyWorks, Rejected, Unreachable, Working, Broken`, and `func (s State) Label() string` returning exactly:
    - "Not set up"
    - "Saved, not checked"
    - "Checking"
    - "Key works"
    - "Rejected"
    - "Not reachable"
    - "Working"
    - "Can't connect"
  - `func (s State) Tone() Tone` with `type Tone int` constants `ToneMuted, ToneOK, ToneWarn, ToneDanger`.
  - `func KeyPath(home, connID string) string` returns `filepath.Join(home, ".cvkeharness", "keys", connID)`.
  - `func StoreKey(home, connID, key string) (config.SecretRef, error)`. It trims the key and rejects anything shorter than 6 bytes, or containing whitespace or control characters, with "That doesn't look like an API key". It writes via `privfile.WriteFile` and returns `file://` + the absolute path. It never includes the key in an error.

- [ ] **Step 1: Write failing tests**
  - `TestProvidersOrderAndCopy`: the IDs in order, and no description contains "your" or `!`.
  - `TestDetectEnvKeys`: with a fake lookup setting `ANTHROPIC_API_KEY=x123456`, the result is `{"anthropic": true}`.
  - `TestStoreKeyWritesPrivateFile`: the returned ref resolves through `(&config.Config{}).SecretResolver().Resolve` to the key; the file mode is `0600` on Unix.
  - `TestStoreKeyRejectsShortOrSpaced`: the error text doesn't contain the input.
  - `TestStateLabels`: a table of all 8 labels.
- [ ] **Step 2:** Run `go test ./internal/connection/`. Expect FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run `go test ./internal/connection/`. Expect PASS.
- [ ] **Step 5: Commit.** Message: "Add the connection catalog, status labels and private key store".

### Task 6: Key checks and model lists

**Files:**
- Create: `internal/connection/check.go`, `internal/connection/models.go`
- Test: `internal/connection/check_test.go`

**Interfaces:**
- Consumes: `Provider` (Task 5); `httputil.New(httputil.Options{...})` from `internal/httputil/client.go:65`.
- Produces:
  - `type CheckResult struct { State State; Models []string; Detail string }`. `Detail` is a short, masked reason such as `401 invalid x-api-key`, or a host and error such as `api.anthropic.com (timed out after 10s)`.
  - `func Check(ctx context.Context, p Provider, baseURL, key string) CheckResult`. Timeout is 10s. Requests per provider:
    - `openai`: `GET {base or https://api.openai.com/v1}/models` with Bearer.
    - `anthropic`: `GET https://api.anthropic.com/v1/models` with `x-api-key` and `anthropic-version: 2023-06-01`.
    - `openrouter`: `GET https://openrouter.ai/api/v1/key` with Bearer for the check, then `GET .../models` without auth for the list.
    - `lmstudio`: `GET {base}/models` with no key.
    - A custom `openai` base URL returning 404 on `/models` gives `SavedNotChecked`.

    Mapping: 2xx → `KeyWorks` (with models). 401/403 → `Rejected`. Network error, timeout or 5xx → `Unreachable`. The key never appears in `Detail` (run it through `secrets.Mask` after `secrets.RegisterLiteral(key)`).
  - `func ChatModels(providerID string, ids []string) []string`. For `openai`, it drops IDs containing `embedding`, `whisper`, `tts`, `dall-e`, `moderation`, `audio`, `realtime`, `transcribe` or `image`. For `openrouter` it keeps everything. It always sorts.

- [ ] **Step 1: Write failing tests** against `httptest.Server`:
  - `TestCheckOpenAIWorks`: 200 with 3 models gives `KeyWorks`, and `ChatModels` drops `text-embedding-3-small`.
  - `TestCheckAnthropicRejected`: 401 `{"error":{"message":"invalid x-api-key"}}` gives `Rejected`, and `Detail == "401 invalid x-api-key"`.
  - `TestCheckOpenRouterUsesKeyEndpoint`: the server asserts the path `/api/v1/key` and the auth header.
  - `TestCheckUnreachable`: a closed port gives `Unreachable`.
  - `TestCheckCustomBase404`: gives `SavedNotChecked`.
  - `TestCheckNeverLeaksKey`: when the server echoes the key in its error body, `Detail` doesn't contain it.
  - `TestCheckLMStudio`: no auth header is sent.

  Inject base URLs through an unexported `checkEndpoints` var so tests can point Anthropic and OpenRouter at the test server.
- [ ] **Step 2:** Run `go test ./internal/connection/ -run Check`. Expect FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run `go test ./internal/connection/`. Expect PASS.
- [ ] **Step 5: Commit.** Message: "Check keys with provider-specific endpoints and list chat models".

### Task 7: Connection page (rendering and editing)

**Files:**
- Create: `internal/tui/connection_page.go`, `internal/tui/inputguard.go` (moved from `onboarding_guard.go`: `envNameRe`, `keychainPartRe`, `secretLike`, field guards, without the `OnboardingView` methods)
- Modify: `internal/tui/config_view.go` (hosts the page)
- Test: `internal/tui/connection_page_test.go`, `internal/tui/inputguard_test.go` (moved), goldens `connection_providers_{80x24,100x30}`, `connection_edit_{80x24,100x30}`, `connection_key_{80x24,100x30}`, `connection_repair_80x24`, `connection_plain_80x24`

**Interfaces:**
- Consumes: Task 3 `LoadForRepair`/`FileHash`; Task 5 `Providers`, `ProviderByID`, `DetectEnvKeys`, `State`; Task 6 `ChatModels`.
- Produces:
  - `type ConnectionPage struct` (unexported fields), with:
    - `func newConnectionPage(opts ConfigOptions, theme Theme) *ConnectionPage`
    - `func (p *ConnectionPage) Load() tea.Cmd`, which returns `connectionLoadedMsg{cfg *config.Config; problems []string; err error; hash string; envKeys map[string]bool}`
    - `Update(tea.Msg) (*ConnectionPage, tea.Cmd)`
    - `View(w, h int) string`
    - `Hints() []KeyHint`
    - `CapturesInput() bool`
    - `Dirty() bool`
  - `type OpenConnectionMsg struct{}`, handled by the Shell (Task 8).
  - `ConfigView`:
    - On `OpenConnectionMsg`, it opens the page and calls `Load`.
    - While the page is open, `ConfigView.Update`, `View`, `Hints` and `CapturesInput` delegate to it.
    - Esc on a clean page closes it. On a dirty page, Esc leaves it open and focuses "Discard changes".
    - `c` on the Config summary opens it.
  - Page modes:
    - `modeProviders` (frame B): no connection, or a provider being changed.
    - `modeEdit` (frame D layout, API-key rows).
    - `modeKey` (frame E).
    - `modeRepair`: a parse error with "Edit config.yaml" and "Start fresh".
  - Rows in `modeEdit`:
    - Provider
    - API key (or "No key needed" for LM Studio)
    - Base URL (only when `EditableBaseURL`)
    - Primary model
    - Fast model
    - Security profile, read-only, with the wrapped `profileDescription` and the right-aligned muted "Change in Config"
    - Sandbox, read-only
  - A `codex` primary renders Provider as "ChatGPT via Codex CLI login · replaced by Sign in with ChatGPT soon". It has no key row, and its models are type-only.
  - Draft: a `draft struct{ providerID, baseURL, primary, fast, fastConn string; keyMode keyMode; envVar, filePath string; pasted []byte }`. `pasted` is zeroed after storing or discarding.
  - The key row in `modeKey` offers three options:
    - Paste key: masked; renders `•` × len, capped at the field width.
    - Environment variable: shows "● Not set in this process" in warning tone, with the muted second line "Variables exported after the TUI started aren't visible to it.".
    - File: `~` expanded; the path must exist, and be mode 0600 on Unix.
  - Providers with a detected env key show "● Key found in environment" and preselect the env option.
  - `Load` also runs `connection.Check` for LM Studio at its default base URL (2s timeout). The LM Studio row shows "● Running on port 1234" (ok) or "○ Not reachable at localhost:1234" (muted).
  - In `modeRepair`, "Start fresh" switches to `modeProviders` with an empty draft. The broken file is backed up by the normal save (Task 8), because its hash was taken at load.
  - "Edit config.yaml instead" (frame A, and `modeRepair`) shows the inline note "Edit <~ path>, then press r on the Config tab." Nothing is launched.
  - Model rows open an inline filter list: typing filters; Enter picks; Enter on an unlisted string uses it; "Not listed? Type the full model ID and press Enter." is muted. Separate lines show loading ("Loading models…") and failure ("Couldn't load models (<detail>). Type a model ID.").
  - The Fast list shows the Primary connection's models first, then other connections as `"<Label> · <model>"`; picking one sets `fastConn`.
  - Problems from `LoadForRepair` show as a danger banner above the rows. Field paths map to row labels: `models.primary` → "Primary model", `.api_key` → "API key", `.base_url` → "Base URL", `.provider` → "Provider".

- [ ] **Step 1: Write failing tests**
  - `TestConnectionPageProvidersFromEmpty`: `ConfigDir` with no file → `modeProviders`, 4 rows; the golden matches frame B minus the ChatGPT row.
  - `TestConnectionPagePrefillsExisting`: an anthropic config → `modeEdit`, and the Primary row shows the configured model.
  - `TestKeyRowEnvNotSet`: `LookupEnv` returning false → the row text contains "Not set in this process".
  - `TestPastedKeyNeverRendered`: typing `sk-ant-secret123` in paste mode → `View` contains neither `secret123` nor `123`, and contains `••••`.
  - `TestRepairBannerMapsFieldLabels`: a problem `connections.anthropic.api_key: set a secret_ref` renders "API key" and not `connections.`.
  - `TestRepairModeOnParseError`: shows "Edit config.yaml" and "Start fresh".
  - `TestCodexConnectionReadOnly`: renders "ChatGPT via Codex CLI login" and has no API key row.
  - `TestEscOnDirtyPageKeepsDraft`.
  - Goldens at 80×24 and 100×30, and a plain 80×24.
- [ ] **Step 2:** Run `go test ./internal/tui/ -run 'ConnectionPage|KeyRow|PastedKey|Repair|Codex|EscOnDirty'`. Expect FAIL.
- [ ] **Step 3:** Implement. Wrap long text with `wrapPlain`; never `clipDisplay` descriptions.
- [ ] **Step 4:** Run `go test ./internal/tui/` with `-update` for the new goldens. Review each golden by eye against frames B, D and E, then run without `-update`. Expect PASS.
- [ ] **Step 5: Commit.** Message: "Add the Config › Connection page".

### Task 8: Save flow, Shell wiring and Chat states

**Files:**
- Modify: `internal/tui/connection_page.go`, `internal/tui/shell.go:22-40,143-190,250-296,424-436`, `internal/tui/chat.go:54-135,268-300,659-690`, `internal/tui/config_view.go:113-114,174-186,300-310`, `internal/tui/view.go:54,226`, `cmd/tui.go:100-143,223-236,264`
- Test: `internal/tui/connection_save_test.go`, `internal/tui/tui_test.go`, goldens `chat_not_connected_{80x24,100x30}`, `chat_broken_{80x24,100x30}`, `chat_not_connected_plain_80x24`

**Interfaces:**
- Consumes: Task 3 `SaveWithBackup`, `ErrConfigChanged`; Task 5 `StoreKey`, `State`; Task 6 `Check`; Task 7 page.
- Produces:
  - `type ConnectionSavedMsg struct{ Config *config.Config; BackupPath string; Check connection.CheckResult }`, emitted by the page after a successful save.
  - `Shell` on `ConnectionSavedMsg`: `rebuildSession(m.Config, "")`, then sets the chat state, refreshes the Config view, and stays on the Config page. The page shows "✓ Saved. Chat is ready." with "1 Go to chat" and the muted backup line "Rewrites config.yaml; comments aren't kept. Backup: <path>". The "Rewrites…" part appears only the first time in this run.
  - `Shell` on `OpenConnectionMsg`: `switchView(ViewConfig)` and forward the message. It is allowed while busy; only saving waits.
  - Chat `/connect` (exact input, trimmed) emits `OpenConnectionMsg` instead of submitting. Enter on an empty composer in the not-connected state does the same.
  - Global key `c` (when the active view doesn't capture input and isn't Chat) emits `OpenConnectionMsg`.
  - `type ChatBlock struct{ Kind ChatBlockKind; Cause string }` with `ChatBlockKind` constants `ChatReady, ChatNotConnected, ChatBroken`, and `func (c *ChatView) SetBlock(b ChatBlock)`.
    - `ChatNotConnected` renders frame A: the apricot `◆` shape (plain: none), "Not connected", "Connect a model to start chatting. Setup checks the key before saving.", the primary button "Connect a model" and the tertiary "Edit config.yaml instead". The composer is disabled with the placeholder "Connect a model first".
    - `ChatBroken` renders a danger banner at the top, "Can't connect: <Cause>" with "Fix connection", keeps history, and disables the composer with the placeholder "Fix the connection to send".
  - `StatusInfo` gains `Conn connection.State`. `RenderStatusBar` appends it as the last badge, as a dot plus `Label()` in its tone (plain: `ok:`/`warning:`/`error:` plus the label). The Shell sets it from the startup block, from `ConnectionSavedMsg.Check.State`, to `Working` after the first turn that ends without error, and to `Broken` when a rebuild fails.
  - `Shell.Options` drops `NewOnboarding` and gains `StartupBlock ChatBlock`. `sessionBlocked`/`sessionBlockedFix` are replaced by `ChatBroken`. A failed `rebuildSession` sets `ChatBroken` with `SafeLine(err.Error())`.
  - Save sequence in the page, as one `tea.Cmd`:
    1. If `busyReason() != ""`, set the inline note "Waits until <reason>" and keep the draft.
    2. Call `Check` with the in-memory key: the pasted bytes, or the env or file value resolved through `cfg.SecretResolver()`. On `Rejected`, nothing is written; show "✗ <Label> rejected the key (<Detail>). Not saved." with "Paste again".
    3. On `KeyWorks`, `SavedNotChecked` or `Unreachable`, call `StoreKey` if the key was pasted, then zero `pasted`.
    4. Build the config from the loaded config plus the draft (never removing other connections), then call `SaveWithBackup(dir, cfg, hash, now)`.
    5. `Unreachable` shows "▲ Saved, not checked. Couldn't reach <Detail>." with "Check again".
    6. On `ErrConfigChanged`, show "config.yaml changed on disk since this page loaded." with "Reload".
  - `cmd/tui.go`:
    - Remove `onboard` and `newOnboard`.
    - On `cfgErr` (including `ErrNoConfig`) or `CheckReady` failure, set `StartupBlock = ChatBlock{ChatNotConnected, ""}` for a missing config and `{ChatBroken, SafeLine(cause)}` otherwise.
    - A `*state.ForeignDatabaseError` no longer returns. It becomes `ChatBroken` with the error text, and `jobsView.SetSchedulerError(err)`.
  - Remove the `w` key, "wizard" text and `OpenOnboardingMsg`. Config hints become `{"c","connection"},{"r","refresh"},{"v","verify secret helpers"},{"p","profile"},{"↑↓","scroll"},{"F1","help"}`. The help modal row becomes `{"c / r / v / p", "Config: connection, refresh, verify secrets, profile"}`.

- [ ] **Step 1: Write failing tests**
  - `TestConnectionSaveWaitsWhileBusy`: with `busy` returning "a turn is running…", saving shows "Waits until", writes nothing, and keeps the draft.
  - `TestConnectionSaveRejectedSavesNothing`: a fake check server returns 401; `config.yaml` is unchanged and no file exists under `keys/`.
  - `TestConnectionSaveWritesBackupAndRebuilds`: a Shell with a fake `OnConfigReady` receives the new config; the chat block becomes `ChatReady`.
  - `TestConnectionSaveKeepsOtherConnections`: a config with `lmstudio` fast and `anthropic` primary, after changing the Primary model, still has the `lmstudio` connection.
  - `TestChatSlashConnectOpensPage`, and `TestGlobalCOpensPageFromJobs`.
  - `TestStartupForeignDBDoesNotExit`: a fake `openTUISessionForConfig` returns `&state.ForeignDatabaseError{}`, and the `runTUI` path reaches `runTUIProgram`. Use the existing `runTUIProgram` var stub in `cmd`.
  - `TestStatusBarShowsConnectionState`: `KeyWorks` renders `● Key works`; in plain mode it renders `ok: Key works`.
  - `TestTurnSuccessMarksWorking`.
  - Goldens: not-connected, broken, plain. Existing status-bar goldens change; review the diff.
- [ ] **Step 2:** Run `go test ./internal/tui/ ./cmd/ -run 'ConnectionSave|SlashConnect|GlobalC|ForeignDB|Golden'`. Expect FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run `go test ./internal/tui/ ./cmd/`. Expect PASS (after `-update` for new goldens, reviewed against frame A).
- [ ] **Step 5: Commit.** Message: "Always open Chat, and save connections from the Connection page".

### Task 9: Delete the wizard, move the memory notice, PTY acceptance tests

**Files:**
- Delete: `internal/tui/onboarding.go`, `internal/tui/onboarding_guard.go` (after Task 7 moved helpers), `internal/tui/onboarding_test.go`, `internal/tui/onboarding_guard_test.go` (moved), `internal/tui/testdata/onboarding_*.golden`
- Modify: `cmd/session.go:220-222`, `internal/tui/config_view.go:346-385`
- Create: `cmd/tui_pty_unix_test.go`
- Test: `internal/tui/config_test.go`, `cmd/tui_pty_unix_test.go`

**Interfaces:**
- Consumes: the `ptySession` helper in `cmd/run_pty_unix_test.go:72-…` and the fake SSE server pattern (`replChat`).
- Produces:
  - The session no longer appends the "operational memory is disabled…" notice.
  - `ConfigView.renderSettings` adds the row `Memory: off · Enroll a target to turn it on (cvkeharness memory targets add)` when `cfg.Target == nil`, or `Memory: on · <id> (<environment>)`.

- [ ] **Step 1: Write failing tests**
  - `TestConfigShowsMemoryOff`.
  - `TestSessionHasNoMemoryNotice` in `cmd`.
  - PTY tests, each with `HOME` set to a fresh `0700` dir under `t.TempDir()` (not `/tmp` directly; on macOS use `os.MkdirTemp(os.Getenv("HOME"), ".cvke-pty-*")` if the security check rejects the temp root):
    - `TestTUIStartsWithNoConfig`: output contains "Not connected" and "Connect a model".
    - `TestTUIStartsWithBrokenConfig`: config with `provider: gemini` → "Can't connect"; pressing `c` shows "Provider".
    - `TestTUIStartsWithCodexConfig`: a codex connection without a Codex login → Chat shows "Can't connect" and the page shows "ChatGPT via Codex CLI login".
    - `TestTUIRepairAndSend`: start with no config, `c`, choose LM Studio, set the base URL to a fake OpenAI-compatible server (`httptest`), check, save, `1`, type "hi", Enter → output contains the fake answer.
- [ ] **Step 2:** Run `go test ./cmd/ -run 'TUIStarts|TUIRepair|MemoryNotice' ./internal/tui/ -run Memory`. Expect FAIL.
- [ ] **Step 3:** Implement, and delete the wizard files.
- [ ] **Step 4:** Run `go test ./...`, then `go vet ./...`, then `GOOS=windows go vet ./...` and `GOOS=linux go vet ./...`. Expect PASS for all.
- [ ] **Step 5: Commit.** Message: "Remove the setup wizard and add terminal acceptance tests".

### Task 10: Copy pass and docs

**Files:**
- Modify: every user-facing string added or changed in Tasks 4–9; `docs/tui.md` (replace "Onboarding wizard" with "Connecting a model"; keys table: drop `w`, add `c` and `/connect`); `docs/configuration.md` (pasted keys under `~/.cvkeharness/keys/`, doctor default resolution, Windows `file://`); `README.md` quick start (`cvkeharness tui` → Connect a model)
- Test: `internal/tui/snapshot_test.go` `TestResizeSequenceNeverOverflowsWidth` extended to the Connection page and both chat block states

**Interfaces:**
- Consumes: everything above. **Copy is written by Gemini 4 Neon** against the Global Constraints copy rules and the mockups; the implementer applies it.

- [ ] **Step 1:** Extend the resize test to cover `ConnectionPage` (all modes) and `ChatNotConnected`/`ChatBroken` at widths 40–140. Run it, and FAIL if anything overflows.
- [ ] **Step 2:** Apply the copy review. `grep -rn '"[^"]*\(your\|!\)[^"]*"' internal/tui/*.go | grep -v _test` must return no user-facing hits.
- [ ] **Step 3:** Update the docs.
- [ ] **Step 4:** Run `go test ./...` and `go test ./internal/tui -run TestGoldenSnapshots -update`, and review the golden diff. Expect PASS.
- [ ] **Step 5: Commit.** Message: "Copy pass and docs for the Connection page".
