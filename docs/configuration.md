# Configuration

CvkeHarness reads one strict YAML v2 file at `~/.cvkeharness/config.yaml` from the user profile. Project environment files are an input to the separate Compose tool.
All credentials must be stored outside `config.yaml` and referenced with `env://`, `file://`, `exec://`, or `keychain://`.
The YAML decoder rejects unknown fields. Secret reference fields reject plaintext at load time. Recovery backend validation runs when the backend opens.

## File location and permissions

- **Path:** `~/.cvkeharness/config.yaml` (inspect with `cvkeharness config path`).
- **Linux and macOS permissions:** The current user must own the real `0700` configuration directory and its regular, single-link `0600` config file. Ancestor directories must be owned by the current user or root and have neither group nor world write permission.
- **Windows permissions:** CvkeHarness relies on the Windows profile ACL for config privacy. Both `env://` and `file://` secret references are supported; `file://` requires a regular, owner-only file readable only by the current user. `exec://` and `keychain://` remain refused on Windows.
- **Size and schema:** maximum 1 MiB, strict decoder (`KnownFields(true)`), `version: 2`.
- **Upgrading from v1:** v2.0 is a clean rewrite with no backward compatibility or migration path. v1 config files, state databases, and markdown memory files are not read; start fresh with `cvkeharness tui` or `cvkeharness config init`.

### State directory layout

The paths below are defaults. Recovery can use a separate database with `--state`, and `--prompt-dump` takes an explicit file path. Modes shown are Unix modes; Windows relies on profile ACLs.

| Path | Mode | Contents |
| :--- | :--- | :--- |
| `~/.cvkeharness/` | `0700` | Private state directory (owner-only) |
| `~/.cvkeharness/config.yaml` | `0600` | Strict v2 YAML configuration (no plaintext secrets) |
| `~/.cvkeharness/keys/` | `0700` (`0600` files) | Pasted API keys saved from the TUI (referenced as `file://` in `config.yaml`) |
| `~/.cvkeharness/authority.key` | `0600` | 32-byte HMAC-SHA256 key authenticating grants, job pins, policy acks, and memory records |
| `~/.cvkeharness/state.db` (`-wal`, `-shm`) | `0600` | SQLite (WAL mode) storing grants, scheduled jobs, runs, approvals, operational memory, and the recovery journal |
| `~/.cvkeharness/audit.jsonl` | `0600` | Fallback JSONL audit trail when events cannot be delivered to `/run/systemd/journal/socket`, and on non-Linux systems |
| `~/.cvkeharness/recovery/` | `0700` | Private backups, candidates, and quarantined files managed by the recovery engine alongside its database |

### CLI commands

```sh
cvkeharness config init   # Create a commented starter ~/.cvkeharness/config.yaml
cvkeharness config path   # Print the exact config path
cvkeharness config show   # Validate and print config with secrets masked
```

## Complete key reference

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `version` | int | *(required: `2`)* | Configuration schema version. Must be `2`. |
| `connections.<id>.name` | string | *(optional)* | Human-readable display label for the connection. |
| `connections.<id>.provider` | string | *(required)* | Provider driver: `openai`, `openrouter`, `anthropic`, `lmstudio`, `ollama`, or `codex` (your ChatGPT subscription through the Codex CLI login; see below). Any other value is refused when the config loads. |
| `connections.<id>.base_url` | string | Provider default | Optional API base URL override. Accepts `http://` or `https://` with a host and without embedded credentials. Defaults: OpenRouter `https://openrouter.ai/api/v1`, LM Studio `http://localhost:1234/v1`, Ollama `http://localhost:11434/v1`. |
| `connections.<id>.api_key` | SecretRef | `""` | Credential reference (`env://`, `file://`, `exec://`, `keychain://`). Required to start an agent using `openai`, `openrouter`, or `anthropic`. Optional for `lmstudio` and `ollama`. Refused for `codex`. |
| `models.primary.connection` | string | *(required for agent sessions)* | Key under `connections:` used by the main agent loop. |
| `models.primary.model` | string | *(required for agent sessions)* | Provider model identifier for the main agent loop. |
| `models.fast.connection` | string | `models.primary.connection` | Connection for the optional Fast model (used by `llm_advisor` approval notes). Set both Fast fields or omit the entire binding to inherit Primary. |
| `models.fast.model` | string | `models.primary.model` | Model ID for the optional Fast binding. |
| `models.reviewer.connection` | string | Fast, then Primary | Connection for the reviewer that the `auto` profile uses. Set both Reviewer fields or omit both. See [Reviewer model](#reviewer-model). |
| `models.reviewer.model` | string | Fast, then Primary | Model ID for the reviewer. |
| `security.version` | int | `2` when `security` is omitted | Required and set to `2` when a `security` section is supplied. |
| `security.profile` | string | `reasonable` | One of `extra_strict`, `reasonable`, `llm_advisor`, `less_strict`, `minimal`, `auto`. See [security-profiles.md](security-profiles.md). |
| `security.overrides` | map | `{}` | Per-setting overrides (e.g. `remote.mutations: allow`, `limits.timeout_seconds: 60`). |
| `security.lists` | map | `{}` | Operator allow/deny lists for services and Compose (see [Operator lists](#operator-lists)). |
| `sandbox` | string | `preferred` (interactive) | `preferred` or `required`. There is no `off` mode. Unattended runs (`run --unattended` and scheduled jobs) always force `required`. |
| `env_passthrough` | list of string | `[]` | Extra environment variable names available to Tier B tools that support passthrough. Rejects `LD_*`, `DYLD_*`, `GIT_*`, shell startup hooks, harness-managed vars (`PATH`, `HOME`, `TMPDIR`, etc.), and any `env://` secret variable. |
| `scheduler.approvals_per_run` | int | `5` | Maximum queued approval cycles per scheduled job run. |
| `scheduler.probe_runs_per_hour` | int | `3` | Per-job UTC-hour cap on LLM diagnosis runs triggered by probe drift. |
| `scheduler.tokens_per_run` | int | `100000` | Per-run model token budget (input plus output) for every scheduled run (minimum `256` if set). |
| `scheduler.tokens_per_hour` | int | `300000` | Per-job UTC-hour model token budget for every scheduled job. |
| `notifications.webhook.url` | string | `""` | HTTP(S) endpoint for daemon notifications. Must use `https://`, except loopback addresses (`127.0.0.1`, `[::1]`, `localhost`) which may use `http://`. |
| `notifications.webhook.secret_ref` | SecretRef | `""` | Optional shared secret used to sign webhook requests with `X-Cvkeharness-Signature: sha256=<hex>`. |
| `tools.tavily_api_key` | SecretRef | `""` | Enables `web_search` and `web_fetch` when the reference resolves. |
| `target.id` | string | `""` | Stable target identifier enrolled via `cvkeharness memory targets add`. Required to enable operational memory. |
| `target.environment` | string | `""` | Target environment label (e.g., `dev`, `staging`, `prod`). The ID and environment must match a MAC-verified enrollment to show as `(verified)`. |
| `taint.untrusted_roots` | list of string | `[]` | Clean absolute paths treated as untrusted sources for session taint (for example, third-party code checkouts). Folded into `policy_hash`. |
| `recovery` | object | `nil` (disabled) | Operator-configured recovery roots, impact budgets, NGINX `services`, Btrfs `snapshots`, `ssh_services`, and `fleet`. See [recovery.md](recovery.md). |

LM Studio streaming responses may end after a complete chunk with a finish reason and omit the final `[DONE]` marker. CvkeHarness accepts that form only for the LM Studio provider.

### Local Ollama

Choose **Ollama** in the Connection page to list models through the server’s OpenAI-compatible endpoint. Use an installed model with tool calling. The model list only verifies access to the server. Try a host health check to verify tool use.

```yaml
version: 2
connections:
  local:
    provider: ollama
    base_url: http://localhost:11434/v1
models:
  primary:
    connection: local
    model: replace-with-your-installed-model-tag
security:
  version: 2
  profile: reasonable
```

The endpoint runs on the machine where CvkeHarness runs. If you use a separate inference host, set the Base URL to its trusted endpoint, including `/v1`. Prompts and tool results go to that endpoint. The model server location does not change which host CvkeHarness operates on.

### Reviewer model

The `auto` profile asks a second model to approve or block actions that leave the project. Set it under `models.reviewer`. Without it, CvkeHarness uses `models.fast`, and then `models.primary`. Other profiles do not use it.

```yaml
version: 2
connections:
  anthropic:
    provider: anthropic
    api_key: env://ANTHROPIC_API_KEY
  openai:
    provider: openai
    api_key: env://OPENAI_API_KEY
models:
  primary:
    connection: anthropic
    model: claude-opus-5-6
  reviewer:
    connection: openai
    model: gpt-5
security:
  version: 2
  profile: auto
```

A different model family from Primary works best, because two models of the same family tend to make the same mistakes.

The reviewer must answer in a fixed form. Some Claude models, such as `claude-opus-5-6` and `claude-sonnet-5-6`, cannot be forced to do that. They are asked to instead. If no valid answer comes back after one retry, you are asked. A model that can be forced to answer in that form causes fewer questions.

Under `auto`, the reviewer model is part of the policy hash. After you change it, run `cvkeharness policy ack` and repin your scheduled jobs. See [The `auto` profile](security-profiles.md#the-auto-profile) for what the reviewer sees and its limits.

## Secret references (`secret_ref`)

Plaintext API keys and tokens in `config.yaml` are always rejected. Resolved secret values must be at least **6 bytes** long so the output masker can safely mask them without false positives.

| Scheme | Platforms | Rules and behavior |
| :--- | :--- | :--- |
| `env://VAR` | Linux, macOS, Windows | Reads environment variable `VAR` (trailing CR/LF trimmed). Automatically scrubbed from every child process (including `exec://` helpers) and rejected in `env_passthrough`. |
| `file:///abs/path` (`file:///C:/Users/name/key` on Windows) | Linux, macOS, Windows | On Linux and macOS, reads a real, non-symlink, single-hard-link file owned by the current user with mode `0600` or `0400` in trusted ancestor directories (max 64 KiB; trailing CR/LF trimmed). On Linux, files inside systemd's `$CREDENTIALS_DIRECTORY` owned by root or the current user with mode `0400` or `0440` (or by the current user with `0600`) are also accepted when it is a unit directory directly under `/run/credentials/` or `/run/user/<euid>/credentials/`. On Windows, requires a drive-qualified URI such as `file:///C:/Users/name/key` pointing to a regular file with an owner-only ACL readable only by the current user. |
| `exec:///abs/path?arg=...` | Linux, macOS (refused on Windows) | Runs a trusted binary (root-owned system binary or user-owned in trusted directories) with fixed `argv` and no shell. Uses a clean Tier B environment with no `env_passthrough`, scrubbed `env://` vars, 5-second timeout, 64 KiB stdout cap, stderr discarded. Arguments that look like inline credentials are rejected. |
| `keychain://service/account` | macOS only | Reads a generic password via `/usr/bin/security` (5-second timeout, 64 KiB cap). |

### Pasted keys in the TUI

When a key is pasted on **Config › Connection**, it is never written to `config.yaml`. CvkeHarness writes it to an owner-only file under `~/.cvkeharness/keys/` (mode `0600` on Unix, an owner-only ACL on Windows) and stores a `file://` reference in `config.yaml`. The timestamped key file (`<name>-YYYYMMDD-HHMMSS`, where `<name>` is the connection ID in lowercase with any character other than letters, digits, `-` and `_` replaced by `-`; the connection ID in `config.yaml` is not changed) is written when **Save changes** succeeds, after the key check and the conflict check. When a key is later changed, previous key files under `~/.cvkeharness/keys/` are kept (unused key files are not automatically deleted in this version; remove old files by hand if no longer needed).

### Doctor checks on secret references

- **In the TUI (`4 Config`):** the doctor resolves `env://` and `file://` references by default so missing environment variables or bad file permissions show up immediately. `exec://` and `keychain://` references are reported as `not checked; press v to check`; press `v` to run those helpers too.
- **In the CLI (`cvkeharness doctor`):** resolves all configured secret references, including `exec://` and `keychain://` helpers. Pass `--no-resolve` to skip all secret resolution.

> **Display safety:** `cvkeharness config show` masks `exec://` arguments as `exec://.../helper [N arguments hidden]`, never prints resolved secret values or lengths, and displays `env://`, `file://`, and `keychain://` references without resolving them.

## Operator lists

`security.lists` accepts 8 optional string lists (maximum 256 entries per list, 256 UTF-8 bytes per entry):

- `services.allow` / `services.deny` — service unit or label names allowed or denied for `service_manage`. Use an exact name or a trailing `*` prefix match. Linux also checks aliases against the deny list.
- `compose.allow_privileged` — Compose service names permitted to set `privileged: true`.
- `compose.allow_host_namespaces` — Compose service names permitted to use host PID/network/IPC namespaces.
- `compose.allow_cap_add` — Linux capability names permitted in `cap_add`.
- `compose.allow_host_mounts` — Exact host paths exempt from the ordinary path gate for bind mounts, volume devices, and Compose secret/config file sources. An explicit entry can expose otherwise protected paths.
- `compose.allow_devices` — Host device paths permitted in `devices:`.
- `compose.allow_project_roots` — Exact absolute project directories eligible for the system-tree bind-mount exception. An eligible project under `/opt`, `/srv`, or `/var` can bind-mount paths strictly within its own directory. Other projects can still run with the ordinary bind-mount rules.

## Complete example

```yaml
version: 2

connections:
  main:
    name: OpenAI Primary
    provider: openai
    api_key: env://OPENAI_API_KEY
  anthropic:
    name: Anthropic Fast
    provider: anthropic
    api_key: file:///home/ops/.cvkeharness/anthropic.key

models:
  primary:
    connection: main
    model: gpt-5
  fast:
    connection: anthropic
    model: claude-haiku-4-5

security:
  version: 2
  profile: reasonable
  overrides:
    limits.timeout_seconds: 45
  lists:
    services.allow:
      - nginx.service
    compose.allow_project_roots:
      - /srv/apps/my-project

sandbox: preferred
env_passthrough: []

scheduler:
  approvals_per_run: 5
  probe_runs_per_hour: 3
  tokens_per_run: 100000
  tokens_per_hour: 300000

notifications:
  webhook:
    url: https://alerts.example.internal/cvkeharness
    secret_ref: env://CVKE_WEBHOOK_SECRET

tools:
  tavily_api_key: env://TAVILY_API_KEY

target:
  id: app-staging-01
  environment: staging

taint:
  untrusted_roots:
    - /srv/third-party-repos

recovery:
  roots:
    - /etc/nginx/conf.d
  max_files: 50
  max_bytes: 16777216
```

## ChatGPT subscription (`provider: codex`)

A `codex` connection uses your ChatGPT subscription instead of an API key:

```yaml
connections:
  chatgpt:
    provider: codex
models:
  primary:
    connection: chatgpt
    model: gpt-6.2-sol
```

- Sign in from the terminal UI: open **Config › Connection**, choose **ChatGPT plan** and press `Enter` on **Sign-in**. This runs `codex login`, so the Codex CLI must be installed. You can also run `codex login` yourself and choose **Sign in with ChatGPT**. See [Using a ChatGPT plan](tui.md#using-a-chatgpt-plan).
- CvkeHarness reads the login from `$CODEX_HOME/auth.json`, or `~/.codex/auth.json` when `CODEX_HOME` is unset, each time it calls the model. The file must be a regular file you own with mode `0600` or `0400`. `CODEX_HOME` must be an absolute path to a directory named `.codex`.
- The terminal UI lists the models from `models_cache.json` in the same folder. You must own the file, and no other user may be able to write to it. Without it, type the model ID.
- The connection takes no `api_key` and no `base_url`; both are refused.
- CvkeHarness never copies, stores, or refreshes the login. When the access token expires, run `codex` once so the Codex CLI refreshes it.
- Which model IDs work depends on your subscription; the ID above is an example.
- Not available on Windows.
- `cvkeharness doctor` reports whether the login is present, in ChatGPT mode, and when it expires.

## Troubleshooting

- **`inline plaintext secret is not allowed`:** Paste the key on **Config › Connection** (which stores an owner-only file under `~/.cvkeharness/keys/`), or move the key into an environment variable (`env://VAR`) or an owner-only file (`file:///abs/path`).
- **`field ... not found in type`:** v2 rejects unknown YAML keys. Remove v1 keys (such as `llm_judge`, `reuse_this_session`, or old nested model blocks) and check the table above.
- **Permission errors on Unix:** Set the config directory to `0700`, `config.yaml` to `0600`, and ordinary secret files to `0600` or `0400`. Check the ownership and permissions of their ancestor directories.
- **`unknown YAML field auth_file`:** a `codex` connection has no `auth_file` field; remove it. The login is always read from `$CODEX_HOME/auth.json` or `~/.codex/auth.json`.
- **`run codex login`:** the Codex CLI login is missing, expired, in API-key mode, or was rejected. Run `codex login` and choose Sign in with ChatGPT (or run `codex` once to let it refresh), then retry. `cvkeharness doctor` shows the login's state.
- **Inspecting without running helpers:** In the TUI, **4 Config** checks `env://` and `file://` references by default and waits for `v` before running `exec://` or `keychain://` helpers. From the CLI, run `cvkeharness doctor --no-resolve` to skip all secret resolution.
