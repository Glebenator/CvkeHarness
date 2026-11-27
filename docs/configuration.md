# Configuration

CvkeHarness reads one strict YAML v2 file at `~/.cvkeharness/config.yaml` and never loads config or `.env` files from your working directory.
All credentials must be stored outside `config.yaml` and referenced with `env://`, `file://`, `exec://`, or `keychain://`.
Every unknown field or plaintext secret fails validation at load time.

## File location and permissions

- **Path:** `~/.cvkeharness/config.yaml` (inspect with `cvkeharness config path`).
- **Linux and macOS permissions:** directory `~/.cvkeharness` must be `0700` and `config.yaml` must be `0600`, owned by your user, a real non-symlink file with a single hard link, and no group- or world-writable ancestor directories.
- **Windows permissions:** CvkeHarness relies on the Windows profile ACL to protect config and secret files. It does not validate their owner or ACL. The `file://` secret resolver is unavailable on Windows.
- **Size and schema:** maximum 1 MiB, strict decoder (`KnownFields(true)`), `version: 2`.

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
| `connections.<id>.provider` | string | *(required)* | Provider driver: `openai`, `openrouter`, `anthropic`, or `lmstudio`. Any other value (including v1's `codex`) is refused when the config loads. |
| `connections.<id>.base_url` | string | Provider default | Optional API base URL override (`https://`, or `http://` for loopback hosts). Defaults: OpenRouter `https://openrouter.ai/api/v1`, LM Studio `http://localhost:1234/v1`. |
| `connections.<id>.api_key` | SecretRef | `""` | Credential reference (`env://`, `file://`, `exec://`, `keychain://`). Required for `openai`, `openrouter`, `anthropic`; optional for `lmstudio`. |
| `models.primary.connection` | string | *(required)* | Key under `connections:` used by the main agent loop. |
| `models.primary.model` | string | *(required)* | Provider model identifier for the main agent loop. |
| `models.fast.connection` | string | `models.primary.connection` | Optional connection for the Fast model (used by `llm_advisor` approval notes). Falls back to `models.primary` when omitted. |
| `models.fast.model` | string | `models.primary.model` | Optional model ID for the Fast model. |
| `security.version` | int | `2` | Security schema version. Must be `2`. |
| `security.profile` | string | `reasonable` | One of `extra_strict`, `reasonable`, `llm_advisor`, `less_strict`, `minimal`. See [security-profiles.md](security-profiles.md). |
| `security.overrides` | map | `{}` | Per-setting overrides (e.g. `remote.mutations: allow`, `limits.timeout_seconds: 60`). |
| `security.lists` | map | `{}` | Operator allow/deny lists for services and Compose (see [Operator lists](#operator-lists)). |
| `sandbox` | string | `preferred` (interactive) | `preferred` or `required`. There is no `off` mode. Unattended runs (`run --unattended` and scheduled jobs) always force `required`. |
| `env_passthrough` | list of string | `[]` | Extra environment variable names passed to Tier B subprocesses. Rejects `LD_*`, `DYLD_*`, `GIT_*`, shell startup hooks, harness-managed vars (`PATH`, `HOME`, `TMPDIR`, etc.), and any `env://` secret variable. |
| `scheduler.approvals_per_run` | int | `3` | Maximum queued approval cycles per scheduled job run. |
| `scheduler.probe_runs_per_hour` | int | `3` | Per-job UTC-hour cap on LLM diagnosis runs triggered by probe drift. |
| `scheduler.tokens_per_run` | int | `100000` | Per-run model token budget (input plus output) for every scheduled run (minimum `256` if set). |
| `scheduler.tokens_per_hour` | int | `300000` | Per-job UTC-hour model token budget for every scheduled job. |
| `notifications.webhook.url` | string | `""` | HTTP(S) endpoint for daemon notifications. Must use `https://`, except loopback addresses (`127.0.0.1`, `[::1]`, `localhost`) which may use `http://`. |
| `notifications.webhook.secret_ref` | SecretRef | `""` | Optional shared secret used to sign webhook requests with `X-Cvkeharness-Signature: sha256=<hex>`. |
| `tools.tavily_api_key` | SecretRef | `""` | When set, enables `web_search` and `web_fetch` tools. |
| `target.id` | string | `""` | Stable target identifier enrolled via `cvkeharness memory targets add`. Required to enable operational memory. |
| `target.environment` | string | `""` | Target environment label (e.g., `dev`, `staging`, `prod`). Must match the enrolled target to show as `(verified)`. |
| `taint.untrusted_roots` | list of string | `[]` | Clean absolute paths treated as untrusted sources for session taint (for example, third-party code checkouts). Folded into `policy_hash`. |
| `recovery` | object | `nil` (disabled) | Operator-configured recovery roots, impact budgets, NGINX `services`, Btrfs `snapshots`, `ssh_services`, and `fleet`. See [recovery.md](recovery.md). |

LM Studio streaming responses may end after a complete chunk with a finish reason and omit the final `[DONE]` marker. CvkeHarness accepts that form only for the LM Studio provider.

## Secret references (`secret_ref`)

Plaintext API keys and tokens in `config.yaml` are always rejected. Resolved secret values must be at least **6 bytes** long so the output masker can safely mask them without false positives.

| Scheme | Platforms | Rules and behavior |
| :--- | :--- | :--- |
| `env://VAR` | Linux, macOS, Windows | Reads environment variable `VAR`. Automatically scrubbed from every child process (including `exec://` helpers) and rejected in `env_passthrough`. |
| `file:///abs/path` | Linux, macOS (refused on Windows) | Reads a real, non-symlink, single-hard-link file owned by your user with mode `0600` or `0400` in trusted ancestor directories (max 64 KiB; trailing CR/LF trimmed). On Linux, root-owned `0400`/`0440` files inside systemd's `$CREDENTIALS_DIRECTORY` are also accepted when it is a unit directory directly under `/run/credentials/` (system manager) or `/run/user/<euid>/credentials/` (user manager). |
| `exec:///abs/path?arg=...` | Linux, macOS (refused on Windows) | Runs a trusted binary (root-owned system binary or user-owned in trusted directories) with fixed `argv` and no shell. Uses a clean Tier B environment with no `env_passthrough`, scrubbed `env://` vars, 5-second timeout, 64 KiB stdout cap, stderr discarded. Arguments that look like inline credentials are rejected. |
| `keychain://service/account` | macOS only | Reads a generic password via `/usr/bin/security` (5-second timeout, 64 KiB cap). |

> **Display safety:** `cvkeharness config show` masks `exec://` arguments as `exec://.../helper [N arguments hidden]`, never prints resolved secret values or lengths, and displays `env://`, `file://`, and `keychain://` references without resolving them.

## Operator lists

`security.lists` accepts 8 optional string lists (maximum 256 entries per list, 256 UTF-8 bytes per entry):

- `services.allow` / `services.deny` — exact service unit/label names allowed or denied for `service_manage`.
- `compose.allow_privileged` — Compose service names permitted to set `privileged: true`.
- `compose.allow_host_namespaces` — Compose service names permitted to use host PID/network/IPC namespaces.
- `compose.allow_cap_add` — Linux capability names permitted in `cap_add`.
- `compose.allow_host_mounts` — Host paths permitted in bind mounts (never protected/startup paths).
- `compose.allow_devices` — Host device paths permitted in `devices:`.
- `compose.allow_project_roots` — Clean absolute directory prefixes where `compose_manage` may run.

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
      - /srv/apps

sandbox: preferred
env_passthrough: []

scheduler:
  approvals_per_run: 3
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

## Troubleshooting

- **`inline plaintext secret is not allowed`:** Move the key into an environment variable (`env://VAR`) or a `0600` file (`file:///abs/path`).
- **`field ... not found in type`:** v2 rejects unknown YAML keys. Remove v1 keys (such as `llm_judge`, `reuse_this_session`, or old nested model blocks) and check the table above.
- **Permission errors loading `config.yaml` or `file://` secrets:** Run `chmod 700 ~/.cvkeharness && chmod 600 ~/.cvkeharness/config.yaml` and ensure no parent directory is group- or world-writable.
- **`unsupported provider "codex"` or `unknown YAML field auth_file`:** v2 has no `codex` connection kind and no `auth_file` field; switch `connections.<id>.provider` to `openai`, `anthropic`, `openrouter`, or `lmstudio` and remove `auth_file`.
- **Inspecting without running helpers:** Run `cvkeharness doctor --no-resolve` to check config structure and file permissions without executing `exec://` or `keychain://` helpers.
