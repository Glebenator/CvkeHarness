# Tools Reference

CvkeHarness registers nine base tools and adds optional tools as configured: setting `target` adds two operational memory tools, opening a configured `recovery` engine adds two recovery tools on Linux or macOS, and a resolvable `tools.tavily_api_key` adds two web tools (`cvkeharness safety inventory` checks the registry with memory and recovery fixtures, with and without Tavily). Each tool validates arguments and classifies effects before execution.
Eligible read subprocesses use **Tier A** confinement (Landlock on Linux, with seccomp on `amd64` and `arm64`, and Seatbelt on macOS). In-process reads use guarded file access. **Tier B** subprocesses use a minimal, secret-scrubbed environment.
With `approval.allowed_changes: ask`, verified reads can run without prompting. Other policy-allowed calls need a single-use approval. Scheduled jobs queue these requests, while `run --unattended` skips them. The `minimal` profile sets `approval.allowed_changes: run`. An override can enable this mode in another profile. Taint, scheduling changes, irreversible changes on PROD targets, and critical system paths have approval floors. See [security profiles](security-profiles.md). Under the `auto` profile, a sandbox and a reviewer model take most of these decisions; see [The `auto` profile](security-profiles.md#the-auto-profile). Typed tools offer narrower validation and, when supported, structured review and recovery.

## Read-only local tools

### `file_read`
- **Platforms:** Linux, macOS, Windows.
- **What it does:** Reads line ranges or tails of regular text files. `max_bytes` limits content and `limits.output_bytes` caps the full result.
- **What is refused and why:**
  - Protected and credential paths (`~/.cvkeharness`, `~/.ssh`, `~/.aws`, `~/.kube`, `~/.gnupg`, `~/.config/gh`, keychains, `.netrc`, `.npmrc`, `.pypirc`, `.env` secrets, private keys), token-bearing startup files (shell rc/profile/environment files, X session files, `.gitconfig`, `.config/git`, `.curlrc`, `.wgetrc`, a repository's `.git/config` and `.git/config.*`), and Linux kernel pseudo-filesystems such as `/proc` and `/sys`. Other startup files, such as systemd user units, LaunchAgent plists, Git hooks, and `.git/HEAD`, can be read.
  - Symlinks resolving into protected locations, binary, hard-linked or non-regular files, and paths containing hidden control characters.
- **Taint:** Reading logs, known shared temp paths, or paths under `taint.untrusted_roots` taints the session. Linux and macOS also check file and ancestor ownership and group/world write permissions. Windows skips ownership and write-permission taint checks.

### `file_search`
- **Platforms:** Linux, macOS, Windows.
- **What it does:** Bounded recursive file and content search (preferred over `find` or `rg` in `shell`).
- **What is refused and why:** Refuses protected and credential roots. The recursive walk skips protected entries, token-bearing startup files and Git config, symlink entries, and binary or oversized files. Depth, time, scan bytes, and results are bounded.
- **Taint:** Applies the same path taint rules as `file_read` to files whose matched lines are shown.

### `log_inspect`
- **Platforms:** Linux (`journalctl` and files under `/var/log`) and macOS (files under `/var/log`). The default file root has no drive on Windows, so use `file_read` for Windows log files.
- **What it does:** Reads bounded recent entries from the systemd journal (by unit/priority/time window) or from log files.
- **What is refused and why:** Refuses protected/credential paths, invalid unit names, and unbounded reads.
- **Taint:** **Always taints the session** (`log` / `journal`), because log content can contain attacker-controlled input.

### `service_inspect`
- **Platforms:** Linux (`systemctl`), macOS (`launchctl`).
- **What it does:** Inspects service status, configuration, or unit state (`status`, `show`, `is_active`, and `list_units`).
- **Platform confinement rules:**
  - **Linux:** runs in Tier A when available. Without it, `preferred` requires UNCONFINED approval and `required` refuses.
  - **macOS:** `launchctl` cannot operate inside Seatbelt. Interactive `sandbox: preferred` requires **UNCONFINED** approval. `sandbox: required` and unattended jobs refuse the call.
- **Taint:** `status` output taints the session (because it embeds recent log lines).

## Mutating DevOps tools (Tier B)

With `approval.allowed_changes: ask`, mutations require approval. `package_manage plan` runs the package manager unconfined, so it is not a verified read: it needs approval under the default policy, its review runs nothing until then, and with the sandbox required it runs only with an approval. `compose_manage plan` needs approval under the default policy, and approving it is what lets it contact registries to resolve image tags. Crontab mutations always have an approval floor.

### `service_manage`
- **Platforms:** Linux (`systemd`), macOS (`launchctl`).
- **What it does:** Performs `start`, `stop`, `restart`, `enable`, and `disable` on named services. Linux also supports `reload` and `daemon-reload`.
- **Effects & policy:** Emits `system.service_changes` (and `system.privilege_escalation` when `sudo -n` is needed). Honors `security.lists.services.allow` and `security.lists.services.deny`.
- **What is refused and why:** Invalid or shell-metacharacter unit names, services listed in `services.deny`, services outside `services.allow` when an allowlist is set, and critical/protected system units.

### `package_manage`
- **Platforms:** Linux (`apt`, `dnf`), macOS (`brew`).
- **What it does:** Plans, installs, upgrades, or removes OS packages. Linux mutations can optionally checkpoint a writable Btrfs root subvolume before applying when recovery is configured and can save the snapshot.
- **Effects & policy:** `plan` emits `commands.read` and `commands.unknown` (the dry run runs unconfined), and `network.outbound` for DNF and Homebrew, which may refresh metadata. Mutations emit `system.package_changes`. APT and DNF mutations also emit `system.privilege_escalation`. Package managers can make network requests during these operations.
- **What is refused and why:** Arbitrary flags, invalid package names, unsupported dry-run output, and protected package removals. Package managers use their configured repositories.
- **Limits & taint:** Pre-change Btrfs snapshots require snapshot privileges. Restoring a root snapshot requires operator action. Transaction transcripts containing package manager output taint the session. Homebrew applies formula names without version pins. After a successful command, the tool checks listed keg versions and removals against the reviewed manifest and reports any mismatch or verification failure.

### `compose_manage`
- **Platforms:** Linux, macOS (Docker Compose v2).
- **What it does:** `plan` previews an update. `up` applies reviewed, digest-pinned images and checks service health. `restart` acts on named services and `stop` stops selected or all services.
- **Effects & policy:** `plan` emits `commands.read` and `network.outbound`. Mutations emit `remote.container_changes`, and `up` also emits `network.outbound`. An `up` that changes a service with writable volumes escalates to **Tier 2**.
- **Image tags:** before an approval the tool reads only local state (the compose spec, `docker compose ps`, local image inspection). It resolves a tag through its registry, with this host's registry credentials, only when the policy allows `network.outbound` without approval and the session has read no untrusted content, or when the operator approves a `plan` whose card names the registries; `up` then reuses those digests for 15 minutes. Otherwise `up` refuses a tag-only image: approve a `plan` first or pin it as `image@sha256:...`.
- **Operator allowlists (`security.lists`):**
  - `compose.allow_project_roots` — exact project directories. For an eligible project under `/opt`, `/srv`, or `/var`, this waives the system-tree bind-mount rule for sources strictly inside that project. Other protected-path checks still apply.
  - `compose.allow_privileged`, `compose.allow_host_namespaces`, `compose.allow_cap_add`, `compose.allow_host_mounts`, `compose.allow_devices` — dangerous Compose features are **refused by default** unless explicitly listed here.
- **`.env` rules and refusals:**
  - `.env` files must be real regular files (no symlinks, FIFOs, or escapes outside the project root).
  - `.env` (and an `include` `env_file`) **may not set** `COMPOSE_*`, `DOCKER_*`, or `BUILDKIT_*` keys that select the project, files, profiles, engine or platform (`COMPOSE_FILE`, `COMPOSE_PROFILES`, `COMPOSE_ENV_FILES`, `COMPOSE_REMOVE_ORPHANS`, `DOCKER_HOST`, `DOCKER_CONTEXT`, `DOCKER_CONFIG`, `DOCKER_TLS*`, `DOCKER_CERT_PATH`, `DOCKER_DEFAULT_PLATFORM`, ...). Accepted: `COMPOSE_PROJECT_NAME` equal to the reviewed project (derived from the directory name), and the tuning variables `COMPOSE_ANSI`, `COMPOSE_HTTP_TIMEOUT`, `COMPOSE_IGNORE_ORPHANS`, `COMPOSE_MENU`, `COMPOSE_PARALLEL_LIMIT`, `COMPOSE_PROGRESS`, `COMPOSE_STATUS_STDOUT`, `BUILDKIT_PROGRESS`, `DOCKER_CLI_HINTS`.
  - Referenced files (`include`, `extends`, `env_file`, `label_file`) must be spelled relative to the project directory. Compose resolves the project from a private `0700` snapshot of the verified bytes of the compose file and every referenced file (under `~/.cvkeharness/compose-snapshots`, removed after each review or run), so Compose resolves those files from reviewed bytes. Relative bind sources and secret/config files are resolved against the real project directory (an included or extended file against its own directory) before Compose sees them, `~` against your home; a host path taken from a variable (unless it starts with `/`) or another user's `~name` is refused. Every bind mount, read-only ones too, is listed on the card. For `plan` and `up`, local build contexts on targeted services are refused.
  - The Compose environment masker skips values shorter than 4 bytes and values of accepted project-name and tuning settings.
  - Passing `DOCKER_HOST`, `DOCKER_CONTEXT`, or `DOCKER_CONFIG` via `env_passthrough` makes `compose_manage` trust that container daemon/config.
  - The bind-mount gate refuses protected sources, home directories, and shell startup paths by default. An explicit `compose.allow_host_mounts` entry exempts that exact source from this gate.

### `web_search` and `web_fetch`
- **Platforms:** Linux, macOS, Windows (registered only when `tools.tavily_api_key` is set in `config.yaml`).
- **What they do:** `web_search` queries Tavily; `web_fetch` extracts bounded text from public `http://`/`https://` URLs through Tavily.
- **Effects & policy:** Emits `network.outbound` (`ask` under `reasonable`). These calls require approval under `approval.allowed_changes: ask` even when the policy allows network access. Scheduled jobs queue the request when approval is required.
- **What is refused and why:** CvkeHarness checks submitted URLs and queries for blocked localhost, internal or reserved addresses and credentials. Its Tavily API client refuses redirects. Tavily resolves and fetches the page, including any page redirects, on its side.
- **Taint:** **Always taints the session** (`web`).

### `shell`
- **Platforms:** Linux and macOS for execution. Windows has no Tier A runner or trusted POSIX shell backend.
- **What it does:** Parses commands with both **Bash** and **POSIX** parsers (`shell-ast-v2`), classifies every command, wrapper (`env`, `timeout`, `nohup`, `xargs`, `sudo`, nested `sh -c`), redirection, and path operand, and selects an execution route.
  - **Direct-exec Tier A read subset** (no shell interpreter spawned): simple pipelines of strictly allowlisted flags for `ls`, `cat`, `head`, `tail`, `wc`, `grep`, `df`, `du`, `stat`, `file`, `pwd`, `uname`, `hostname`, `whoami`, `id`, `uptime`, `free`, `date`, `ps` (Linux only in Tier A), `sort`, `uniq`, `cut`, `tr`, `printf`, `echo` (`-n` only), plus restricted read-only `find` and `git` (`branch --list`, `remote -v`, `rev-parse`, `ls-files`, `log`, `show`, `diff --cached`).
  - **Tier B execution** uses trusted fixed arguments for supported elevation and SSH forms, system-owned `/bin/sh` for supported POSIX syntax, or system-owned Bash ≥ 4 for Bash-only syntax. Policy-allowed calls outside the verified read subset require approval under `approval.allowed_changes: ask`.
  - **Project sandbox** (only under `auto`, on macOS): commands that stay inside the project run without asking, with `.git` read-only, credentials hidden and no connections to other machines.
- **`access` argument (only under `auto`):** the agent can repeat a command that the sandbox stopped. `"network"` adds network access inside the sandbox, and `"full"` runs the command unconfined. Neither runs without approval by the reviewer or by you.
- **What is refused and why:**
  - Invalid UTF-8 or hidden control/bidi/format characters.
  - Commands exceeding `limits.command_bytes` or `limits.command_segments`.
  - Bash/POSIX parse differentials (e.g., ambiguous syntax parsed differently by `sh` vs `bash`). `auto` accepts commands such as `export X=y && npm test`: it checks both readings, and the stricter one decides.
  - `rg` is excluded from the direct-exec subset (use `file_search`).
  - `ps` environment flags (`ps e`, `ps -E`, `ps --env`) emit `data.credential_access`.
  - On macOS, `ps` cannot run inside Seatbelt and requires UNCONFINED approval.
  - Globs or recursive `find`/`du`/`ls` targeting `$HOME` or protected paths are refused or escalated to `commands.unknown`.

## Other typed tools

- **`system_cron_manage`** — OS crontab management; see [system-cron.md](system-cron.md).
- **`memory_recall` / `memory_remember`** — target-scoped operational memory; see [memory.md](memory.md). `memory_remember` is not a read: writes require approval under `approval.allowed_changes: ask`.
- **`recovery_manage` / `recovery_fleet`** — journaled local and fleet recovery; see [recovery.md](recovery.md). `list`, `inspect` (and the other journal and host listings) and the local `prepare` dry run can run without a prompt when allowed. `apply`, `recover`, and calls that open an SSH session need approval under `approval.allowed_changes: ask`.

## Troubleshooting

- **`web_search` and `web_fetch` are missing:** Set `tools.tavily_api_key` in `~/.cvkeharness/config.yaml` (using a `secret_ref` such as `env://TAVILY_API_KEY`).
- **`shell` command refused with `Bash and POSIX parse the command differently`:** Simplify quoting or syntax so POSIX `sh` and Bash agree, or use a typed tool instead.
- **`compose_manage` refuses a valid Compose file:** Check whether the stack uses `privileged`, host namespaces, `cap_add`, host mounts, or devices, and allowlist only what is required under `security.lists.compose.*`, or check `.env` for disallowed `COMPOSE_*`/`DOCKER_*`/`BUILDKIT_*` keys.
- **`file_read` refuses a file inside my repo:** Check whether the path is a Git configuration file, matches a credential filename pattern (e.g. `.env`, `*.pem`, `*.key`), or is a symlink pointing into a protected directory.
