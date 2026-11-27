# Tools Reference

CvkeHarness registers 13 typed and general tools by default (15 when `tools.tavily_api_key` is set), each implementing deterministic argument validation and pre-execution effect classification.
Routine local reads run in **Tier A** confinement (Landlock + seccomp on Linux; Seatbelt on macOS), while mutating or unconfined calls require approval and run in **Tier B** with a minimal secret-scrubbed environment.
Under every profile except `minimal`, only verified reads (all effects `commands.read`, from a read-only tool or read action, or a verified dry run) run without a prompt; any other call the policy allows still needs one single-use approval at its Effect Card's tier, and unattended runs queue it. `minimal` (meant for disposable machines and labs) runs the changes it allows without asking, except in a tainted session, for scheduled changes, for irreversible changes on a PROD target and for critical system paths (see [security-profiles.md](security-profiles.md)).
Prefer typed tools over `shell` whenever available — typed tools provide structured Effect Cards, narrower validations, and cleaner recovery paths.

## Read-only local tools

### `file_read`
- **Platforms:** Linux, macOS, Windows.
- **What it does:** Reads bounded byte/line slices of regular text files (default line/byte caps bound output to policy `limits.output_bytes`).
- **What is refused and why:**
  - Protected and credential paths (`~/.cvkeharness`, `~/.ssh`, `~/.aws`, `~/.kube`, `~/.gnupg`, keychains, `.env` secrets, private keys), token-bearing startup files (shell rc/profile/environment files, X session files, `.gitconfig`, `.config/git`, a repository's `.git/config`), `/proc`, and `/sys` when protection settings are on. Other startup files (systemd user units, LaunchAgent plists, git hooks, `.git/HEAD`) are readable; no tool writes any of them.
  - Symlinks resolving into protected locations, binary/non-regular files, and paths containing hidden control characters.
- **Taint:** Reading logs (`/var/log`, `/Library/Logs`, `*.log`), shared temp dirs (`/tmp`, `/var/tmp`, `/dev/shm`), other-owned or group/world-writable files/trees, or paths under `taint.untrusted_roots` taints the session.

### `file_search`
- **Platforms:** Linux, macOS, Windows.
- **What it does:** Bounded recursive file and content search (preferred over `find` or `rg` in `shell`).
- **What is refused and why:** Skips and refuses protected directories, credential files, `.git/`, and symlink loops; respects bounded result and byte caps.
- **Taint:** Applies the same path taint rules as `file_read` to every matched file.

### `log_inspect`
- **Platforms:** Linux (`journalctl` + log files); macOS and Windows (log files only).
- **What it does:** Reads bounded recent entries from the systemd journal (by unit/priority/time window) or from log files.
- **What is refused and why:** Refuses protected/credential paths, invalid unit names, and unbounded reads.
- **Taint:** **Always taints the session** (`log` / `journal`), because log content can contain attacker-controlled input.

### `service_inspect`
- **Platforms:** Linux (`systemctl`), macOS (`launchctl`).
- **What it does:** Inspects service status, configuration, or unit state (`status`, `is-active`, `is-enabled`, `list`, etc.).
- **Platform confinement rules:**
  - **Linux:** runs in Tier A confinement.
  - **macOS:** `launchctl` cannot execute inside Seatbelt. In interactive `sandbox: preferred` mode, `service_inspect` prompts for **UNCONFINED** approval; in `sandbox: required` or any unattended/scheduled job, it is **refused**.
- **Taint:** `status` output taints the session (because it embeds recent log lines).

## Mutating DevOps tools (Tier B)

Every call of these tools that is not a dry run (`package_manage plan`) needs an approval, even under `less_strict` where the policy allows it; `compose_manage plan` also asks, because it contacts registries (`network.outbound`). Under `minimal` the calls the policy allows run without asking unless a floor holds (see [security-profiles.md](security-profiles.md)); `system_cron_manage` `add`/`update`/`remove` always asks.

### `service_manage`
- **Platforms:** Linux (`systemd`), macOS (`launchctl`).
- **What it does:** Performs `start`, `stop`, `restart`, `reload`, `enable`, and `disable` on named host services.
- **Effects & policy:** Emits `system.service_changes` (and `system.privilege_escalation` when `sudo -n` is needed). Honors `security.lists.services.allow` and `security.lists.services.deny`.
- **What is refused and why:** Invalid or shell-metacharacter unit names, services listed in `services.deny`, services outside `services.allow` when an allowlist is set, and critical/protected system units.

### `package_manage`
- **Platforms:** Linux (`apt`, `dnf`, `apk`), macOS (`brew`).
- **What it does:** Inspects, installs, upgrades, or removes OS packages. On Linux systems with Btrfs, supports optional pre-change Btrfs snapshots.
- **Effects & policy:** Emits `system.package_changes` and `network.outbound` (plus `system.privilege_escalation` when elevated).
- **What is refused and why:** Arbitrary shell arguments, invalid package names, and unapproved repositories/flags.
- **Limits & taint:** Pre-change Btrfs snapshots require Btrfs snapshot privileges, and restoring a root snapshot is manual. Package transaction transcripts **taint the session** because post-install output can include third-party text.

### `compose_manage`
- **Platforms:** Linux, macOS (Docker Compose / Podman Compose).
- **What it does:** Inspects Compose projects, resolves and pins mutable image tags to immutable digests at review time, renders diffs on the Effect Card, and runs `up`, `down`, `restart`, `pull`, `logs`, etc.
- **Effects & policy:** Emits `remote.container_changes` (plus `filesystem.delete` when removing volumes/containers, and `network.outbound` on pulls). Stateful volume/container removals escalate to **Tier 2**.
- **Operator allowlists (`security.lists`):**
  - `compose.allow_project_roots` — required project directory prefixes when set.
  - `compose.allow_privileged`, `compose.allow_host_namespaces`, `compose.allow_cap_add`, `compose.allow_host_mounts`, `compose.allow_devices` — dangerous Compose features are **refused by default** unless explicitly listed here.
- **`.env` rules and refusals:**
  - `.env` files must be real regular files (no symlinks, FIFOs, or escapes outside the project root).
  - `.env` (and an `include` `env_file`) **may not set** `COMPOSE_*`, `DOCKER_*`, or `BUILDKIT_*` keys that select the project, files, profiles, engine or platform (`COMPOSE_FILE`, `COMPOSE_PROFILES`, `COMPOSE_ENV_FILES`, `COMPOSE_REMOVE_ORPHANS`, `DOCKER_HOST`, `DOCKER_CONTEXT`, `DOCKER_CONFIG`, `DOCKER_TLS*`, `DOCKER_CERT_PATH`, `DOCKER_DEFAULT_PLATFORM`, ...). Accepted: `COMPOSE_PROJECT_NAME` equal to the reviewed project (the directory name), and the tuning variables `COMPOSE_ANSI`, `COMPOSE_HTTP_TIMEOUT`, `COMPOSE_IGNORE_ORPHANS`, `COMPOSE_MENU`, `COMPOSE_PARALLEL_LIMIT`, `COMPOSE_PROGRESS`, `COMPOSE_STATUS_STDOUT`, `BUILDKIT_PROGRESS`, `DOCKER_CLI_HINTS`.
  - Referenced files (`include`, `extends`, `env_file`, `label_file`) must be spelled relative to the project directory. Compose resolves the project from a private `0700` snapshot of the verified bytes of the compose file and every referenced file (under `~/.cvkeharness/compose-snapshots`, removed after each review or run), so swapping a file for a symlink to a credential file during the call cannot make Compose read it; bind mounts, build contexts and secret/config files keep their real host paths.
  - Values shorter than 4 characters are **not masked** by the `.env` masker.
  - Passing `DOCKER_HOST`, `DOCKER_CONTEXT`, or `DOCKER_CONFIG` via `env_passthrough` makes `compose_manage` trust that container daemon/config.
  - Bind mounts targeting protected paths, `$HOME`, or shell startup files are refused.

### `web_search` and `web_fetch`
- **Platforms:** Linux, macOS, Windows (registered only when `tools.tavily_api_key` is set in `config.yaml`).
- **What they do:** `web_search` queries Tavily; `web_fetch` downloads bounded text from public `http://`/`https://` URLs.
- **Effects & policy:** Emits `network.outbound` (`ask` under `reasonable`). Not a verified read, so every call is approved once even where the policy allows network access; unattended runs queue it.
- **What is refused and why:** `web_fetch` enforces strict SSRF checks on the initial URL and every redirect target — loopback (`127.0.0.0/8`, `::1`), RFC 1918 private networks, link-local, cloud metadata endpoints (`169.254.169.254`), and non-HTTP(S) schemes are refused.
- **Taint:** **Always taints the session** (`web`).

### `shell`
- **Platforms:** Linux, macOS, Windows.
- **What it does:** Parses commands with both **Bash** and **POSIX** parsers (`shell-ast-v2`), classifies every command, wrapper (`env`, `timeout`, `nohup`, `xargs`, `sudo`, nested `sh -c`), redirection, and path operand, and runs either:
  - **Direct-exec Tier A read subset** (no shell interpreter spawned): simple pipelines of strictly allowlisted flags for `ls`, `cat`, `head`, `tail`, `wc`, `grep`, `df`, `du`, `stat`, `file`, `pwd`, `uname`, `hostname`, `whoami`, `id`, `uptime`, `free`, `date`, `ps` (Linux only in Tier A), `sort`, `uniq`, `cut`, `tr`, `printf`, `echo` (`-n` only), plus restricted read-only `find` and `git` (`branch --list`, `remote -v`, `rev-parse`, `ls-files`, `log`, `show`, `diff --cached`).
  - **Human-approved Tier B execution:** runs under `/bin/sh` (when POSIX and Bash parses match) or system-owned Bash ≥ 4 (for Bash-only syntax). Commands outside the read subset **always require approval**, except under `minimal` (`approval.allowed_changes: run`), where a change whose every effect the policy allows runs without one unless a floor holds.
- **What is refused and why:**
  - Invalid UTF-8 or hidden control/bidi/format characters.
  - Commands exceeding `limits.command_bytes` or `limits.command_segments`.
  - Bash/POSIX parse differentials (e.g., ambiguous syntax parsed differently by `sh` vs `bash`).
  - `rg` is excluded from the direct-exec subset (use `file_search`).
  - `ps` environment flags (`ps e`, `ps -E`, `ps --env`) emit `data.credential_access`.
  - On macOS, `ps` cannot run inside Seatbelt and requires UNCONFINED approval.
  - Globs or recursive `find`/`du`/`ls` targeting `$HOME` or protected paths are refused or escalated to `commands.unknown`.

## Other typed tools

- **`system_cron_manage`** — OS crontab management; see [system-cron.md](system-cron.md).
- **`memory_recall` / `memory_remember`** — target-scoped operational memory; see [memory.md](memory.md). `memory_remember` is not a read: each write is approved once.
- **`recovery_manage` / `recovery_fleet`** — journaled local and fleet recovery; see [recovery.md](recovery.md). `list`, `inspect` (and the other journal and host listings) and the local `prepare` dry run run with no prompt; `apply`, `recover` and every call that opens an SSH session need an approval.

## Troubleshooting

- **`web_search` and `web_fetch` are missing:** Set `tools.tavily_api_key` in `~/.cvkeharness/config.yaml` (using a `secret_ref` such as `env://TAVILY_API_KEY`).
- **`shell` command refused with `Bash and POSIX parse the command differently`:** Simplify quoting or syntax so POSIX `sh` and Bash agree, or use a typed tool instead.
- **`compose_manage` refuses a valid Compose file:** Check whether the stack uses `privileged`, host namespaces, `cap_add`, host mounts, or devices, and allowlist only what is required under `security.lists.compose.*`, or check `.env` for disallowed `COMPOSE_*`/`DOCKER_*`/`BUILDKIT_*` keys.
- **`file_read` refuses a file inside my repo:** Check whether the path is inside `.git/`, matches a credential filename pattern (e.g. `.env`, `*.pem`, `*.key`), or is a symlink pointing into a protected directory.
