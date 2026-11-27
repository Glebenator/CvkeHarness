# Recovery System

The recovery system prepares immutable manifests, captures private backups before touching files or services, validates outcomes, and restores prior state deterministically without relying on an LLM.
It works on **Linux** (file operations, NGINX, Btrfs snapshots, managed SSH port changes, and fleet rollouts) and **macOS** (file operations, NGINX, and fleet rollouts), and is unsupported on Windows.
You can operate recovery from `cvkeharness recovery` (with zero model or provider dependencies), from the TUI **3 Jobs** tab, or through the `recovery_manage` and `recovery_fleet` agent tools.

## Recovery workflow

Every local recovery operation follows the same explicit phases:

1. **Prepare (`recovery prepare`):** Validates paths against `recovery.roots` and protected path rules, checks impact budgets and free disk space, captures private backups under `~/.cvkeharness/recovery/`, and journals an immutable manifest with a SHA-256 `digest` bound to your host identity and `policy_hash`. Status: `ready`.
2. **Inspect (`recovery inspect <id>`):** Review the exact manifest, file fingerprints, checks, and digest.
3. **Apply (`recovery apply <id>`):** Re-verifies every pre-condition and digest, shows an Effect Card (or accepts `--confirm <digest>` for scripted use; `--confirm` never bypasses a policy `deny`), applies changes, and journals `committed` (or rolls back / records `outcome_unknown` on interruption).
4. **Reconcile (`recovery reconcile <id>`):** If a process crashed mid-apply, transitions an interrupted operation into an explicit recoverable state without mutating target files.
5. **Recover (`recovery recover <id>`):** Deterministically restores unchanged outputs from private backups (refusing to clobber files that were modified externally after apply).

> **Emergency escape hatch:** If `~/.cvkeharness/config.yaml` is missing or broken, pass `--state ~/.cvkeharness/state.db` to `cvkeharness recovery` to inspect and restore existing operations without loading `config.yaml`.

## Configuration (`recovery:` in `config.yaml`)

Recovery is disabled until you add a `recovery:` block to `~/.cvkeharness/config.yaml`. Model tool arguments can never widen `roots` or raise impact limits.

```yaml
recovery:
  roots:
    - /etc/nginx/conf.d
    - /srv/app/config
  max_repair_attempts: 2   # 1..3 (default 2)
  max_files: 100           # 1..10000 (default 100)
  max_bytes: 33554432      # 1..1 GiB (default 32 MiB)
  max_file_bytes: 8388608  # <= max_bytes (default 8 MiB)
  max_age_seconds: 900     # 1..86400 (default 900s / 15m)
  min_free_bytes: 16777216 # 0..1 TiB (default 16 MiB)
```

### File operation rules
- Roots must be clean absolute paths (never `/`). Protected system/credential paths, symlinks escaping roots, hardlinks, special mode bits, unsupported ACLs or extended attributes, and non-regular files are refused. On macOS, recovery tolerates `com.apple.provenance` and may discard it when replacing or restoring a file.
- `cvkeharness recovery prepare --request changes.json` accepts a strict JSON document (`changes: [{action: "replace"|"create"|"delete", path, content, expected_sha256, mode}]`, optional `service` or `ssh_service`).
- In the local CLI, your current shell directory acts as the session working directory: mutating files outside it adds `commands.unknown` (which `extra_strict` denies unless you `cd` into the target directory or adjust policy).

## Typed NGINX service transactions

Configure an already-running NGINX master started as `<binary> -p <prefix> -c <config_path>` under `recovery.services:` (`config_path` and `pid_file` must be distinct paths inside the dedicated service `prefix`):

```yaml
recovery:
  roots:
    - /srv/nginx
  services:
    - name: edge-nginx
      binary: /usr/sbin/nginx
      prefix: /srv/nginx
      config_path: /srv/nginx/nginx.conf
      pid_file: /srv/nginx/nginx.pid
      health_url: http://127.0.0.1:8080/healthz
      health_status: 200
      health_sha256: "<64-hex-sha256-of-expected-body>"
      timeout_seconds: 5
      certificate_directories:
        - /etc/letsencrypt/live
        - /etc/letsencrypt/archive
      content_directories:
        - /srv/www
      log_directories:
        - /var/log/nginx
      upstream_sockets:
        - /run/php/php-fpm.sock
      trusted_owners:
        - www-data   # On macOS static (CGO_ENABLED=0) builds, use numeric UIDs (e.g. "70")
      resource_limits:
        max_workers: 4
        max_connections_per_worker: 4096
        max_total_connections: 8192
        max_resident_workers: 8
        descriptor_reserve: 64
```

Key NGINX safeguards:
- **Strict grammar allowlist:** Supports production HTTP reverse proxies and static sites (upstreams, proxy/FastCGI passes, TLS, rate limits, maps, rewrites, regex/nested locations, includes inside `prefix`). Refuses code execution/modules (`load_module`, lua/perl/js/njs/mruby), process control (`env`, `working_directory`, `ssl_engine`, rlimits), `stream`/`mail`, variables in file paths or upstream hosts, and container engine sockets.
- **Reference verification:** Every certificate, content directory, log path, and Unix socket is resolved through symlinks at `prepare` and re-verified before `nginx -t` and reload. Directories must be owned by `root`, the executor, or (for sockets/content only) `trusted_owners`, and never group- or world-writable.
- **Worker-proven health check:** Both installed and candidate configs must expose a fixed `location = <health path>` with `add_header X-Cvke-Worker $pid always;` so reload verifies new workers are actually serving traffic, plus fresh CPU/worker/descriptor headroom checks.
- **macOS static build note:** If `cvkeharness` is built with `CGO_ENABLED=0` on macOS, Go's `os/user.Lookup` cannot resolve Open Directory usernames; list numeric UIDs (for example `"70"`) in `trusted_owners`.

List configured NGINX instances with `cvkeharness recovery services`.

## Native Btrfs checkpoints (Linux only)

Configure dedicated Btrfs subvolumes under `recovery.snapshots:` (each `store` must be `<parent-of-path>/.cvkeharness-snapshots`; max 10,000 entries and 1 GiB logical bytes):

```sh
cvkeharness recovery snapshot targets
cvkeharness recovery snapshot prepare <target-name>
cvkeharness recovery apply <checkpoint-id>
cvkeharness recovery snapshot restore-prepare <checkpoint-id> --checkpoint-digest <digest>
cvkeharness recovery apply <restore-op-id>
```

Snapshot targets cannot overlap `~/.cvkeharness`, credential/VCS directories, system paths (`/etc/passwd`, `/proc`, `/sys`, `/dev`, `/boot`), the running binary, or configured service/SSH/fleet executables.

## Managed SSH port changes (Linux only)

Configure a dedicated supervisor-owned OpenSSH instance under `recovery.ssh_services:` (up to 16 instances; `timeout_seconds` 1..5, `confirmation_seconds` 15..300). Only the listening `Port` (an unprivileged port ≥ 1024) may change; authentication, host keys, accounts, and forwarding directives remain pinned.

```sh
cvkeharness recovery ssh services
cvkeharness recovery ssh supervise <service-name>
cvkeharness recovery prepare --request ssh-port.json   # sets "ssh_service": "<service-name>"
cvkeharness recovery apply <operation-id>
# Verify connectivity on the new port, then confirm before the dead-man timer reverts:
cvkeharness recovery ssh confirm <operation-id> --confirm <digest>
```

## Fleet rollouts (`recovery fleet` and `recovery_fleet`)

Fleet coordinates one pre-prepared file or NGINX operation per distinct remote target, dispatched serially over SSH with inter-host health gates and explicit reverse-order recovery.

### 1. Prepare each target host

On each target host:
1. Run `cvkeharness recovery identity` to print its 64-hex executor identity (`target`).
2. Configure `recovery.roots` (and `recovery.services` if managing NGINX) in the target's `~/.cvkeharness/config.yaml`.
3. **Explicitly delegate remote mutations** in the target's `~/.cvkeharness/config.yaml`:

```yaml
security:
  version: 2
  profile: reasonable
  overrides:
    remote.mutations: allow
```

> **Important:** Target-side `fleet-dispatch` has no local interactive operator. If `remote.mutations` is `ask` (the default in `reasonable`), `fleet-dispatch` refuses `prepare`, `apply`, and `recover` with **`local_approval_required`** (asking you to either set `remote.mutations: allow` on the target or confirm locally on the target with `cvkeharness recovery apply|recover <id> --confirm <digest>`). If any effect of the operation is `deny` under the target's policy (for example `filesystem.overwrite: deny` under `extra_strict`), `fleet-dispatch` refuses with **`policy_denied`**.

4. Generate the `authorized_keys` forced-command line on the controller and install it on the target:

```sh
cvkeharness recovery fleet enroll-snippet \
  --key /path/to/controller-ed25519.pub \
  --binary /usr/local/bin/cvkeharness \
  --from 192.0.2.5/32
```

This binds the SSH key to `command="/usr/local/bin/cvkeharness recovery fleet-dispatch"` with `restrict` options. Because OpenSSH invokes forced commands through the target account's login shell, **use a dedicated account whose home directory is outside `recovery.roots`**.

### 2. Configure the controller

On the controller, place the dedicated SSH private key and `known_hosts` file inside `~/.cvkeharness/` (required so recovery protects them) and configure `recovery.fleet:`:

```yaml
recovery:
  fleet:
    limits:
      max_hosts: 4
      max_files: 100
      max_bytes: 33554432
      max_services: 2
      max_repair_attempts: 2
      max_age_seconds: 900
    hosts:
      - name: web-01
        address: 192.0.2.10          # Literal IP required
        port: 22
        user: cvke-fleet
        expected_target: "<64-hex-identity-from-web-01>"
        ssh_binary: /usr/bin/ssh
        identity_file: /home/ops/.cvkeharness/fleet/id_ed25519
        known_hosts_file: /home/ops/.cvkeharness/fleet/known_hosts
        timeout_seconds: 15
```

### 3. Execute a fleet rollout

```sh
cvkeharness recovery fleet hosts
cvkeharness recovery fleet prepare --request batch.json
cvkeharness recovery fleet inspect <batch-id>
cvkeharness recovery fleet apply <batch-id>
# If interrupted or a host fails:
cvkeharness recovery fleet reconcile <batch-id>
cvkeharness recovery fleet recover <batch-id>
```

Additional fleet commands: `cvkeharness recovery fleet list`, plus read-only remote diagnostics `cvkeharness recovery fleet diag-fingerprint`, `cvkeharness recovery fleet diag-service`, and `cvkeharness recovery fleet diag-logs`.

## Exact decimal calculator (`recovery calculate`)

`cvkeharness recovery calculate --request calc.json` performs exact decimal arithmetic, unit conversion, and explicit integer rounding offline without loading config or state (CLI-only; not registered as an LLM tool in v2).

## Troubleshooting

- **Fleet SSH failed or disconnected:** Fleet transport errors report the operation and failure without remote stderr. Inspect the SSH and executor logs on the target for details.
- **`local_approval_required` from fleet target:** The target's `remote.mutations` is `ask`. Set `security.overrides.remote.mutations: allow` on the target to delegate to enrolled controllers, or run `cvkeharness recovery apply <id> --confirm <digest>` directly on the target.
- **`policy_denied` from fleet target:** The target's own security policy denies one of the operation's effects (note that fleet targets evaluate with no working directory, so file edits emit `commands.unknown` and `filesystem.*`). Check `cvkeharness policy show` on the target.
- **`executor identity does not match --expect-target` (`target_mismatch`):** Verify `expected_target` in the controller's `recovery.fleet.hosts` matches `cvkeharness recovery identity` on that host.
- **`trusted owner ... cannot be resolved on this host` on macOS:** Replace usernames in `recovery.services[].trusted_owners` with numeric UIDs when running a static (`CGO_ENABLED=0`) macOS binary.
- **`Approval requires a terminal` on `recovery apply`/`recover`:** Run on an interactive terminal, or inspect the operation first and pass `--confirm <exact-digest>`.
