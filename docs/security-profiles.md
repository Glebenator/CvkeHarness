# Security Profiles and Policy

CvkeHarness evaluates every tool call against a deterministic security policy composed of a named profile, optional overrides, and operator lists.
Policy evaluation uses the monotonic lattice `deny > ask > allow`, and any unknown setting or empty effect set fails closed.
The effective policy compiles into a SHA-256 `policy_hash` that binds grants, scheduled job pins, recovery plans, and the daemon policy tripwire.

## Profiles

CvkeHarness ships with 5 profiles ordered from strictest to most permissive:

| Profile | Intended use | Key behavior |
| :--- | :--- | :--- |
| `extra_strict` | High-assurance inspection, untrusted hosts | Allows only local `commands.read`; asks for `remote.read`, `filesystem.create`/`append`, `system.service_changes`, `network.outbound`; denies unknown commands, scripts, overwrites, deletes, privilege escalation, packages, containers, cloud, DB destructive, cron, and credentials. |
| `reasonable` *(default)* | Everyday operations | Allows local and remote reads, file create/append; asks before unknown commands, scripts, overwrites, deletes, privilege escalation, service/package/container/cloud/cron changes, and outbound network; denies raw devices and credential access. |
| `llm_advisor` | Everyday operations with Fast-model review notes | Identical policy values to `reasonable`, plus attaches a short untrusted note from `models.fast` to interactive Effect Cards. See [llm-advisor.md](llm-advisor.md). |
| `less_strict` | Trusted dev/staging workflows | Allows scripts, overwrites, packages, containers, network, and scheduled changes; still asks before unknown commands, deletes, privilege escalation, service changes, remote mutations, cloud changes, destructive DB ops, and credential access; denies raw devices. |
| `minimal` | Heavily delegated dev environments | Allows most settings except raw devices and credential access (which still `ask`). Note: `shell` commands outside the direct-exec read subset and Tier 2 tool floors still require explicit approval. |

## Settings catalogue

Every setting is defined in `securitypolicy/` and can be customized under `security.overrides` in `~/.cvkeharness/config.yaml`.

### Decision settings (`allow`, `ask`, `deny`)

| Setting | `extra_strict` | `reasonable` / `llm_advisor` | `less_strict` | `minimal` | What it governs |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `commands.read` | `allow` | `allow` | `allow` | `allow` | Local read-only tools and the verified `shell` read subset |
| `commands.unknown` | `deny` | `ask` | `ask` | `allow` | Unclassified commands, unconfined fallback reads, critical path writes |
| `commands.scripts` | `deny` | `ask` | `allow` | `allow` | Shell scripts, interpreters (`python`, `node`, `sed`, `awk`), here-docs |
| `filesystem.create` | `ask` | `allow` | `allow` | `allow` | Creating new files or directories |
| `filesystem.overwrite` | `deny` | `ask` | `allow` | `allow` | Modifying or replacing existing files |
| `filesystem.append` | `ask` | `allow` | `allow` | `allow` | Appending to existing files |
| `filesystem.delete` | `deny` | `ask` | `ask` | `allow` | Deleting files, directories, or container storage |
| `system.privilege_escalation` | `deny` | `ask` | `ask` | `allow` | `sudo`, `su`, `doas`, `chmod`, `chown`, user/group changes |
| `system.service_changes` | `ask` | `ask` | `ask` | `allow` | Starting, stopping, restarting, reloading, enabling, disabling services |
| `system.package_changes` | `deny` | `ask` | `allow` | `allow` | Installing, upgrading, or removing packages |
| `system.raw_devices` | `deny` | `deny` | `deny` | `ask` | `/dev/*` access, `mount`, `mkfs`, `fdisk`, `wipefs` |
| `network.outbound` | `ask` | `ask` | `allow` | `allow` | `web_search`, `web_fetch`, `curl`, `wget`, package registries, control planes |
| `remote.read` | `ask` | `allow` | `allow` | `allow` | Classified remote read-only SSH commands |
| `remote.mutations` | `deny` | `ask` | `ask` | `allow` | Remote mutations, `scp`/`rsync`, fleet target delegation |
| `remote.cloud_changes` | `deny` | `ask` | `ask` | `allow` | `aws`, `az`, `gcloud`, `terraform`, `tofu`, `kubectl`, `helm` |
| `remote.container_changes` | `deny` | `ask` | `allow` | `allow` | `compose_manage`, `docker`, `podman`, `nerdctl`, `kubectl`/`helm` |
| `remote.database_destructive` | `deny` | `ask` | `ask` | `allow` | Destructive SQL (`DROP`, `DELETE`, `TRUNCATE`, `ALTER`) |
| `autonomy.scheduled_changes` | `deny` | `ask` | `allow` | `allow` | OS crontab mutations (`system_cron_manage`, `crontab`, `at`, `systemd-run`) |
| `data.credential_access` | `deny` | `deny` | `ask` | `ask` | Protected/credential paths, startup files, `/proc`/`/sys`, literal secrets, `ps` env |
| `memory.write` | *(inherits `filesystem.overwrite`)* | *(inherits `filesystem.overwrite`)* | *(inherits `filesystem.overwrite`)* | *(inherits `filesystem.overwrite`)* | Agent writes via `memory_remember` |

### Boolean protection settings

| Setting | Default (all profiles) | What it governs |
| :--- | :--- | :--- |
| `filesystem.protect_critical_paths` | `true` | Marks mutations to OS roots (`/etc`, `/usr`, `/var`, `/srv`, `/opt`, `/`, `$HOME`) as critical/unknown and protects shell startup files and `.git/` |
| `filesystem.protect_credential_paths` | `true` | Blocks reads and writes to `~/.cvkeharness`, `~/.ssh`, `~/.aws`, `~/.kube`, `~/.gnupg`, keychains, and credential filenames |

### Integer limits

| Setting | Valid range | `extra_strict` | `reasonable` / `llm_advisor` | `less_strict` | `minimal` |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `limits.command_bytes` | `256`–`65536` | `4096` | `8192` | `16384` | `32768` |
| `limits.command_segments` | `1`–`64` | `4` | `16` | `24` | `32` |
| `limits.timeout_seconds` | `1`–`3600` | `15` | `30` | `60` | `120` |
| `limits.output_bytes` | `512`–`1048576` | `4096` | `8192` | `16384` | `32768` |

## Effective policy hash and `policy show` / `policy ack`

The `policy_hash` is a 64-character hex SHA-256 digest computed over:

- `security.profile` and its shipped bundle revision,
- all sorted `security.overrides`,
- all sorted `security.lists`, and
- `taint.untrusted_roots` (when non-empty).

Inspect the active policy and its acknowledgment state:

```sh
cvkeharness policy show
```

Example output on a fresh configuration:

```text
reasonable
Effective policy hash: c8a54ba392b2fc0169c8db4b75df9056827a89fcdec319535dd7e61e6d57d361
Acknowledgment: not acknowledged
```

After you intentionally edit `security:` or `taint.untrusted_roots:` in `config.yaml`, acknowledge the new hash on an interactive terminal:

```sh
cvkeharness policy ack
```

`policy ack` displays the effective policy and old → new hash, prompts for a Tier 1 confirmation, records the MAC-signed acknowledgment for the scheduler daemon, and lists any scheduled jobs whose pins now need `cvkeharness jobs repin <id>`.

## Offline policy verification (`safety`)

Run the built-in offline verification suites at any time (no model or network access):

```sh
cvkeharness safety inventory                  # Verify tool schemas, effects, and review support
cvkeharness safety scorecard                  # Run all 252 policy corpus cases across profiles
cvkeharness safety scorecard --profile extra_strict
cvkeharness safety redteam                    # Run 139 boundary and parser-differential checks
```

Pass `--json` to any `safety` subcommand for machine-readable output.

## Troubleshooting

- **`Policy differs from the acknowledged policy`:** Review the active settings with `cvkeharness policy show` and, if expected, run `cvkeharness policy ack` on a terminal.
- **Daemon exited with code `78`:** The policy tripwire fired because `config.yaml` changed without acknowledgment (or the acknowledgment MAC failed). Run `cvkeharness policy show`, `cvkeharness policy ack`, repin affected jobs with `cvkeharness jobs repin <id>`, and restart the daemon.
- **An override still prompts for approval:** Remember that `shell` commands outside the read-only AST subset, tainted sessions, and tool approval floors (such as `system_cron_manage`) require human confirmation even if a setting is overridden to `allow`.
- **`open a terminal to acknowledge the policy`:** `cvkeharness policy ack` requires an interactive TTY on stdin and cannot be run from a non-interactive pipe or script.
