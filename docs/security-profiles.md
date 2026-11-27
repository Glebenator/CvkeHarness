# Security Profiles and Policy

CvkeHarness evaluates every tool call against a deterministic security policy composed of a named profile, optional overrides, and operator lists.
Policy evaluation uses the monotonic lattice `deny > ask > allow`, and any unknown setting or empty effect set fails closed.
The effective policy compiles into a SHA-256 `policy_hash` that binds grants, scheduled job pins, recovery plans, and the daemon policy tripwire.

Under every profile except `minimal`, a policy `allow` is not an approval.
Only verified reads run with no prompt: every effect is `commands.read`, and the call is a confined `shell` read, a call of a local read-only tool (`file_read`, `file_search`, `log_inspect`, `service_inspect`, `memory_recall`), a read action of a mixed tool (`recovery_manage` `list`/`services`/`snapshot_targets`/`ssh_services`/`inspect`, `recovery_fleet` `hosts`/`list`/`inspect`), or a verified dry run (`package_manage plan`, recovery `prepare`).
Every other call the policy allows is put to the operator exactly like an `ask`, at the tier its Effect Card computes (Tier 1 for a reversible or recoverable change, Tier 2 for a destructive, stateful, irreversible, tainted or PROD one), and an unattended run queues it for approval instead of running it.

**`minimal` runs the changes it allows without asking.** It ships `approval.allowed_changes: run`: a change whose every effect the policy allows runs with no Effect Card and no grant, for the typed tools and the `shell` tool alike, attended and unattended (an unattended job still needs the tool in its pins). `minimal` is meant for disposable machines and labs only; do not select it for a host you cannot rebuild.
Every such run is audited as `tool.ran_unapproved` ("allowed by the policy (approval.allowed_changes: run), no approval") and the TUI and CLI activity line marks it `ran without approval (minimal profile)`.
An `ask` effect still asks at the card's tier and a `deny` still denies. These floors still ask even under `run`:

- **Tainted session:** once the session has read untrusted content, the taint lock asks (attended) or denies (unattended) every change, exactly as under the other profiles.
- **Scheduled changes:** `system_cron_manage` `add`/`update`/`remove` and any other `autonomy.scheduled_changes` effect (shell `crontab`, `at`, `systemd-run`) install a command that runs later, unattended.
- **Irreversible on PROD:** a change that is irreversible or whose reversibility is unknown, on a PROD or suspiciously labelled target environment. Every `shell` change has unknown reversibility, so on PROD every shell change asks.
- **Critical system paths:** a change touching `/`, `~`, a glob, or a path under `/etc`, `/usr`, `/var`, `/opt`, `/srv`, `/boot`, `/root`, `/run`, `/lib*`, `/bin`, `/sbin`, `/dev`, `/proc`, `/sys`, macOS `/System`, `/Library`, `/Applications`, `/Volumes` or `/private`.
- **Reads are not changes:** a read that is not a verified read (an unconfined fallback read, a remote `ssh` read) still asks, and unattended runs still require the sandbox for reads. A silent change runs at Tier B, exactly as an approved one would.

What else changes between profiles is which actions are denied outright, which can be approved, and the limits.

## Profiles

CvkeHarness ships with 5 profiles ordered from strictest to most permissive:

| Profile | Intended use | Key behavior |
| :--- | :--- | :--- |
| `extra_strict` | High-assurance inspection, untrusted hosts | Allows only local `commands.read`; asks for `remote.read`, `filesystem.create`/`append`, `system.service_changes`, `network.outbound`; denies unknown commands, scripts, overwrites, deletes, privilege escalation, packages, containers, cloud, DB destructive, cron, and credentials. |
| `reasonable` *(default)* | Everyday operations | Allows local and remote reads, file create/append (still approved per call unless a verified read); asks before unknown commands, scripts, overwrites, deletes, privilege escalation, service/package/container/cloud/cron changes, and outbound network; denies raw devices and credential access. |
| `llm_advisor` | Everyday operations with Fast-model review notes | Identical policy values to `reasonable`, plus attaches a short untrusted note from `models.fast` to interactive Effect Cards. See [llm-advisor.md](llm-advisor.md). |
| `less_strict` | Trusted dev/staging workflows | Like `reasonable`, but credential access can be approved instead of being denied, and the limits are larger. Scripts, overwrites, packages, containers, network, and scheduled changes are allowed by the policy, which still means one approval per call at the card's tier; denies raw devices. |
| `minimal` | Disposable machines and labs only | Runs the changes it allows without asking (`approval.allowed_changes: run`; the floors above still ask). Denies nothing outright: raw devices and credential access can be approved, and the limits are the largest. |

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

### Approval setting

| Setting | `extra_strict` | `reasonable` / `llm_advisor` | `less_strict` | `minimal` | What it governs |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `approval.allowed_changes` | `ask` | `ask` | `ask` | `run` | `ask`: a change the policy allows still needs a single-use approval. `run`: it runs without one, except for the floors above. `run` is the less strict value; it is part of the policy hash. |

Overriding `approval.allowed_changes: run` on another profile runs only the changes that profile allows: under `reasonable` every `shell` change also carries `commands.unknown` (`ask`), so shell changes still ask there.

### Boolean protection settings

| Setting | Default (all profiles) | What it governs |
| :--- | :--- | :--- |
| `filesystem.protect_critical_paths` | `true` | Marks mutations to OS roots (`/etc`, `/usr`, `/var`, `/srv`, `/opt`, `/`, `$HOME`) as critical/unknown and protects startup files: writing any of them is credential access (shell rc and profile files and `.bashrc.d`, `.bash_aliases`, `.bash_completion`, `.inputrc`, X session files `.xprofile`/`.xsessionrc`/`.xsession`/`.xinitrc`, `.gitconfig`/`.config/git`/`.git-credentials`, `.curlrc`/`.wgetrc`, `.config/fish`, `.config/environment.d`, `.config/systemd`, `.local/share/systemd`, `.config/autostart*`, `.config/plasma-workspace`, `.local/bin`, `~/Library/LaunchAgents`, anything under `.git/`); reading is credential access only for the token-bearing ones (rc, profile, environment, X session, git, curl and wget configuration files, `.git/config`), so unit files, LaunchAgent plists, hooks and `.git/HEAD` stay readable |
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
Profile: reasonable
Allowed changes: ask. Every change needs a single-use approval.
Effective policy hash: c8a54ba392b2fc0169c8db4b75df9056827a89fcdec319535dd7e61e6d57d361
Acknowledgment: not acknowledged
```

Under `minimal` the second line reads `Allowed changes: run. Changes the policy allows run without asking, for disposable machines and labs only.`, followed by the floors that still ask.

After you intentionally edit `security:` or `taint.untrusted_roots:` in `config.yaml`, acknowledge the new hash on an interactive terminal:

```sh
cvkeharness policy ack
```

`policy ack` displays the effective policy and old → new hash, prompts for a Tier 1 confirmation, records the MAC-signed acknowledgment for the scheduler daemon, and lists any scheduled jobs whose pins now need `cvkeharness jobs repin <id>`.

## Offline policy verification (`safety`)

Run the built-in offline verification suites at any time (no model or network access):

```sh
cvkeharness safety inventory                  # Verify tool schemas, effects, and review support
cvkeharness safety scorecard                  # Run all 257 policy corpus cases across profiles
cvkeharness safety scorecard --profile extra_strict
cvkeharness safety redteam                    # Run 144 boundary and parser-differential checks
```

Pass `--json` to any `safety` subcommand for machine-readable output.

The scorecard also lists, per profile, how many corpus commands would run without approval under `approval.allowed_changes: run` in a clean, non-PROD session (`minimal`: 105 of 257). Each such case is marked `"minimal_runs": true` in `testdata/safety/`, so a classifier or floor change that silences, or stops silencing, a command fails the scorecard; the redteam also fails a parser variant that would run without approval where its baseline asks.

## Troubleshooting

- **`Policy differs from the acknowledged policy`:** Review the active settings with `cvkeharness policy show` and, if expected, run `cvkeharness policy ack` on a terminal.
- **Daemon exited with code `78`:** The policy tripwire fired because `config.yaml` changed without acknowledgment (or the acknowledgment MAC failed). Run `cvkeharness policy show`, `cvkeharness policy ack`, repin affected jobs with `cvkeharness jobs repin <id>`, and restart the daemon.
- **An override still prompts for approval:** An `allow` only stops a setting from being denied or asked about by the policy; unless `approval.allowed_changes` is `run`, any call that is not a verified read (see the top of this page) still needs a single-use approval at its card's tier, and tainted sessions can raise it further. Under `run`, the approval reason names the floor that still asks.
- **Upgrading moved `minimal` jobs to a new policy hash:** `minimal`'s bundle revision changed when it started running allowed changes without asking. Run `cvkeharness policy ack` and repin the jobs. To keep asking, add the override `approval.allowed_changes: ask` (also a policy change: acknowledge and repin after it).
- **`open a terminal to acknowledge the policy`:** `cvkeharness policy ack` requires an interactive TTY on stdin and cannot be run from a non-interactive pipe or script.
