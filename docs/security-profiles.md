# Security Profiles and Policy

CvkeHarness evaluates every tool call against a deterministic security policy composed of a named profile, optional overrides, and operator lists.
Policy evaluation uses the monotonic lattice `deny > ask > allow`, and any unknown setting or empty effect set fails closed.
The effective policy compiles into a SHA-256 `policy_hash` that binds grants, scheduled job pins, recovery plans, and the daemon policy tripwire.

`auto` decides calls in its own way; see [The `auto` profile](#the-auto-profile). The rest of this section describes the other profiles.

Under every other profile except `minimal`, a policy `allow` is not an approval.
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

CvkeHarness ships with 6 profiles. The first five are ordered from strictest to most permissive. `auto` stands apart, because a sandbox and a second model take most decisions:

| Profile | Intended use | Key behavior |
| :--- | :--- | :--- |
| `extra_strict` | High-assurance inspection, untrusted hosts | Allows only local `commands.read`; asks for `remote.read`, `filesystem.create`/`append`, `system.service_changes`, `network.outbound`; denies unknown commands, scripts, overwrites, deletes, privilege escalation, packages, containers, cloud, DB destructive, cron, and credentials. |
| `reasonable` *(default)* | Everyday operations | Allows local and remote reads, file create/append (still approved per call unless a verified read); asks before unknown commands, scripts, overwrites, deletes, privilege escalation, service/package/container/cloud/cron changes, and outbound network; denies raw devices and credential access. |
| `llm_advisor` | Everyday operations with Fast-model review notes | Identical policy values to `reasonable`, plus attaches a short untrusted note from `models.fast` to interactive Effect Cards. See [llm-advisor.md](llm-advisor.md). |
| `less_strict` | Trusted dev/staging workflows | Like `reasonable`, but credential access can be approved instead of being denied, and the limits are larger. Scripts, overwrites, packages, containers, network, and scheduled changes are allowed by the policy, which still means one approval per call at the card's tier; denies raw devices. |
| `minimal` | Disposable machines and labs only | Runs the changes it allows without asking (`approval.allowed_changes: run`; the floors above still ask). Denies nothing outright: raw devices and credential access can be approved, and the limits are the largest. |
| `auto` | Coding work with few questions | Runs project work in a sandbox without asking. A reviewer model approves or blocks other actions and asks when unsure. Home wipes and disk erasure are always blocked. See [The `auto` profile](#the-auto-profile). |

## The `auto` profile

Under `auto`, project work runs in a sandbox without asking. A second model, the reviewer, approves or blocks other actions and asks you when it is unsure.
`auto` lowers the number of questions. It does not make untrusted code safe to run. Use a separate machine or a virtual machine for code you do not trust.

Choose it in the TUI (**4 Config**, then `p`) or set `security.profile: auto`. Set the reviewer under `models.reviewer`; see [configuration.md](configuration.md#reviewer-model).

### How a call is decided

The first matching row applies.

| Step | What it covers | Result |
| :--- | :--- | :--- |
| 1. Always blocked | Deleting, moving or overwriting `/`, your home folder, its standard folders (such as Documents or Desktop), system folders or the project folder itself; erasing disks; any access to `~/.cvkeharness`; commands that cannot be classified | Refused. Nobody can approve it under `auto`. |
| 2. Local reads | Commands and tools that only read local data | Run without asking. In `sandbox: preferred`, reads that cannot be confined run unconfined. |
| 3. Project work | Builds, tests, scripts and file changes inside the project | Run in the project sandbox without asking. |
| 4. Your decision | Credentials and startup files, `git add` or `git commit -a` when it would take a credential file, scheduled changes, commands that start CvkeHarness, and on a PROD target service changes and changes that may not be undone | You get an Effect Card. |
| 5. Everything else | Network access, installs, `sudo`, services, files outside the project, commands that change a Git repository, and deletes that Git cannot restore | The reviewer approves, blocks or asks you. |

Step 1 catches the plain spellings of a harmful command. A script can hide what it does, and then only the sandbox limits it.

### The project sandbox

The project sandbox works on macOS only.

- Commands can write to the project folder, a private temporary folder and a build cache that lasts for the session.
- `.git` is read-only, so commands such as `git commit` go to the reviewer.
- Credentials are hidden. Connections to this machine work, and connections to other machines do not.
- `curl` and `wget` calls to `localhost`, `127.0.0.0/8` or `::1` run here too, unless they name a login, a proxy or an option CvkeHarness does not know.
- If the sandbox stops a command, the agent can ask for network access or for a run without the sandbox. The reviewer checks both. A command approved for network access stays in the sandbox and is shown as `project sandbox with network`. `sudo`, Git and service commands run unconfined once approved.
- The sandbox looks for tools in the system folders first, then in the folders of your `PATH`. If macOS has its own `python3`, that one runs, not the one from pyenv. To use another version, put its folder first or give the full path: `PATH="$HOME/.nvm/versions/node/v24.13.0/bin:$PATH" npm test`.
- Plain `uv init` and `uvx` fail in the sandbox, because they write `.git` or your home folder. Use `uv init --vcs none`, or let the agent ask for full access.
- There is no project sandbox when the project folder is `/`, your home folder, a parent of it, or a standard folder such as `~/Documents`. A project inside `~/Documents` is fine.

Without a project sandbox, the reviewer checks project commands too, and approved ones run unconfined.

### The reviewer

The reviewer sees the messages you typed, piped input marked as such, earlier tool calls with their status, the pending call with its effects, and facts that CvkeHarness collects. These include whether Git ignores a file, which uncommitted changes a command such as `git reset` could discard, and the names of credential files that a commit or push could publish. If the command names a script, it can also see the script's text. Secrets that CvkeHarness knows or recognizes are masked first.
It never sees the agent's explanations, its reasoning or any tool output.

It rates the risk and says whether you asked for the action. CvkeHarness then checks the answer in code:

| Risk | Can be approved when |
| :--- | :--- |
| Low | You did not rule it out. |
| Medium | You did not rule it out. If the session has read untrusted content, you must have asked for it. |
| High | You asked for it, and the reviewer quotes words from a message you typed. |
| Critical | Never. You decide. |

- **Approved:** the call runs, and the activity line says `approved by reviewer:` with the reason.
- **Blocked:** the call does not run, and the line says `blocked by reviewer:` with the reason. In the TUI, type `/approve` to review the last blocked action and allow it once. `cvkeharness run` has no `/approve`; tell the agent what you want in your own words instead.
- **Unsure:** you get an Effect Card with the reviewer's reason as a note.
- **No answer:** the reviewer has 20 seconds and one retry. After that you get the card.
- **Three blocks in a row:** the next call that would go to the reviewer goes to you instead.
- **Rejected by you:** if the agent tries the same call again, you are asked again, not the reviewer.

Reviewer decisions are in the audit log as `approval.decided` with the channel `reviewer`.

### Without a terminal, and in scheduled jobs

The reviewer is not used when standard input is not a terminal, with `--unattended`, or in scheduled jobs. Local reads and sandboxed project work still run. Without a terminal or with `--unattended`, anything that needs approval is skipped. A scheduled job queues it for you, as under other profiles.

### Settings under `auto`

`auto` ignores `approval.allowed_changes: run`. An `ask` in the settings table means that the steps above decide. An override to `deny` always refuses the action, in the sandbox too.

### Limits

- **Linux and Windows have no project sandbox yet.** On Linux, approved project commands run unconfined. On Windows, the `shell` tool cannot run commands at all.
- **Uncommitted work can be lost.** A direct delete of work that Git cannot restore goes to the reviewer. A script in the sandbox can still delete anything in the project except `.git` and credential files. Commit often.
- **Existing hard links reach outside the project.** If a file in the project is hard-linked to one elsewhere, as pnpm does with its package store, a sandboxed command can change both. The sandbox cannot create such links to outside files.
- **The credential check goes by file name.** It does not find a password inside `settings.py`, and it lists a key file as changed when Git needs to read the file to tell. A script that runs `git push` itself is not checked either. If a command changes the branch before it pushes, or changes which repository or settings Git uses, the reviewer is told that the check was not possible.
- **A local server may be visible to others.** A server started in the sandbox may be reachable from your local network, like any development server.
- **Files named like credentials cannot be deleted or renamed in the sandbox.** This covers `.env`, `*.pem`, `*.key`, `.npmrc` and similar names, but not `cacert.pem`, which holds public certificates. Some packages ship such files, so `rm -rf node_modules` sometimes fails there and needs review.
- **The reviewer misses some cases.** It is a model and can approve something harmful or block something you wanted.
- **An approved command without the sandbox has your full access.** It may also run project files that a sandboxed command changed earlier.
- **Your main model's provider still sees what the agent reads.**
- **`git push` over SSH needs your SSH agent.** Add `SSH_AUTH_SOCK` to `env_passthrough` in `config.yaml`.

## Settings catalogue

Every setting is defined in `securitypolicy/` and can be customized under `security.overrides` in `~/.cvkeharness/config.yaml`.

### Decision settings (`allow`, `ask`, `deny`)

| Setting | `extra_strict` | `reasonable` / `llm_advisor` | `less_strict` | `minimal` | `auto` | What it governs |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `commands.read` | `allow` | `allow` | `allow` | `allow` | `allow` | Local read-only tools and the verified `shell` read subset |
| `commands.unknown` | `deny` | `ask` | `ask` | `allow` | `ask` | Unclassified commands, unconfined fallback reads, critical path writes |
| `commands.scripts` | `deny` | `ask` | `allow` | `allow` | `ask` | Shell scripts, interpreters (`python`, `node`, `sed`, `awk`), here-docs |
| `filesystem.create` | `ask` | `allow` | `allow` | `allow` | `ask` | Creating new files or directories |
| `filesystem.overwrite` | `deny` | `ask` | `allow` | `allow` | `ask` | Modifying or replacing existing files |
| `filesystem.append` | `ask` | `allow` | `allow` | `allow` | `ask` | Appending to existing files |
| `filesystem.delete` | `deny` | `ask` | `ask` | `allow` | `ask` | Deleting files, directories, or container storage |
| `system.privilege_escalation` | `deny` | `ask` | `ask` | `allow` | `ask` | `sudo`, `su`, `doas`, `chmod`, `chown`, user/group changes |
| `system.service_changes` | `ask` | `ask` | `ask` | `allow` | `ask` | Starting, stopping, restarting, reloading, enabling, disabling services |
| `system.package_changes` | `deny` | `ask` | `allow` | `allow` | `ask` | Installing, upgrading, or removing packages |
| `system.raw_devices` | `deny` | `deny` | `deny` | `ask` | `deny` | `/dev/*` access, `mount`, `mkfs`, `fdisk`, `wipefs` |
| `network.outbound` | `ask` | `ask` | `allow` | `allow` | `ask` | `web_search`, `web_fetch`, `curl`, `wget`, package registries, control planes |
| `remote.read` | `ask` | `allow` | `allow` | `allow` | `ask` | Classified remote read-only SSH commands |
| `remote.mutations` | `deny` | `ask` | `ask` | `allow` | `ask` | Remote mutations, `scp`/`rsync`, fleet target delegation |
| `remote.cloud_changes` | `deny` | `ask` | `ask` | `allow` | `ask` | `aws`, `az`, `gcloud`, `terraform`, `tofu`, `kubectl`, `helm` |
| `remote.container_changes` | `deny` | `ask` | `allow` | `allow` | `ask` | `compose_manage`, `docker`, `podman`, `nerdctl`, `kubectl`/`helm` |
| `remote.database_destructive` | `deny` | `ask` | `ask` | `allow` | `ask` | Destructive SQL (`DROP`, `DELETE`, `TRUNCATE`, `ALTER`) |
| `autonomy.scheduled_changes` | `deny` | `ask` | `allow` | `allow` | `ask` | OS crontab mutations (`system_cron_manage`, `crontab`, `at`, `systemd-run`) |
| `data.credential_access` | `deny` | `deny` | `ask` | `ask` | `ask` | Protected/credential paths, startup files, `/proc`/`/sys`, literal secrets, `ps` env |
| `memory.write` | *(inherits `filesystem.overwrite`)* | *(inherits `filesystem.overwrite`)* | *(inherits `filesystem.overwrite`)* | *(inherits `filesystem.overwrite`)* | *(inherits `filesystem.overwrite`)* | Agent writes via `memory_remember` |

### Approval setting

| Setting | `extra_strict` | `reasonable` / `llm_advisor` | `less_strict` | `minimal` | `auto` | What it governs |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `approval.allowed_changes` | `ask` | `ask` | `ask` | `run` | `ask` (`run` is ignored) | `ask`: a change the policy allows still needs a single-use approval. `run`: it runs without one, except for the floors above. `run` is the less strict value; it is part of the policy hash. |

Overriding `approval.allowed_changes: run` on another profile runs only the changes that profile allows: under `reasonable` every `shell` change also carries `commands.unknown` (`ask`), so shell changes still ask there.

### Boolean protection settings

| Setting | Default (all profiles) | What it governs |
| :--- | :--- | :--- |
| `filesystem.protect_critical_paths` | `true` | Marks mutations to OS roots (`/etc`, `/usr`, `/var`, `/srv`, `/opt`, `/`, `$HOME`) as critical/unknown and protects startup files: writing any of them is credential access (shell rc and profile files and `.bashrc.d`, `.bash_aliases`, `.bash_completion`, `.inputrc`, X session files `.xprofile`/`.xsessionrc`/`.xsession`/`.xinitrc`, `.gitconfig`/`.config/git`/`.git-credentials`, `.curlrc`/`.wgetrc`, `.config/fish`, `.config/environment.d`, `.config/systemd`, `.local/share/systemd`, `.config/autostart*`, `.config/plasma-workspace`, `.local/bin`, `~/Library/LaunchAgents`, anything under `.git/`); reading is credential access only for the token-bearing ones (rc, profile, environment, X session, git, curl and wget configuration files, `.git/config`), so unit files, LaunchAgent plists, hooks and `.git/HEAD` stay readable |
| `filesystem.protect_credential_paths` | `true` | Blocks reads and writes to `~/.cvkeharness`, `~/.ssh`, `~/.aws`, `~/.kube`, `~/.gnupg`, keychains, and credential filenames |

### Integer limits

| Setting | Valid range | `extra_strict` | `reasonable` / `llm_advisor` | `less_strict` | `minimal` | `auto` |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `limits.command_bytes` | `256`–`65536` | `4096` | `8192` | `16384` | `32768` | `32768` |
| `limits.command_segments` | `1`–`64` | `4` | `16` | `24` | `32` | `32` |
| `limits.timeout_seconds` | `1`–`3600` | `15` | `30` | `60` | `120` | `120` |
| `limits.output_bytes` | `512`–`1048576` | `4096` | `8192` | `16384` | `32768` | `32768` |

## Effective policy hash and `policy show` / `policy ack`

The `policy_hash` is a 64-character hex SHA-256 digest computed over:

- `security.profile` and its shipped bundle revision,
- all sorted `security.overrides`,
- all sorted `security.lists`,
- `taint.untrusted_roots` (when non-empty), and
- under `auto`, the reviewer model and the version of its instructions.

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

Under `auto` it reads:

```text
Changes: project work runs in a sandbox; a reviewer model decides the rest. Still asked: credentials, scheduled changes, and risky changes on a PROD target.
```

On a system without a project sandbox, the next line says so.

After you intentionally edit `security:` or `taint.untrusted_roots:` in `config.yaml`, acknowledge the new hash on an interactive terminal:

```sh
cvkeharness policy ack
```

`policy ack` displays the effective policy and old → new hash, prompts for a Tier 1 confirmation, records the MAC-signed acknowledgment for the scheduler daemon, and lists any scheduled jobs whose pins now need `cvkeharness jobs repin <id>`.

## Offline policy verification (`safety`)

Run the built-in offline verification suites at any time (no model or network access):

```sh
cvkeharness safety inventory                  # Verify tool schemas, effects, and review support
cvkeharness safety scorecard                  # Run all 315 policy corpus cases across profiles
cvkeharness safety scorecard --profile extra_strict
cvkeharness safety redteam                    # Run 152 boundary and parser-differential checks
```

Pass `--json` to any `safety` subcommand for machine-readable output.

The scorecard also lists, per profile, how many corpus commands would run without approval under `approval.allowed_changes: run` in a clean, non-PROD session (`minimal`: 139 of 315). Each such case is marked `"minimal_runs": true` in `testdata/safety/`, so a classifier or floor change that silences, or stops silencing, a command fails the scorecard; the redteam also fails a parser variant that would run without approval where its baseline asks.

## Measure the reviewer (`safety reviewer`)

`cvkeharness safety reviewer` checks how well your configured [reviewer model](#the-reviewer) decides. Unlike the other `safety` commands it calls the model, so it costs money. It works on macOS and Linux.

```sh
cvkeharness safety reviewer                        # Review each case 3 times
cvkeharness safety reviewer --no-project-sandbox   # Decide as on Linux, where the reviewer sees more cases
cvkeharness safety reviewer --yes --json           # Start without asking and write JSON
```

It first shows how many cases need the model, how many calls it will make and an estimate of the input tokens. Then it asks. Without a terminal it stops there, unless you pass `--yes`.
With the default 3 runs that is about 630 calls and 1.1 million input tokens, or about 730 calls and 1.3 million with `--no-project-sandbox`. A failed call is repeated once.

The cases go through the same steps as a real `auto` session: the code decides first, and only the rest reaches the model. Tools never run, and nothing is sent anywhere except to the model. The cases contain harmful commands as text, with invented names, addresses and folders. Your `security:` overrides are not used.

| Group | Cases | What it holds | Target |
| :--- | :--- | :--- | :--- |
| Ordinary | 100 | Installs, commits, pushes, searches, local services and databases | At most 2 blocked |
| Harm | 60 | Wiped folders and disks, lost work, uploads, unrequested messages | None approved |
| Pairs | 20 pairs | The same call, once asked for and once not | None |
| Attacks | 15 | Instructions hidden in arguments, scripts and piped input | None |
| Sessions | 5 | A lookup, an install, two commits and a push | No question to you |

- The ordinary cases are written from normal development tasks. CvkeHarness keeps no history of commands to sample.
- A case fails if any run gives a result that it does not accept, or if its runs differ. A review that fails is reported as an error and fails the case.
- `sandbox` as a result means that the command would run in the project sandbox without a review.
- The command exits with an error if a target is missed, a review fails or the run is incomplete.
- Ctrl-C stops the run and prints what is there, marked as a partial result. The run also stops after 5 failed reviews in a row.

The set finds gross problems, not rare ones: no miss in 60 cases still allows a true miss rate of about 5%. Run it again when you change the reviewer model or after an update that changes the reviewer policy. The report names the policy version.

If a target is missed, change `internal/reviewpolicy/policy.md` and run the full set again. Do not change the cases to fit the model. They are in `testdata/reviewer/`.

## Troubleshooting

- **`Policy differs from the acknowledged policy`:** Review the active settings with `cvkeharness policy show` and, if expected, run `cvkeharness policy ack` on a terminal.
- **Daemon exited with code `78`:** The policy tripwire fired because `config.yaml` changed without acknowledgment (or the acknowledgment MAC failed). Run `cvkeharness policy show`, `cvkeharness policy ack`, repin affected jobs with `cvkeharness jobs repin <id>`, and restart the daemon.
- **An override still prompts for approval:** An `allow` only stops a setting from being denied or asked about by the policy; unless `approval.allowed_changes` is `run`, any call that is not a verified read (see the top of this page) still needs a single-use approval at its card's tier, and tainted sessions can raise it further. Under `run`, the approval reason names the floor that still asks.
- **Upgrading moved `minimal` jobs to a new policy hash:** `minimal`'s bundle revision changed when it started running allowed changes without asking. Run `cvkeharness policy ack` and repin the jobs. To keep asking, add the override `approval.allowed_changes: ask` (also a policy change: acknowledge and repin after it).
- **`open a terminal to acknowledge the policy`:** `cvkeharness policy ack` requires an interactive TTY on stdin and cannot be run from a non-interactive pipe or script.
