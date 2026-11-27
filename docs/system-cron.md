# System Cron (`cron` CLI and `system_cron_manage`)

CvkeHarness can inspect and edit the current user's OS crontab on Linux and macOS via `cvkeharness cron` and the `system_cron_manage` agent tool.
Every crontab mutation (`add`, `update`, `remove`) requires **Tier 2** re-type approval, forbids self-scheduling `cvkeharness`, and compares the reviewed digest with a fresh crontab read before installing.
Because `crontab` is set-ID and cannot run inside Tier A confinement, even `list` and `show` require UNCONFINED approval when called by the agent and are refused in unattended mode.

## CLI commands (`cvkeharness cron`)

All commands operate on the **current OS user's crontab** only (never `/etc/crontab` or another user's crontab). Supported on Linux and macOS; refused on Windows.

```sh
# List managed entries (add --include-unmanaged to see unmanaged lines, --offline to skip config.yaml)
cvkeharness cron list
cvkeharness cron list --include-unmanaged --json

# Show one entry by managed ID, entry hash, or 1-based line + crontab digest
cvkeharness cron show --id a1b2c3d4e5f6
cvkeharness cron show --line 12 --digest <sha256>

# Add a managed entry (shows Tier 2 Effect Card)
cvkeharness cron add \
  --name nightly-cleanup \
  --schedule "0 3 * * *" \
  --command '/usr/bin/find /srv/cache -type f -mtime +7 -delete'

# Update an existing entry (shows Tier 2 Effect Card)
cvkeharness cron update --id a1b2c3d4e5f6 --schedule "30 3 * * *"

# Remove an entry (shows Tier 2 Effect Card)
cvkeharness cron remove --id a1b2c3d4e5f6
```

### Target selectors for `show`, `update`, and `remove`
- `--id <12-hex>`: full 12-hex-character managed entry ID.
- `--hash <8..64-hex>`: entry SHA-256 hash prefix or full hash.
- `--line <n> --digest <sha256>`: 1-based command line number paired with the current crontab SHA-256 digest (prevents editing the wrong line if the crontab shifted).

Use `--offline` on `list` and `show` to read your crontab without loading `~/.cvkeharness/config.yaml`.

## Managed crontab blocks and safety rules

CvkeHarness wraps entries it creates in explicit marker comments and preserves all unmanaged lines byte-for-byte:

```cron
# cvkeharness:v2 begin id=a1b2c3d4e5f6 name=nightly-cleanup
0 3 * * * /usr/bin/find /srv/cache -type f -mtime +7 -delete
# cvkeharness:v2 end id=a1b2c3d4e5f6
```

Safety rules enforced on both CLI and tool mutations:
- **Schedules:** 5-field cron expressions or `@hourly`, `@daily`, `@weekly`, `@monthly`, `@yearly`. **`@reboot` is refused in v2.0.**
- **Percent signs:** Unescaped `%` characters (which `cron` turns into newlines/stdin) are refused; escape literal `%` as `\%`.
- **Single-line commands:** Control characters, newlines, and non-displayable bytes are refused.
- **No self-scheduling:** Commands that invoke `cvkeharness` or the resolved path of the running binary are refused (use `cvkeharness jobs` for harness-managed scheduled prompts instead). Note: a renamed copy or dynamically computed command name is not caught statically; always inspect the Tier 2 Effect Card.
- **Serialized install:** Harness writers acquire a lock under `~/.cvkeharness`, check the current SHA-256 digest immediately before installing, and verify the result after `crontab -` returns. An external editor can write between the final read and the install. The install may overwrite that edit and the post-install digest may still verify the overwrite.
- **Environment line visibility:** When preparing a card, CvkeHarness displays crontab `NAME=VALUE` lines active above the entry and flags risky non-default values (`SHELL` other than `/bin/sh`, `PATH` other than `/usr/bin:/bin`, `BASH_ENV`, `ENV`, `LD_*`, `DYLD_*`, or `MAILTO` containing `|`).

## Agent tool (`system_cron_manage`) behavior

| Action | Confinement / Approval | Unattended / `sandbox: required` | Taint |
| :--- | :--- | :--- | :--- |
| `list`, `show` | `crontab` cannot run in Tier A → **Tier 1 UNCONFINED** prompt in `sandbox: preferred` | **Refused** (sandbox required) | Unmanaged crontab lines/entries taint the session |
| `add`, `update`, `remove` | Always **Tier 2** re-type approval (and policy `autonomy.scheduled_changes`, plus effects of the scheduled command itself) | **Refused** (or denied if policy denies) | Command classified by shell AST; risky env vars shown on card |

## Troubleshooting

- **Errors before approval are generic:** a review that cannot find or uniquely match an entry says so without echoing crontab lines, hashes or candidate lists; an approved `list` shows them.
- **`crontab` read refused in `sandbox: required` or scheduled jobs:** `crontab` is a set-ID helper that cannot run inside Tier A confinement. Use `cvkeharness cron list` directly on a terminal, or run interactively with `sandbox: preferred`.
- **`@reboot` rejected:** `@reboot` is intentionally refused in v2.0. Use a standard 5-field schedule or `@hourly`/`@daily`/`@weekly`/`@monthly`/`@yearly`, or use a systemd/launchd service.
- **External edit conflict during install:** Another program modified your crontab between review and installation. Re-run `cvkeharness cron list` to inspect the updated crontab and retry.
- **Unescaped `%` error:** Replace literal `%` in date formats (for example `date +%F`) with `\%` (`date +\%F`).
