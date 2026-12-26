# CvkeHarness TUI Mockup & Design Workbench

A zero-dependency web simulator that faithfully mirrors `internal/tui` (Bubble Tea + Lip Gloss) inside an exact monospace character-cell grid (`60×20`, `80×24`, `100×30`, `120×36`, or custom dimensions).

Use this to rapidly prototype and iterate on layout, hierarchy, spacing, color tokens, and interaction flows in the browser before porting the finalized design back to Go (`internal/tui/`).

## Quick start

No build step or server is required. Open it directly in a browser:

```sh
open tui-mockup/index.html
```

Or serve locally if you prefer live reload / automated browser previews:

```sh
python3 -m http.server -d tui-mockup 8420
# then open http://127.0.0.1:8420
```

## File layout & Go correspondence

| Mockup file | Purpose | Mirrors in Go |
| :--- | :--- | :--- |
| `styles.css` | Design tokens (`--tui-*` Light/Dark/Plain) + terminal cell grid | `internal/tui/styles.go` |
| `data.js` | Fixtures, providers, security profiles, and 13 scenario presets | `internal/tui/testdata/*.golden`, `internal/connection/catalog.go`, `internal/tui/config_view.go` |
| `tui_render.js` | Character-cell line/span layout engine (wrapping, clipping, borders, modals) | `internal/tui/shell.go`, `status.go`, `chat.go`, `approvals_view.go`, `approval_modal.go`, `jobs_view.go`, `config_view.go`, `connection_page.go`, `view.go` |
| `app.js` | Keyboard/mouse router, live streaming turn simulator, workbench inspector | `internal/tui/shell.go` update loop |
| `index.html` | Workbench shell (scenarios, size/theme toggles, state inspector, Go exporter) | — |

## What is simulated

- **Exact terminal geometry & responsive breakpoints:** a one-row status bar at every width (environment, then "reads ask first", then the "Profile" label drop first; Production, sandbox off, session blocked, taint and the connection word never drop) and the Tier 2 "Terminal too small to review" guard.
- **All 4 tabs & sub-pages:**
  - `1 Chat`: Ready, empty, Not Connected (`◖ ◗`), Broken banner, live simulated streaming turns, fold-arrow tool rows (`[`/`]` + `e`), inline approvals, multi-line composer (`Shift+Enter` or `Ctrl+J`), a framed `/` command palette above the composer, and a Session context rail (target, sandbox, profile, policy, tool outcomes, taint, pending approvals, tokens) at 116 columns and wider (`/help`, `/approvals`, `/jobs`, `/config`, `/connect`, `/clear`, `/tier1`, `/tier2`, `/error`, `/exit`).
  - `2 Approvals`: Two-line rows with severity chips and live expiry countdowns, plus a selected-card preview at 100 columns and wider.
  - `3 Jobs`: Daemon banner and three sub-tabs switched with `←`/`→`: Scheduled (detail panel with breaker meter, `p` pause/resume, `x`/`Enter` run now), Blocked (Enter opens the Effect Card), Recovery (manifest preview, `i` inline inspect view, `R` restore card).
  - `4 Config`: Settings with an inline profile list (`p`, then a confirmation modal), Doctor with problems first and passing checks folded (`d`), `r` refresh, `v` helpers, and `Config › Connection` (Providers, Edit + inline model filter, API Key, YAML Repair).
- **Modals (confirmations only):** Tier 1 & Tier 2 Effect Cards (scroll-to-review enforcement with `↑`/`↓` and `Ctrl+U`/`Ctrl+D`, paste refusal, tinted unified diff, `Ctrl+E` effects, `Ctrl+T` taint) and Confirm. Help (`?` or `/help`) and Recovery inspect are inline body views.
- **Keyboard:** every advertised key works on a MacBook keyboard. `PgUp`/`PgDn`/`Home`/`End`/`F1`/`Alt+1-4` still work as silent aliases but are never shown.
- **Themes:** Dark, Light, and Plain (`NO_COLOR=1` ASCII borders & prefixes).
- **Preview States (sidebar):** one-click presets for states that are hard to reach by hand: every tool outcome (`✗ cancelled`, `✗ not run`, `✗ crashed`), `Cancelling turn.`, the save-in-progress hold, and `↓ New output below`; Effect Card edge cases (no re-type target, suspicious environment label, local target, `Via` changes, collapsed or expanded taint, overflowing `Why Tier 2`, expired, blocked, profile confirmation with cleared overrides); Connection problems and save outcomes (checking, rejected key, not reachable, changed on disk, write error, models loading/failed/type-only, legacy Codex, `Continue` vs `Save changes`); Jobs states (loading, store unavailable, scheduler unavailable, recovery off, breaker `OPEN until`, unreadable probe, long windowed lists); and Config states (`Config error:`, Doctor running/never run, wrapped Memory row). **Next save** picks the result of the next simulated save.
- **Approvals aggregation:** the `2 Approvals` badge and list combine session approvals with the Jobs tab's blocked work, as `ApprovalsView.Pending()` does. Policy-changed jobs open with a "Can't approve" reason.

## Iterating with agents → porting to Go

1. **Iterate visually here:** Ask an agent to redesign layouts in `tui_render.js` and colors/typography in `styles.css`, keeping everything strictly expressible in monospace terminal cells (box drawing, background fills, foreground colors, bold/underline).
2. **Check stress cases:** Toggle `Cell Grid`, test `80×24` and `60×20`, and switch between `Dark`, `Light`, and `Plain (NO_COLOR)`.
3. **Port back to Go:** Click **Export Go Theme** to copy the My Design Language `lipgloss.AdaptiveColor` tokens (`bg`, `surface`, `sunken`, `border`, `borderControl`, `fg`, `muted`, `subtle`, `accent`, `accentInk`, `accentSubtle`, `ok`, `okSubtle`, `warn`, `warnSubtle`, `err`, `errSubtle`, `apricot`) for `internal/tui/styles.go`, and translate the finalized `tui_render.js` layout structure into `internal/tui/*.go` and update golden snapshots.
