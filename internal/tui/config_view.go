// Implements the Config & Doctor tab with titled hairline rules, inline security profile picker,
// problems-first collapsible Doctor checks, and Config › Connection integration.

package tui

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/connection"
	"github.com/glebenator/cvkeharness/internal/doctor"
	"github.com/glebenator/cvkeharness/internal/osroot"
	"github.com/glebenator/cvkeharness/internal/sandbox"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

const cfgLabelWidth = 18

type profileInfo struct {
	Profile                   sp.Profile
	Label, Title, Description string
	Recommended               bool
}

var securityProfiles = []profileInfo{
	{sp.ProfileExtraStrict, "extra_strict", "Extra strict", "Denies most changes and unknown commands; asks before file creation or network access.", false},
	{sp.ProfileReasonable, "reasonable", "Reasonable", "Allows routine reads; asks before changing files or the system.", true},
	{sp.ProfileLLMAdvisor, "llm_advisor", "LLM advisor", "Same rules as reasonable, plus the Fast model adds untrusted advice on approval cards.", false},
	{sp.ProfileLessStrict, "less_strict", "Less strict", "Like reasonable, but credential access can be approved instead of denied, with larger limits; every change still asks.", false},
	{sp.ProfileAuto, "auto", "Auto", "Runs project work in a sandbox without asking. A second model approves or blocks other actions and asks when unsure. Home wipes and disk erasure are always blocked.", false},
	{sp.ProfileMinimal, "minimal", "Minimal", "For disposable machines and labs: runs the changes it allows without asking (tainted sessions, scheduled changes, irreversible PROD changes and critical system paths still ask); raw devices and credentials can be approved; largest limits.", false},
}

const NoProjectSandboxText = "No project sandbox on this system. The reviewer checks project commands too, and approved ones run unconfined."

func noProjectSandboxRows(th Theme, opts ConfigOptions, pr sp.Profile, indent string, w int) [][]cellSpan {
	if pr != sp.ProfileAuto || !opts.NoProjectSandbox {
		return nil
	}
	return wrapSpanRows(indent, th.Warn, noProjectSandboxNote(th), w)
}

func noProjectSandboxNote(th Theme) string {
	if th.Plain {
		return "warning: " + NoProjectSandboxText
	}
	return "▲ " + NoProjectSandboxText
}

func profileDescription(p sp.Profile) string {
	for _, info := range securityProfiles {
		if info.Profile == p {
			return info.Description
		}
	}
	return "Custom security profile."
}

type ConfigReloadedMsg struct {
	Config *config.Config
	Policy sp.EffectivePolicy
	Hash   string
}

type configEditedMsg struct {
	cfg  *config.Config
	hash string
}

type ConfigOptions struct {
	Theme           Theme
	ConfigDir       string
	HomeDir         string
	Context         context.Context
	Now             func() time.Time
	RunDoctor       func(ctx context.Context, verifyHelpers bool) doctor.Report
	PinnedJobsCount func(ctx context.Context, oldHash string) int
	LookupEnv       func(string) (string, bool)
	Check           func(ctx context.Context, p connection.Provider, baseURL, key string) connection.CheckResult
	SandboxStatus   func() sandbox.Status
	NoHostProbes    bool
	WorkDir         string

	NoProjectSandbox bool
}

func configDirOf(opts ConfigOptions) string {
	if opts.ConfigDir != "" {
		return opts.ConfigDir
	}
	dir, _ := config.Dir()
	return dir
}

type (
	configRefreshMsg struct {
		seq             uint64
		cfg             *config.Config
		cfgHash         string
		cfgPath         string
		cfgRealPath     string
		homes           []string
		cfgErr          error
		policy          sp.EffectivePolicy
		policyErr       error
		report          doctor.Report
		verifiedSecrets bool
		reload          bool
	}
	configProfileSavedMsg struct {
		cfg    *config.Config
		policy sp.EffectivePolicy
		hash   string
		err    error
	}
)

type configFocus int

const (
	focusConnection configFocus = iota
	focusProfile
	focusDoctor
)

type ConfigView struct {
	focus                            configFocus
	revealFocus                      bool
	opts                             ConfigOptions
	theme                            Theme
	ctx                              context.Context
	now                              func() time.Time
	cfg                              *config.Config
	cfgHash                          string
	cfgPath, cfgRealPath             string
	cfgErr, notice                   string
	policy                           sp.EffectivePolicy
	hasPolicy, hasReport             bool
	verifiedSecrets, loading, saving bool
	refreshSeq                       uint64
	report                           doctor.Report
	showPassing                      bool
	pickerOpen                       bool
	pickerSel                        int
	scroll, maxScroll, lastHeight    int
	busy                             func() string
	conn                             *ConnectionPage
	rewriteNoted                     bool
	homes                            []string
}

func (v *ConfigView) setBusyCheck(f func() string) { v.busy = f }

func (v *ConfigView) busyReason() string {
	if v.busy == nil {
		return ""
	}
	return v.busy()
}

func NewConfigView(opts ConfigOptions) *ConfigView {
	ctx, now := opts.Context, opts.Now
	if ctx == nil {
		ctx = context.Background()
	}
	if now == nil {
		now = time.Now
	}
	return &ConfigView{opts: opts, theme: opts.Theme, ctx: ctx, now: now, lastHeight: 16, pickerSel: 1, homes: []string{operatorHome(opts.HomeDir)}}
}

func (v *ConfigView) configFileDisplay() string {
	return SafeLine(shortenWith(v.homes, config.PathIn(v.configDir())))
}

func (v *ConfigView) ID() ViewID          { return ViewConfig }
func (v *ConfigView) Title() string       { return "Config" }
func (v *ConfigView) Badge() string       { return "" }
func (v *ConfigView) CapturesInput() bool { return v.conn != nil && v.conn.CapturesInput() }
func (v *ConfigView) Init() tea.Cmd       { return nil }
func (v *ConfigView) Hints() []KeyHint {
	if v.conn != nil {
		return v.conn.Hints()
	}
	if v.pickerOpen {
		return []KeyHint{{"↑↓", "Choose"}, {"Enter", "Review change"}, {"Esc", "Close"}}
	}
	action := "Connection"
	switch v.focus {
	case focusProfile:
		action = "Profile"
	case focusDoctor:
		action = "Passing checks"
	}
	return []KeyHint{{"↑↓", "Move"}, {"Enter", action}, {"←→", "Tabs"}, {"r", "Refresh"}, {"?", "Help"}}
}

func (v *ConfigView) configDir() string { return configDirOf(v.opts) }

func (v *ConfigView) closeConnection() {
	if v.conn != nil {
		v.conn.zeroPasted()
		v.conn = nil
	}
}

func (v *ConfigView) shutdown() { v.closeConnection() }

func (v *ConfigView) connectionApplied(cause string) {
	if v.conn != nil {
		v.conn.applied(cause)
	}
}

func (v *ConfigView) RefreshCmd(verifyHelpers bool) tea.Cmd { return v.refresh(verifyHelpers, false) }

func (v *ConfigView) refresh(verifyHelpers, reload bool) tea.Cmd {
	v.loading = true
	v.refreshSeq++
	seq := v.refreshSeq
	dir, home, runDoc, ctx, noProbes := v.configDir(), operatorHome(v.opts.HomeDir), v.opts.RunDoctor, v.ctx, v.opts.NoHostProbes
	return func() tea.Msg {
		homes := resolveHomes(home)
		cfgRealPath := ""
		if realDir, err := evalSymlinks(dir); err == nil && realDir != dir {
			cfgRealPath = config.PathIn(realDir)
		}
		cfgHash, hashErr := config.FileHash(dir)
		cfg, cfgErr := config.LoadFromDir(dir)
		if cfgErr == nil && hashErr != nil {
			cfg, cfgErr = nil, hashErr
		}
		var pol sp.EffectivePolicy
		var polErr error
		if cfg != nil {
			pol, polErr = cfg.EffectiveSecurity()
		}
		var rep doctor.Report
		if runDoc != nil {
			rep = runDoc(ctx, verifyHelpers)
		} else {
			rep = doctor.Run(ctx, doctor.Options{ConfigDir: dir, HomeDir: home, SkipHelpers: !verifyHelpers, SkipContainerTCP: noProbes})
		}
		return configRefreshMsg{seq: seq, cfg: cfg, cfgHash: cfgHash, cfgPath: config.PathIn(dir), cfgRealPath: cfgRealPath, homes: homes, cfgErr: cfgErr, policy: pol, policyErr: polErr, report: rep, verifiedSecrets: verifyHelpers, reload: reload}
	}
}

func (v *ConfigView) Update(msg tea.Msg) (View, tea.Cmd) {
	if v.conn != nil {
		switch msg.(type) {
		case configRefreshMsg, configProfileSavedMsg, ConfigReloadedMsg, ViewFocusedMsg, OpenConnectionMsg:
		default:
			var cmd tea.Cmd
			v.conn, cmd = v.conn.Update(msg)
			if v.conn.wantClose {
				v.closeConnection()
			}
			return v, cmd
		}
	}
	switch m := msg.(type) {
	case OpenConnectionMsg:
		if v.conn != nil && (v.conn.Dirty() || v.conn.saving) {
			return v, nil
		}
		v.pickerOpen = false
		v.closeConnection()
		v.conn = newConnectionPage(v.opts, v.theme)
		v.conn.busy, v.conn.rewriteNoted = v.busyReason, &v.rewriteNoted
		return v, v.conn.Load()
	case ViewFocusedMsg:
		if m.ID == ViewConfig {
			return v, v.RefreshCmd(false)
		}
	case ConfigReloadedMsg:
		return v, v.RefreshCmd(false)
	case configRefreshMsg:
		if m.seq != v.refreshSeq {
			return v, nil
		}
		v.loading, v.cfg, v.cfgHash, v.cfgPath, v.cfgRealPath, v.cfgErr = false, m.cfg, m.cfgHash, m.cfgPath, m.cfgRealPath, ""
		if len(m.homes) > 0 {
			v.homes = m.homes
		}
		if m.cfgErr != nil && !errors.Is(m.cfgErr, config.ErrNoConfig) {
			v.cfgErr = SafeLine(m.cfgErr.Error())
		}
		v.policy, v.hasPolicy = m.policy, (m.cfg != nil && m.policyErr == nil)
		v.report, v.hasReport, v.verifiedSecrets = m.report, true, m.verifiedSecrets
		if m.reload && m.cfg != nil {
			edited := configEditedMsg{cfg: m.cfg, hash: m.cfgHash}
			return v, func() tea.Msg { return edited }
		}
	case configProfileSavedMsg:
		v.saving = false
		if m.err != nil {
			v.notice = "Error: " + SafeLine(m.err.Error())
			return v, nil
		}
		v.cfg, v.cfgHash, v.policy, v.hasPolicy = m.cfg, m.hash, m.policy, true
		v.notice = fmt.Sprintf("Saved security profile %s (policy %s).", profileTitle(m.policy.Profile), shortID(m.policy.Hash))
		return v, tea.Batch(func() tea.Msg { return ConfigReloadedMsg{Config: m.cfg, Policy: m.policy, Hash: m.hash} }, v.RefreshCmd(false))
	case tea.KeyMsg:
		return v.handleKey(m.String())
	}
	return v, nil
}

func (v *ConfigView) handleKey(ks string) (View, tea.Cmd) {
	if v.pickerOpen {
		switch ks {
		case "up", "k":
			v.pickerSel = max(0, v.pickerSel-1)
		case "down", "j":
			v.pickerSel = min(len(securityProfiles)-1, v.pickerSel+1)
		case "enter":
			v.pickerOpen = false
			chosen := securityProfiles[clampIdx(v.pickerSel, len(securityProfiles))].Profile
			return v, v.confirmProfileChangeCmd(chosen)
		case "esc", "left", "q", "p":
			v.pickerOpen = false
		}
		return v, nil
	}

	if ks == "enter" {
		switch v.focus {
		case focusConnection:
			ks = "c"
		case focusProfile:
			ks = "p"
		case focusDoctor:
			ks = "d"
		}
	}
	half := max(1, v.lastHeight/2)
	switch ks {
	case "r":
		v.notice = ""
		return v, v.refresh(false, true)
	case "v":
		v.notice = "Checking exec:// and keychain:// secret helpers…"
		return v, v.RefreshCmd(true)
	case "c":
		return v, func() tea.Msg { return OpenConnectionMsg{} }
	case "d":
		v.showPassing = !v.showPassing
	case "p":
		v.focus = focusProfile
		if v.loading || v.saving {
			return v, nil
		}
		if v.cfg == nil {
			v.notice = "Error: No config loaded yet. Press c to connect a model first."
			return v, nil
		}
		if reason := v.busyReason(); reason != "" {
			v.notice = "Error: the security profile cannot change now: " + reason + "."
			return v, nil
		}
		cur := sp.ProfileReasonable
		if v.hasPolicy {
			cur = v.policy.Profile
		}
		idx := 1
		for i, p := range securityProfiles {
			if p.Profile == cur {
				idx = i
			}
		}
		v.pickerOpen = true
		v.pickerSel = idx
	case "up", "k":
		if v.focus == focusConnection || (v.focus == focusDoctor && v.scroll > 0) {
			v.scroll = max(0, v.scroll-1)
		} else {
			v.focus--
			if v.cfg == nil {
				v.focus = focusConnection
			}
			v.revealFocus = true
		}
	case "down", "j":
		if v.focus == focusDoctor {
			v.scroll++
		} else {
			v.focus++
			if v.cfg == nil {
				v.focus = focusDoctor
			}
			v.revealFocus = true
		}
	case "ctrl+u", "pgup":
		v.scroll = max(0, v.scroll-half)
	case "ctrl+d", "pgdown":
		v.scroll += half
	case "g", "home":
		v.scroll, v.focus = 0, focusConnection
	case "G", "end":
		v.scroll, v.focus = v.maxScroll, focusDoctor
	}
	return v, nil
}

func (v *ConfigView) confirmProfileChangeCmd(chosen sp.Profile) tea.Cmd {
	if v.cfg == nil {
		return nil
	}
	expectHash := v.cfgHash
	nextCfg := v.cfg.Clone()
	if nextCfg.Security == nil {
		nextCfg.Security = sp.DefaultSelection()
	}
	oldProf := nextCfg.Security.Profile
	if oldProf == "" {
		oldProf = sp.ProfileReasonable
	}
	overrides := make([]string, 0, len(nextCfg.Security.Overrides))
	for id, val := range nextCfg.Security.Overrides {
		overrides = append(overrides, id+": "+val)
	}
	sort.Strings(overrides)
	if chosen == oldProf && len(overrides) == 0 {
		v.notice = profileTitle(chosen) + " is already the current profile."
		return nil
	}
	nextCfg.Security.Version = sp.SchemaVersion
	if err := nextCfg.Security.ApplyProfile(chosen); err != nil {
		return func() tea.Msg { return configProfileSavedMsg{err: err} }
	}
	newPol, err := nextCfg.EffectiveSecurity()
	if err != nil {
		return func() tea.Msg { return configProfileSavedMsg{err: err} }
	}
	pinMsg := "Scheduled jobs pinned to the old hash will need: cvkeharness jobs repin"
	if v.opts.PinnedJobsCount != nil && v.policy.Hash != "" {
		if n := v.opts.PinnedJobsCount(v.ctx, v.policy.Hash); n > 0 {
			jobWord := "scheduled jobs are"
			if n == 1 {
				jobWord = "scheduled job is"
			}
			pinMsg = fmt.Sprintf("%d %s pinned to the old hash and will need: cvkeharness jobs repin", n, jobWord)
		}
	}
	lines := []string{
		fmt.Sprintf("From %s to %s.", profileTitle(oldProf), profileTitle(chosen)),
		profileDescription(chosen),
	}
	if chosen == sp.ProfileAuto && v.opts.NoProjectSandbox {
		lines = append(lines, noProjectSandboxNote(v.theme))
	}
	lines = append(lines, "")
	if len(overrides) > 0 {
		lines = append(lines, fmt.Sprintf("Custom overrides that will be cleared (%d):", len(overrides)))
		for _, o := range overrides {
			lines = append(lines, "  • "+o)
		}
		lines = append(lines, "")
	}
	lines = append(lines,
		fmt.Sprintf("The policy hash changes: %s → %s", fallback(shortID(v.policy.Hash), "(none)"), shortID(newPol.Hash)),
		pinMsg,
		"A running scheduler daemon stops until: cvkeharness policy ack",
		"This session is rebuilt so the new policy applies from the next turn.",
	)
	dir, nowFn := v.configDir(), v.now
	modal := NewConfirmModal("Change security profile?", lines, "Change profile", v.theme, func() tea.Cmd {
		if v.loading || v.saving {
			return nil
		}
		if reason := v.busyReason(); reason != "" {
			return func() tea.Msg {
				return configProfileSavedMsg{err: errors.New("the security profile cannot change now: " + reason)}
			}
		}
		v.saving = true
		return func() tea.Msg {
			_, hash, err := config.SaveWithBackup(dir, nextCfg, expectHash, nowFn())
			if err != nil {
				return configProfileSavedMsg{err: err}
			}
			return configProfileSavedMsg{cfg: nextCfg, policy: newPol, hash: hash}
		}
	})
	return func() tea.Msg { return OpenModalMsg{Modal: modal} }
}

func (v *ConfigView) View(width, height int) string {
	if width <= 0 || height <= 0 {
		return ""
	}
	if v.conn != nil {
		return v.conn.View(width, height)
	}
	v.lastHeight = height
	th := v.theme
	w := max(12, width-2)
	cfgPath := fallback(v.cfgPath, config.PathIn(v.configDir()))
	pathDisp := SafeLine(shortenWith(v.homes, cfgPath))

	rows := [][]cellSpan{nil}
	focusLine, focusEnd := -1, -1

	rows = append(rows, titledRuleSpans(th, "Settings", pathDisp, width, 2, th.Bold))

	if v.notice != "" {
		isErr := strings.HasPrefix(v.notice, "Error:")
		mark, st := "✓ ", th.Body
		if isErr {
			mark, st = "✗ ", th.Err
		}
		if th.Plain {
			if isErr {
				mark = "error: "
			} else {
				mark = "ok: "
			}
		}
		txt := strings.TrimSpace(strings.TrimPrefix(v.notice, "Error:"))
		rows = append(rows, wrapSpanRows("  ", st, mark+txt, w)...)
	}

	if v.cfg == nil && v.focus == focusProfile {
		v.focus = focusConnection
	}
	settingsStart := len(rows)
	switch {
	case v.cfgErr != "":
		errText := configErrorDisplay(v.cfgErr, cfgPath, v.cfgRealPath, v.homes)
		mark := "✗ "
		if th.Plain {
			mark = "error: "
		}
		wrapped := wrapPlain("Config error: "+strings.TrimRight(errText, ".")+".", max(12, width-22))
		for i, l := range wrapped {
			m := strings.Repeat(" ", ansi.StringWidth(mark))
			if i == 0 {
				m = mark
			}
			left := []cellSpan{spanPlain(" "), spanBg(m, th.BannerDangerIcon), spanBg(l, th.BannerDanger)}
			row := left
			if i == len(wrapped)-1 {
				row = lrSpans(left, []cellSpan{spanBg("c", th.BannerAct), spanBg(" Fix connection ", th.BannerDanger)}, width)
			}
			rows = append(rows, fillRowSpans(th, row, width, th.ErrSubtle))
		}
	case v.cfg == nil:
		mark := "▲ "
		if th.Plain {
			mark = "warning: "
		}
		rows = append(rows, clipSpans([]cellSpan{
			spanPlain("  "), span(mark, th.WarnBold), span("No config loaded yet.", th.Body),
			spanPlain("  "), span("c", th.Key), span(" Connect a model", th.AccentPlain),
		}, width))
	default:
		settingsRows, fl, end := v.renderSettings(width, w)
		if fl >= 0 {
			focusLine, focusEnd = len(rows)+fl, len(rows)+end
		}
		rows = append(rows, settingsRows...)
	}

	if v.cfg == nil && v.focus == focusConnection {
		focusLine = settingsStart
	}
	rows = append(rows, nil, ruleSpans(th, width, 2))
	if v.focus == focusDoctor {
		focusLine = len(rows)
	}

	if v.loading && !v.hasReport {
		rows = append(rows, []cellSpan{spanPlain("  "), span("Doctor", th.Bold), span("  ·  Running checks…", th.Muted)})
	} else if !v.hasReport {
		rows = append(rows, lrSpans(
			[]cellSpan{spanPlain("  "), span("Doctor", th.Bold), span("  ·  Not run yet", th.Muted)},
			[]cellSpan{span("r", th.Key), span(" Run checks", th.Muted), spanPlain("  ")},
			width,
		))
	} else {
		rows = append(rows, v.renderDoctor(width, w, cfgPath)...)
	}

	v.maxScroll = max(0, len(rows)-height)
	if !v.pickerOpen && focusLine >= 0 && focusLine < len(rows) {
		row := rows[focusLine]
		if len(row) > 0 && row[0].text == "  " {
			row[0] = ptrSpan(th, true)
			rows[focusLine] = selRowSpans(th, row, width)
		}
	}
	if focusLine >= 0 && (v.pickerOpen || v.revealFocus) {
		v.revealFocus = false
		if focusLine < v.scroll+1 {
			v.scroll = focusLine - 1
		} else if focusLine > v.scroll+height-4 {
			v.scroll = focusLine - height + 4
		}
		if v.pickerOpen && focusEnd >= v.scroll+height {
			v.scroll = min(focusEnd-height+1, focusLine-1)
		}
	}
	v.scroll = min(max(0, v.scroll), v.maxScroll)

	vis := fitSpanHeight(rows[v.scroll:min(len(rows), v.scroll+height)], height)
	lines := make([]string, len(vis))
	for i, r := range vis {
		lines[i] = clampFrame(renderSpans(th, clampSpans(r, width)), width)
	}
	return strings.Join(lines, "\n")
}

func (v *ConfigView) renderSettings(cols, w int) (_ [][]cellSpan, focusLine, focusEnd int) {
	th := v.theme
	c := v.cfg
	rows := [][]cellSpan{nil}
	focusLine = -1

	hint := func(k, l string) []cellSpan {
		return []cellSpan{span(k, th.Key), span(" "+l, th.Muted), spanPlain("  ")}
	}

	primary, fast, reviewer := "(not set)", "Fast uses Primary", unsetReviewer
	if !c.Models.Primary.IsZero() {
		primary = SafeLine(c.Models.Primary.Connection + " / " + c.Models.Primary.Model)
	}
	if !c.Models.Fast.IsZero() {
		fast = SafeLine(c.Models.Fast.Connection + " / " + c.Models.Fast.Model)
	}
	if !c.Models.Reviewer.IsZero() {
		reviewer = SafeLine(c.Models.Reviewer.Connection + " / " + c.Models.Reviewer.Model)
	}
	rows = append(rows, kvSpans(th, "  ", "Primary model", cfgLabelWidth, primary, th.Body, w, kvOpts{})...)
	rows = append(rows, kvSpans(th, "  ", "Fast model", cfgLabelWidth, fast, th.Body, w, kvOpts{})...)
	rows = append(rows, kvSpans(th, "  ", "Reviewer model", cfgLabelWidth, reviewer, th.Body, w, kvOpts{})...)

	ids := make([]string, 0, len(c.Connections))
	for id := range c.Connections {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	parts := make([]string, 0, len(ids))
	for _, id := range ids {
		conn := c.Connections[id]
		name := id
		if id != conn.Provider {
			name += " (" + conn.Provider + ")"
		}
		parts = append(parts, SafeLine(name+" · "+fallback(conn.APIKey.SafeDisplay(), "(no key)")))
	}
	if v.focus == focusConnection {
		focusLine = len(rows)
	}
	rows = append(rows, kvSpans(th, "  ", "Connection", cfgLabelWidth, fallback(strings.Join(parts, ", "), "(none)"), th.Body, w, kvOpts{right: hint("c", "Edit")})...)

	prof := sp.ProfileReasonable
	hashPart := ""
	if v.hasPolicy {
		prof = v.policy.Profile
		if h := shortID(v.policy.Hash); h != "" {
			hashPart = " · policy " + h
		}
	}
	profHintLbl := "Change"
	if v.pickerOpen {
		profHintLbl = "Close"
	}
	profVal := []cellSpan{span(profileTitle(prof), th.Body)}
	if hashPart != "" {
		profVal = append(profVal, span(hashPart, th.Muted))
	}
	if v.focus == focusProfile {
		focusLine = len(rows)
	}
	rows = append(rows, kvSpans(th, "  ", "Security profile", cfgLabelWidth, "", th.Body, w, kvOpts{
		valueSpans: profVal,
		right:      hint("p", profHintLbl),
	})...)

	valCol := strings.Repeat(" ", 2+cfgLabelWidth)
	if !v.pickerOpen {
		rows = append(rows, wrapSpanRows(valCol, th.Muted, profileDescription(prof), w)...)
		rows = append(rows, noProjectSandboxRows(th, v.opts, prof, valCol, w)...)
	} else {
		sel := clampIdx(v.pickerSel, len(securityProfiles))
		v.pickerSel = sel
		for i, p := range securityProfiles {
			isSel := i == sel
			on := p.Profile == prof
			var radio cellSpan
			if th.Plain {
				if on {
					radio = span("(*) ", th.Body)
				} else {
					radio = span("( ) ", th.Body)
				}
			} else if on {
				radio = span("◉ ", th.Accent)
			} else {
				radio = span("○ ", th.Muted)
			}
			tag := ""
			if on {
				tag = "  (current)"
			} else if p.Recommended {
				tag = "  (recommended)"
			}
			titleSt := th.Body
			if isSel {
				titleSt = th.Bold
			}
			row := clipSpans([]cellSpan{
				spanPlain(strings.Repeat(" ", cfgLabelWidth)),
				ptrSpan(th, isSel),
				radio,
				span(p.Title, titleSt),
				span(tag, th.Muted),
			}, cols)
			if isSel {
				focusLine = len(rows)
				if !th.Plain {
					row = selRowSpans(th, row, cols)
				}
			}
			rows = append(rows, row)
			rows = append(rows, wrapSpanRows(strings.Repeat(" ", cfgLabelWidth+6), th.Muted, p.Description, w)...)
			rows = append(rows, noProjectSandboxRows(th, v.opts, p.Profile, strings.Repeat(" ", cfgLabelWidth+6), w)...)
			if isSel {
				focusEnd = len(rows) - 1
			}
		}
	}

	sbMode := func(m config.SandboxMode) string {
		if m == config.SandboxRequired {
			return "required (blocks unconfined reads)"
		}
		if prof == sp.ProfileAuto {
			return "preferred (runs reads unconfined if needed)"
		}
		return "preferred (asks before unconfined reads)"
	}
	rows = append(rows, kvSpans(th, "  ", "Sandbox", cfgLabelWidth,
		fmt.Sprintf("Interactive: %s · Unattended: %s", sbMode(c.EffectiveSandboxMode(false)), sbMode(c.EffectiveSandboxMode(true))),
		th.Body, w, kvOpts{})...)

	mem := "Off. Enroll a target to turn it on: cvkeharness memory targets add"
	if c.Target != nil {
		mem = SafeLine(fmt.Sprintf("On · %s (%s)", c.Target.ID, c.Target.Environment))
	}
	rows = append(rows, kvSpans(th, "  ", "Memory", cfgLabelWidth, mem, th.Body, w, kvOpts{})...)
	return rows, focusLine, focusEnd
}

const maxDoctorText = 400

func (v *ConfigView) renderDoctor(cols, w int, cfgPath string) [][]cellSpan {
	th := v.theme
	rep := v.report
	s := rep.Summary

	parts := []string{fmt.Sprintf("%d passed", s.OK)}
	if s.Warnings > 0 {
		unit := "warnings"
		if s.Warnings == 1 {
			unit = "warning"
		}
		parts = append(parts, fmt.Sprintf("%d %s", s.Warnings, unit))
	}
	if s.Problems > 0 {
		unit := "problems"
		if s.Problems == 1 {
			unit = "problem"
		}
		parts = append(parts, fmt.Sprintf("%d %s", s.Problems, unit))
	}
	sumSt := th.OK
	if s.Problems > 0 {
		sumSt = th.Err
	} else if s.Warnings > 0 {
		sumSt = th.Warn
	}

	var rows [][]cellSpan
	rows = append(rows, lrSpans(
		[]cellSpan{spanPlain("  "), span(fmt.Sprintf("Doctor (%s)", SafeLine(rep.Platform)), th.Bold), span("  ·  "+strings.Join(parts, ", "), sumSt)},
		[]cellSpan{span("r", th.Key), span(" Refresh", th.Muted), span(" · ", th.Subtle), span("v", th.Key), span(" Helpers", th.Muted), spanPlain("  ")},
		cols,
	))

	note := "Checked env:// and file:// references. Press v to also run exec:// and keychain:// helpers."
	if v.verifiedSecrets {
		note = "Also ran the exec:// and keychain:// helpers."
	}
	rows = append(rows, wrapSpanRows("  ", th.Muted, note, w)...)
	rows = append(rows, nil)

	var problems, warnings, passing []doctor.Check
	for _, c := range rep.Checks {
		if (c.ID == "config.file" || c.ID == "policy.effective") && c.Status == doctor.StatusProblem {
			c.Message = configErrorDisplay(c.Message, cfgPath, v.cfgRealPath, v.homes)
		}
		switch c.Status {
		case doctor.StatusProblem:
			problems = append(problems, c)
		case doctor.StatusWarning:
			warnings = append(warnings, c)
		default:
			passing = append(passing, c)
		}
	}

	bad := append(problems, warnings...)
	for _, c := range bad {
		isProb := c.Status == doctor.StatusProblem
		mark, markSt := "▲ ", th.WarnBold
		if isProb {
			mark, markSt = "✗ ", th.ErrBold
		}
		if th.Plain {
			if isProb {
				mark = "error: "
			} else {
				mark = "warning: "
			}
		}
		ind := "    " + strings.Repeat(" ", ansi.StringWidth(mark))
		name := SafeLine(c.Name)
		text := approval.CapRunes(name+": "+SafeLine(c.Message), maxDoctorText)
		wrapped := wrapPlain(text, max(12, w-ansi.StringWidth(ind)))
		for i, l := range wrapped {
			if i == 0 && strings.HasPrefix(l, name+":") {
				rows = append(rows, []cellSpan{
					spanPlain("    "), span(mark, markSt), span(name+":", th.Bold), span(l[len(name)+1:], th.Body),
				})
			} else if i == 0 {
				rows = append(rows, []cellSpan{spanPlain("    "), span(mark, markSt), span(l, th.Body)})
			} else {
				rows = append(rows, []cellSpan{spanPlain(ind), span(l, th.Body)})
			}
		}
		if next := strings.TrimSpace(c.NextStep); next != "" {
			rows = append(rows, wrapSpanRows(ind, th.Muted, approval.CapRunes("Next: "+SafeLine(next), maxDoctorText), w)...)
		}
	}

	if len(passing) > 0 {
		fold := "▸ "
		toggleHint := "  (d to show all)"
		if v.showPassing {
			fold = "▾ "
			toggleHint = "  (d to hide)"
		}
		okMark := "✓ "
		if th.Plain {
			okMark = "ok: "
		}
		unit := "checks"
		if len(passing) == 1 {
			unit = "check"
		}
		rows = append(rows, clipSpans([]cellSpan{
			spanPlain("    "),
			span(fold, th.Muted),
			span(okMark, th.OK),
			span(fmt.Sprintf("%d %s passed", len(passing), unit), th.Body),
			span(toggleHint, th.Muted),
		}, cols))

		if v.showPassing {
			maxNameW := 8
			for _, c := range passing {
				if nw := ansi.StringWidth(SafeLine(c.Name)); nw > maxNameW {
					maxNameW = nw
				}
			}
			nameW := min(24, maxNameW+2)
			curGroup := ""
			for _, c := range passing {
				if grp := SafeLine(c.Group); grp != curGroup {
					curGroup = grp
					rows = append(rows, []cellSpan{spanPlain("      "), span(grp, th.MutedBold)})
				}
				name := SafeLine(c.Name)
				msg := approval.CapRunes(SafeLine(c.Message), maxDoctorText)
				headW := 8 + nameW
				contInd := strings.Repeat(" ", headW)
				leadMark := "✓ "
				if th.Plain {
					leadMark = "  "
				}
				for i, l := range wrapPlain(msg, max(12, w-headW)) {
					if i == 0 {
						rows = append(rows, []cellSpan{
							spanPlain("      "), span(leadMark, th.OK), span(padTo(clipDisplay(name, nameW-2), nameW), th.Body), span(l, th.Muted),
						})
					} else {
						rows = append(rows, []cellSpan{spanPlain(contInd), span(l, th.Muted)})
					}
				}
			}
		}
	}
	return rows
}

var evalSymlinks = filepath.EvalSymlinks

func operatorHome(home string) string {
	if home == "" {
		home, _ = osroot.Home()
	}
	if filepath.IsAbs(home) {
		home = filepath.Clean(home)
	}
	return home
}

func resolveHomes(home string) []string {
	home = operatorHome(home)
	homes := []string{home}
	if real, err := evalSymlinks(home); err == nil && real != home {
		homes = append(homes, real)
	}
	return homes
}

func defaultConfigPathDisplay() string {
	dir, err := config.Dir()
	if err != nil {
		return "~/" + config.DirName + "/" + config.FileName
	}
	return SafeLine(shortenWith([]string{operatorHome("")}, config.PathIn(dir)))
}

func shortenWith(homes []string, p string) string {
	for _, h := range homes {
		h = strings.TrimRight(h, `/\`)
		if h != "" && strings.HasPrefix(p, h) && (len(p) == len(h) || p[len(h)] == '/' || p[len(h)] == '\\') {
			return "~" + p[len(h):]
		}
	}
	return p
}

func configErrorDisplay(raw, cfgPath, cfgRealPath string, homes []string) string {
	s := shortenWith(homes, strings.TrimSpace(raw))
	pathDisp := shortenWith(homes, cfgPath)
	for _, p := range []string{
		pathDisp,
		filepath.ToSlash(pathDisp),
		cfgPath,
		filepath.ToSlash(cfgPath),
		cfgRealPath,
		filepath.ToSlash(cfgRealPath),
	} {
		if p == "" {
			continue
		}
		if rest, ok := strings.CutPrefix(s, p+": "); ok {
			s = rest
			break
		}
	}
	for _, p := range []string{cfgRealPath, cfgPath} {
		if p != "" && pathDisp != "" && p != pathDisp {
			s = strings.ReplaceAll(s, p, pathDisp)
		}
	}
	label, sep, text := splitFieldPath(s)
	return SafeLine(label + sep + text)
}
