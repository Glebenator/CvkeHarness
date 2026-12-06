// Implements the Config & Doctor tab for viewing settings, switching profiles, and doctor runs.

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

type profileInfo struct {
	Profile            sp.Profile
	Label, Description string
	Recommended        bool
}

var securityProfiles = []profileInfo{
	{sp.ProfileExtraStrict, "extra_strict", "Denies most changes and unknown commands; asks before file creation or network access.", false},
	{sp.ProfileReasonable, "reasonable", "Allows routine reads; asks before changing files or the system.", true},
	{sp.ProfileLLMAdvisor, "llm_advisor", "Same rules as reasonable, plus the Fast model adds untrusted advice on approval cards.", false},
	{sp.ProfileLessStrict, "less_strict", "Like reasonable, but credential access can be approved instead of denied, with larger limits; every change still asks.", false},
	{sp.ProfileMinimal, "minimal", "For disposable machines and labs: runs the changes it allows without asking (tainted sessions, scheduled changes, irreversible PROD changes and critical system paths still ask); raw devices and credentials can be approved; largest limits.", false},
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

type ConfigView struct {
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
	scroll, lastHeight               int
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
	return &ConfigView{opts: opts, theme: opts.Theme, ctx: ctx, now: now, lastHeight: 16, homes: []string{operatorHome(opts.HomeDir)}}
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
	return []KeyHint{{"c", "Connection"}, {"r", "Refresh"}, {"v", "Check helpers"}, {"p", "Profile"}, {"↑↓", "Scroll"}, {"F1", "Help"}}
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
		v.notice = fmt.Sprintf("Saved security profile %s (hash %s).", SafeLine(string(m.policy.Profile)), shortID(m.policy.Hash))
		return v, tea.Batch(func() tea.Msg { return ConfigReloadedMsg{Config: m.cfg, Policy: m.policy, Hash: m.hash} }, v.RefreshCmd(false))
	case tea.KeyMsg:
		return v.handleKey(m.String())
	}
	return v, nil
}

func (v *ConfigView) handleKey(ks string) (View, tea.Cmd) {
	switch ks {
	case "r":
		v.notice = ""
		return v, v.refresh(false, true)
	case "v":
		v.notice = "Checking exec:// and keychain:// secret helpers…"
		return v, v.RefreshCmd(true)
	case "c":
		return v, func() tea.Msg { return OpenConnectionMsg{} }
	case "p":
		if v.loading || v.saving {
			return v, nil
		}
		if v.cfg == nil {
			v.notice = "No config loaded yet. Press c to connect a model first."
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
		picker := &profilePickerModal{
			current:  cur,
			selected: idx,
			theme:    v.theme,
			onPick: func(chosen sp.Profile) tea.Cmd {
				return v.confirmProfileChangeCmd(chosen)
			},
		}
		return v, func() tea.Msg { return OpenModalMsg{Modal: picker} }
	case "up", "k":
		v.scroll = max(0, v.scroll-1)
	case "down", "j":
		v.scroll++
	case "pgup":
		v.scroll = max(0, v.scroll-max(1, v.lastHeight-2))
	case "pgdown":
		v.scroll += max(1, v.lastHeight-2)
	case "home":
		v.scroll = 0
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
	pinMsg := "Scheduled jobs pinned to the old hash will need \"cvkeharness jobs repin\"."
	if v.opts.PinnedJobsCount != nil && v.policy.Hash != "" {
		if n := v.opts.PinnedJobsCount(v.ctx, v.policy.Hash); n > 0 {
			pinMsg = fmt.Sprintf("%d scheduled job(s) are pinned to the old hash and will need \"cvkeharness jobs repin\".", n)
		}
	}
	lines := []string{
		fmt.Sprintf("Change security profile from %s to %s?", oldProf, chosen),
		profileDescription(chosen), "",
	}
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
		"A running scheduler daemon stops until you run \"cvkeharness policy ack\".",
		"This session is rebuilt so the new policy applies from the next turn.",
	)
	dir, nowFn := v.configDir(), v.now
	modal := NewConfirmModal("Change security profile?", lines, "save profile", v.theme, func() tea.Cmd {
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
	w := max(1, width-2)
	cfgPath := fallback(v.cfgPath, config.PathIn(v.configDir()))
	pathDisp := SafeLine(shortenWith(v.homes, cfgPath))
	rows := []string{
		" " + v.theme.Accent.Render("Settings"),
		"   " + v.theme.Muted.Render(clipDisplay("Config file: "+pathDisp+" (edit this file, then press r)", w-2)),
	}
	if v.notice != "" {
		st := v.theme.Accent
		if strings.HasPrefix(v.notice, "Error:") {
			st = v.theme.Err
		}
		rows = append(rows, wrapRows("   ", st, v.notice, w)...)
	}
	switch {
	case v.cfgErr != "":
		errText := configErrorDisplay(v.cfgErr, cfgPath, v.cfgRealPath, v.homes)
		rows = append(rows, wrapRows("   ", v.theme.Err, "Config error: "+strings.TrimRight(errText, ".")+". Press c to fix the connection.", w)...)
	case v.cfg == nil:
		rows = append(rows, "   "+v.theme.Warn.Render(clipDisplay("No config loaded yet. Press c to connect a model.", w-2)))
	default:
		rows = append(rows, v.renderSettings(w)...)
	}

	rows = append(rows, "")
	if v.hasReport {
		s := v.report.Summary
		headSt := v.theme.Accent
		if s.Problems > 0 {
			headSt = v.theme.ErrBold
		} else if s.Warnings > 0 {
			headSt = v.theme.WarnBold
		}
		rows = append(rows, " "+headSt.Render(clipDisplay(fmt.Sprintf("Doctor (%s) — %d ok, %d warning(s), %d problem(s)", SafeLine(v.report.Platform), s.OK, s.Warnings, s.Problems), w)))
		note := "Checked env:// and file:// references. Press v to also run exec:// and keychain:// helpers."
		if v.verifiedSecrets {
			note = "Ran secret helpers too."
		}
		rows = append(rows, wrapRows("   ", v.theme.Muted, note, w)...)
		curGroup := ""
		for _, c := range v.report.Checks {
			if grp := SafeLine(c.Group); grp != curGroup {
				curGroup = grp
				rows = append(rows, "   "+v.theme.Bold.Render(clipDisplay(grp, w-2)))
			}
			if (c.ID == "config.file" || c.ID == "policy.effective") && c.Status == doctor.StatusProblem {
				c.Message = configErrorDisplay(c.Message, cfgPath, v.cfgRealPath, v.homes)
			}
			rows = append(rows, doctorCheckRows(v.theme, "     ", c, c.Status != doctor.StatusOK, w)...)
		}
	} else if v.loading {
		rows = append(rows, " "+v.theme.Muted.Render("Running doctor diagnostics…"))
	} else {
		rows = append(rows, " "+v.theme.Muted.Render("Doctor has not run yet. Press r to run diagnostics."))
	}
	v.scroll = min(max(0, v.scroll), max(0, len(rows)-height))
	return clampFrame(strings.Join(rows[v.scroll:min(len(rows), v.scroll+height)], "\n"), width)
}

func (v *ConfigView) renderSettings(w int) []string {
	c := v.cfg
	var rows []string
	kv := func(label, val string) {
		rows = append(rows, "   "+v.theme.Bold.Render(label+": ")+v.theme.Body.Render(clipDisplay(SafeLine(val), max(8, w-len(label)-5))))
	}
	primary, fast := "(not set)", "Fast uses Primary"
	if !c.Models.Primary.IsZero() {
		primary = c.Models.Primary.Connection + " / " + c.Models.Primary.Model
	}
	if !c.Models.Fast.IsZero() {
		fast = c.Models.Fast.Connection + " / " + c.Models.Fast.Model
	}
	kv("Models", fmt.Sprintf("Primary: %s · Fast/Advisor: %s", primary, fast))
	ids := make([]string, 0, len(c.Connections))
	for id := range c.Connections {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	parts := make([]string, 0, len(ids))
	for _, id := range ids {
		conn := c.Connections[id]
		parts = append(parts, fmt.Sprintf("%s (%s · %s)", id, conn.Provider, fallback(conn.APIKey.SafeDisplay(), "(no key)")))
	}
	kv("Connections", fallback(strings.Join(parts, ", "), "(none)"))
	prof, hashStr := sp.ProfileReasonable, ""
	if v.hasPolicy {
		prof, hashStr = v.policy.Profile, " · hash "+shortID(v.policy.Hash)
	}
	kv("Security", fmt.Sprintf("%s%s — %s", prof, hashStr, profileDescription(prof)))
	sbMode := func(m config.SandboxMode) string {
		return map[bool]string{true: "required (blocks unconfined reads)", false: "preferred (asks before unconfined reads)"}[m == config.SandboxRequired]
	}
	kv("Sandbox", fmt.Sprintf("interactive: %s, unattended: %s (always)", sbMode(c.EffectiveSandboxMode(false)), sbMode(c.EffectiveSandboxMode(true))))
	memory := "off · Enroll a target to turn it on (cvkeharness memory targets add)"
	if c.Target != nil {
		memory = fmt.Sprintf("on · %s (%s)", c.Target.ID, c.Target.Environment)
	}
	for i, l := range wrapPlain(SafeLine(memory), max(8, w-len("Memory")-5)) {
		if i == 0 {
			rows = append(rows, "   "+v.theme.Bold.Render("Memory: ")+v.theme.Body.Render(l))
		} else {
			rows = append(rows, "           "+v.theme.Body.Render(l))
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

type profilePickerModal struct {
	current  sp.Profile
	selected int
	theme    Theme
	onPick   func(sp.Profile) tea.Cmd
}

func (m *profilePickerModal) Title() string { return "Select Security Profile" }
func (m *profilePickerModal) Hints() []KeyHint {
	return []KeyHint{{"↑↓/jk", "choose"}, {"Enter", "select"}, {"Esc", "cancel"}}
}
func (m *profilePickerModal) Update(msg tea.Msg) (Modal, bool, tea.Cmd) {
	if k, ok := msg.(tea.KeyMsg); ok {
		switch k.String() {
		case "up", "k":
			m.selected = max(0, m.selected-1)
		case "down", "j":
			m.selected = min(len(securityProfiles)-1, m.selected+1)
		case "enter":
			if m.onPick != nil {
				return m, true, m.onPick(securityProfiles[m.selected].Profile)
			}
			return m, true, nil
		case "esc", "q", "ctrl+c":
			return m, true, nil
		}
	}
	return m, false, nil
}
func (m *profilePickerModal) View(maxWidth, maxHeight int) string {
	if maxWidth <= 0 || maxHeight <= 0 {
		return ""
	}
	w := min(max(30, maxWidth-6), 76)
	rows := []string{m.theme.Accent.Render(m.Title()), ""}
	for i, p := range securityProfiles {
		tag, st := "", m.theme.Body
		if p.Profile == m.current {
			tag = " (current)"
		} else if p.Recommended {
			tag = " (recommended)"
		}
		if i == m.selected {
			st = m.theme.Selected
		}
		rows = append(rows, st.Render(clipDisplay(selPtr(i == m.selected)+p.Label+tag, w)), m.theme.Muted.Render(clipDisplay("    "+p.Description, w)))
	}
	if maxHeight > 6 && len(rows) > maxHeight-4 {
		rows = rows[:maxHeight-4]
	}
	return clampFrame(m.theme.ModalBorder.Width(min(maxWidth-2, w+4)).Render(strings.Join(rows, "\n")), maxWidth)
}

const maxDoctorText = 400

func doctorCheckRows(th Theme, indent string, c doctor.Check, withNext bool, w int) []string {
	badge, bst := "[OK]  ", th.OK
	if c.Status == doctor.StatusWarning {
		badge, bst = "[WARN]", th.WarnBold
	} else if c.Status == doctor.StatusProblem {
		badge, bst = "[FAIL]", th.ErrBold
	}
	cont := indent + strings.Repeat(" ", ansi.StringWidth(badge)+1)
	text := approval.CapRunes(SafeLine(c.Name)+": "+SafeLine(c.Message), maxDoctorText)
	var rows []string
	for i, l := range wrapPlain(text, max(8, w-ansi.StringWidth(cont))) {
		if i == 0 {
			rows = append(rows, indent+bst.Render(badge)+" "+th.Body.Render(l))
		} else {
			rows = append(rows, cont+th.Body.Render(l))
		}
	}
	if next := strings.TrimSpace(c.NextStep); withNext && next != "" {
		rows = append(rows, wrapRows(cont, th.Muted, approval.CapRunes("Next: "+SafeLine(next), maxDoctorText), w)...)
	}
	return rows
}
