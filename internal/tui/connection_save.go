// Saves the Connection page draft: checks the key, stores a pasted key, and writes config.yaml with a backup.

package tui

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"

	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/connection"
)

type ConnectionSavedMsg struct {
	Config     *config.Config
	Hash       string
	BackupPath string
	Check      connection.CheckResult
	Rev        uint64
}

type ConnectionStateMsg struct {
	State connection.State
	Rev   uint64
}

type (
	ConnectionSaveStartedMsg  struct{ input *saveInput }
	ConnectionSaveFinishedMsg struct{}
	connSaveRefusedMsg        struct {
		gen    uint64
		reason string
	}
)

const (
	keyLeftText  = "Couldn't remove a new key file in ~/.cvkeharness/keys. Remove it by hand."
	keyErrPrefix = "Can't save the key"
)

func (m ConnectionSaveStartedMsg) dispatch() tea.Cmd {
	in := *m.input
	return func() tea.Msg { return runSave(in) }
}

func (m ConnectionSaveStartedMsg) refuse(reason string) tea.Cmd {
	clear(m.input.pasted)
	gen := m.input.gen
	return func() tea.Msg { return connSaveRefusedMsg{gen: gen, reason: reason} }
}

var (
	storeNewKey    = connection.StoreNewKey
	removeKey      = connection.RemoveKey
	saveWithBackup = config.SaveWithBackup
)

type (
	connSaveMsg struct {
		gen          uint64
		check        connection.CheckResult
		rejected     bool
		storedRef    config.SecretRef
		cfg          *config.Config
		hash         string
		backup       string
		login        *config.CodexLoginStatus
		loginRefused bool
		keyLeft      bool
		err          error
	}
	connRecheckMsg struct {
		gen uint64
		res connection.CheckResult
	}
)

type saveResult struct {
	tone         connection.Tone
	text, action string
	note, warn   string
	goChat       bool
	saved        bool
}

type saveInput struct {
	gen                     uint64
	ctx                     context.Context
	check                   func(context.Context, connection.Provider, string, string) connection.CheckResult
	prov                    connection.Provider
	dir, home, target, hash string
	envVar                  string
	cfg                     *config.Config
	keyRef                  config.SecretRef
	pasted                  []byte
	skipCheck               bool
	login                   func() config.CodexLoginStatus
	loginRequired           bool
	now                     time.Time
}

var (
	cfgPathPrefixRe = regexp.MustCompile(`^(?:[A-Za-z]:)?[/\\][^:\n]*?` + regexp.QuoteMeta(config.FileName) + `: `)
	envUnsetRe      = regexp.MustCompile(`environment variable ([A-Za-z_][A-Za-z0-9_]*) is not set; export [A-Za-z_][A-Za-z0-9_]* or change this secret_ref to file://, exec://, or keychain://`)
)

func ConnectionCause(err error) string {
	if err == nil {
		return ""
	}
	s := cfgPathPrefixRe.ReplaceAllString(strings.TrimSpace(err.Error()), "")
	s = envUnsetRe.ReplaceAllString(s, "environment variable $1 isn't set in this process. Set $1 before starting the TUI, or paste the key in Config › Connection.")
	if home := strings.TrimRight(operatorHome(""), `/\`); home != "" {
		s = strings.ReplaceAll(s, home+string(filepath.Separator), "~"+string(filepath.Separator))
	}
	label, sep, text := splitFieldPath(s)
	return SafeLine(label + sep + text)
}

func chooseConnID(conns map[string]config.Connection, base string, exclude ...string) string {
	taken := func(id string) bool {
		_, ok := conns[id]
		return ok && !slices.Contains(exclude, id)
	}
	if !taken(base) {
		return base
	}
	for n := 2; ; n++ {
		if id := fmt.Sprintf("%s-%d", base, n); !taken(id) {
			return id
		}
	}
}

func fileRefFor(path string) config.SecretRef {
	slash := filepath.ToSlash(filepath.Clean(path))
	if !strings.HasPrefix(slash, "/") {
		slash = "/" + slash
	}
	return config.SecretRef("file://" + slash)
}

func refPath(ref config.SecretRef) string {
	rest := strings.TrimPrefix(strings.TrimSpace(string(ref)), "file://")
	if runtime.GOOS == "windows" && len(rest) >= 3 && rest[0] == '/' && rest[2] == ':' {
		return filepath.FromSlash(rest[1:])
	}
	return rest
}

func waitsText(reason string) string {
	switch {
	case strings.HasPrefix(reason, "a turn is running"):
		return "Waits until the turn finishes. Changes are kept."
	case strings.HasPrefix(reason, "an approval is pending"):
		return "Waits until the pending approval is answered. Changes are kept."
	case strings.HasPrefix(reason, "a save is"):
		return "Waits until the save finishes. Changes are kept."
	}
	return "Waits until " + strings.TrimRight(SafeLine(reason), ".…") + ". Changes are kept."
}

func (p *ConnectionPage) busyReason() string {
	if p.busy == nil {
		return ""
	}
	return p.busy()
}

func (p *ConnectionPage) replacedConnID() string {
	if p.connID != "" && p.draft.fastConn != p.connID && p.draft.reviewerConn != p.connID && p.connBroken() {
		return p.connID
	}
	return ""
}

func (p *ConnectionPage) connBroken() bool {
	if p.cfg == nil {
		return false
	}
	if _, ok := connection.ProviderByID(p.cfg.Connections[p.connID].Provider); !ok {
		return true
	}
	for _, raw := range p.rawProblems {
		if id, ok := problemConnID(raw); ok && id == p.connID {
			return true
		}
	}
	return false
}

func problemConnID(problem string) (string, bool) {
	lead, _, found := strings.Cut(strings.TrimSpace(problem), ": ")
	rest, ok := strings.CutPrefix(lead, "connections.")
	if !found || !ok {
		return "", false
	}
	if strings.HasPrefix(rest, `"`) {
		quoted, err := strconv.QuotedPrefix(rest)
		if err != nil {
			return "", false
		}
		id, _ := strconv.Unquote(quoted)
		rest = strings.TrimPrefix(rest[len(quoted):], ".")
		if rest == "" || slices.Contains(connFields, rest) {
			return id, true
		}
		return "", false
	}
	if fields := strings.Fields(rest); len(fields) > 1 {
		rest = fields[0]
	}
	for _, f := range connFields {
		if id, cut := strings.CutSuffix(rest, "."+f); cut {
			return id, id != ""
		}
	}
	return rest, rest != ""
}

func (p *ConnectionPage) targetConnID() string {
	if p.connID != "" && p.draft.providerID == p.orig.providerID {
		return p.connID
	}
	var conns map[string]config.Connection
	if p.cfg != nil {
		conns = p.cfg.Connections
	}
	return chooseConnID(conns, p.draft.providerID, p.replacedConnID())
}

func (p *ConnectionPage) buildConfig() (*config.Config, string) {
	cfg := config.DefaultConfig()
	if p.cfg != nil {
		cfg = p.cfg.Clone()
	}
	if cfg.Connections == nil {
		cfg.Connections = map[string]config.Connection{}
	}
	d, prov, target := p.draft, p.provider(), p.targetConnID()
	var conn config.Connection
	if old, ok := cfg.Connections[target]; ok && target == p.connID && d.providerID == p.orig.providerID {
		conn = old
	}
	if gone := p.replacedConnID(); gone != "" && gone != target {
		delete(cfg.Connections, gone)
	}
	conn.Provider = d.providerID
	if prov.EditableBaseURL {
		conn.BaseURL = strings.TrimSpace(d.baseURL)
	}
	if p.usesCodex() {
		conn.BaseURL = ""
	}
	switch d.keyMode {
	case keyNone, keyPaste:
		conn.APIKey = ""
	case keyEnv:
		conn.APIKey = config.SecretRef("env://" + d.envVar)
	case keyFile:
		conn.APIKey = fileRefFor(p.keyFilePath())
	case keyKeep:
		if p.cfg != nil {
			conn.APIKey = p.cfg.Connections[p.connID].APIKey
		}
	}
	cfg.Connections[target] = conn
	cfg.Models.Primary = config.ModelBinding{Connection: target, Model: strings.TrimSpace(d.primary)}
	optional := func(model, conn string) config.ModelBinding {
		if model = strings.TrimSpace(model); model == "" {
			return config.ModelBinding{}
		}
		return config.ModelBinding{Connection: fallback(conn, target), Model: model}
	}
	cfg.Models.Fast = optional(d.fast, d.fastConn)
	cfg.Models.Reviewer = optional(d.reviewer, d.reviewerConn)
	return cfg, target
}

func (p *ConnectionPage) save() tea.Cmd {
	if p.saving {
		return nil
	}
	p.dropSignIn()
	p.note, p.errNote, p.result = "", "", saveResult{}
	if reason := p.busyReason(); reason != "" {
		p.note = waitsText(reason)
		return nil
	}
	if msg := p.draftProblem(); msg != "" {
		p.errNote = msg
		return nil
	}
	cfg, target := p.buildConfig()
	now := time.Now
	if p.opts.Now != nil {
		now = p.opts.Now
	}
	in := saveInput{
		ctx: p.ctx, check: p.check, prov: p.provider(), dir: configDirOf(p.opts), home: operatorHome(p.opts.HomeDir),
		target: target, hash: p.hash, envVar: p.draft.envVar, cfg: cfg, now: now(),
	}
	switch p.draft.keyMode {
	case keyPaste:
		in.pasted = bytes.Clone(p.draft.pasted)
	case keyEnv, keyFile:
		in.keyRef = cfg.Connections[target].APIKey
	case keyKeep:
		in.skipCheck = true
	}
	in.loginRequired = codexBindingsChanged(p.cfg, cfg)
	if in.loginRequired || p.usesCodex() {
		in.login = p.codexStatusFn()
	}
	p.saving, p.saveGen, p.checkGen = true, connGen.Add(1), connGen.Add(1)
	in.gen = p.saveGen
	return func() tea.Msg { return ConnectionSaveStartedMsg{input: &in} }
}

func saveFinished() tea.Msg { return ConnectionSaveFinishedMsg{} }

func runSave(in saveInput) connSaveMsg {
	defer clear(in.pasted)
	out := connSaveMsg{gen: in.gen}
	check, key := connection.CheckResult{State: connection.SavedNotChecked}, ""
	if in.login != nil {
		st := in.login()
		out.login = &st
		out.loginRefused = in.loginRequired && !st.OK
		if out.loginRefused {
			return out
		}
	}
	switch {
	case in.prov.ID == config.ProviderCodex:
		check.Detail = loginSaveDetail(*out.login)
	case in.skipCheck:
	case len(in.pasted) > 0:
		key = string(in.pasted)
	case in.keyRef != "":
		v, err := in.cfg.SecretResolver().Resolve(in.ctx, in.keyRef)
		switch {
		case err == nil:
			key = v
		case strings.HasPrefix(string(in.keyRef), "env://"):
			check.Detail = SafeLine(in.envVar) + " isn't set in this process"
		case strings.HasPrefix(string(in.keyRef), "file://"):
			out.err = errors.New("API key: " + keyFileResolveProblem(err))
			return out
		default:
			check.Detail = "couldn't read the key file"
		}
	}
	if !in.skipCheck && check.Detail == "" {
		check = in.check(in.ctx, in.prov, in.cfg.Connections[in.target].BaseURL, key)
	}
	switch check.State {
	case connection.Rejected:
		out.check, out.rejected = check, true
		return out
	case connection.NotSetUp, connection.Checking:
		check.State = connection.SavedNotChecked
	}
	out.check = check
	if h, err := config.FileHash(in.dir); err != nil || h != in.hash {
		out.err = cmpErr(err, config.ErrConfigChanged)
		return out
	}
	stored := ""
	if len(in.pasted) > 0 {
		conn := in.cfg.Connections[in.target]
		conn.APIKey = fileRefFor(connection.KeyPath(in.home, connection.KeyFileBase(in.target, in.prov.ID)))
		in.cfg.Connections[in.target] = conn
		if err := in.cfg.Validate(); err != nil {
			out.err = err
			return out
		}
		ref, name, err := storeNewKey(in.home, in.target, in.prov.ID, key, in.now)
		if err != nil {
			out.err = err
			return out
		}
		conn.APIKey, stored = ref, name
		in.cfg.Connections[in.target] = conn
	}
	backup, hash, err := saveWithBackup(in.dir, in.cfg, in.hash, in.now)
	out.backup = backup
	if err != nil {
		if stored != "" && removeKey(in.home, stored) != nil {
			out.keyLeft = true
		}
		out.err = err
		return out
	}
	if stored != "" {
		out.storedRef = in.cfg.Connections[in.target].APIKey
	}
	out.cfg, out.hash = in.cfg, hash
	return out
}

func cmpErr(err, def error) error {
	if err != nil {
		return err
	}
	return def
}

func (p *ConnectionPage) applySave(m connSaveMsg) tea.Cmd {
	prov := p.provider()
	var cmd tea.Cmd
	if m.storedRef != "" {
		p.zeroPasted()
		p.draft.keyMode, p.draft.filePath = keyFile, refPath(m.storedRef)
		cmd = p.checkFileCmd()
	}
	if m.login != nil && p.codex != nil {
		p.codex.status = *m.login
	}
	switch {
	case m.loginRefused:
		res := saveResult{tone: connection.ToneDanger, text: loginSaveProblem(*m.login)}
		if m.login.SignInHelps {
			res.action = "Sign in"
		}
		p.setResult(res)
	case m.rejected:
		p.rejectedPaste = p.draft.keyMode == keyPaste
		text := prov.Label + " rejected the key"
		if d := SafeLine(m.check.Detail); d != "" {
			text += " (" + d + ")"
		}
		p.setResult(saveResult{tone: connection.ToneDanger, text: text + ". Not saved.", action: "Paste again"})
	case errors.Is(m.err, config.ErrConfigChanged):
		p.setResult(saveResult{tone: connection.ToneDanger, text: "config.yaml changed on disk since this page loaded. Not saved.", action: "Reload"})
	case m.err != nil:
		text := strings.TrimRight(p.loadErrorText(m.err, ""), ".") + "."
		if !strings.HasPrefix(text, keyErrPrefix) {
			text = "Couldn't save config.yaml: " + text
		}
		res := saveResult{tone: connection.ToneDanger, text: text}
		if m.backup != "" {
			res.note = "Backup: " + p.pathDisplay(m.backup)
		}
		p.setResult(res)
	default:
		return tea.Batch(cmd, p.applySaved(m))
	}
	if m.keyLeft {
		p.result.warn = keyLeftText
	}
	return tea.Batch(cmd, saveFinished)
}

func (p *ConnectionPage) applySaved(m connSaveMsg) tea.Cmd {
	p.cfg, p.hash, p.problems, p.rawProblems, p.loadErr = m.cfg, m.hash, nil, nil, ""
	p.orig = p.draftFromConfig(m.cfg)
	p.draft = p.orig
	p.editing = false
	p.closeList()
	p.bumpKey()
	res := savedResult(m.check)
	if m.backup != "" {
		res.note = "Backup: " + p.pathDisplay(m.backup)
		if !*p.rewriteNoted {
			res.note, *p.rewriteNoted = "Rewrites config.yaml; comments aren't kept. "+res.note, true
		}
	}
	p.setResult(res)
	p.savedRev = m.gen
	saved := ConnectionSavedMsg{Config: m.cfg, Hash: m.hash, BackupPath: m.backup, Check: m.check, Rev: m.gen}
	return tea.Batch(p.checkFileCmd(), func() tea.Msg { return saved })
}

func savedResult(c connection.CheckResult) saveResult {
	detail := SafeLine(c.Detail)
	switch c.State {
	case connection.KeyWorks, connection.Working:
		return saveResult{saved: true, tone: connection.ToneOK, text: "Saved. Chat is ready.", goChat: true}
	case connection.Unreachable:
		return saveResult{saved: true, tone: connection.ToneWarn, text: "Saved, not checked. Couldn't reach " + strings.TrimRight(detail, ".") + ".", action: "Check again"}
	}
	text := "Saved, not checked."
	if detail != "" {
		text = "Saved, not checked (" + detail + ")."
	}
	return saveResult{saved: true, tone: connection.ToneWarn, text: text, goChat: true}
}

func (p *ConnectionPage) pathDisplay(path string) string {
	return SafeLine(p.shorten(path))
}

func (p *ConnectionPage) setResult(r saveResult) {
	p.result = r
	if r.action != "Paste again" || p.mode != modeKey {
		p.mode = modeEdit
		p.focus = rowSave
		if r.action != "" {
			p.focus = rowAction
		}
	}
}

func (p *ConnectionPage) applied(cause string) {
	if !p.result.saved || cause == "" {
		return
	}
	p.result = saveResult{saved: true, tone: connection.ToneDanger, text: "Saved, but Chat can't connect: " + strings.TrimRight(cause, ".") + ". Update the connection and save again.", note: p.result.note}
	if p.focus == rowAction {
		p.focus = rowSave
	}
}

func (p *ConnectionPage) recheck() tea.Cmd {
	if p.cfg == nil {
		return nil
	}
	cfg, conn := p.cfg, p.cfg.Connections[p.connID]
	prov := providerOf(conn.Provider)
	p.checkGen = connGen.Add(1)
	p.result = saveResult{saved: true, tone: connection.ToneMuted, text: "Checking the key…", note: p.result.note}
	p.focus = rowSave
	gen, ctx, check := p.checkGen, p.ctx, p.check
	return func() tea.Msg {
		key := ""
		if !conn.APIKey.IsZero() {
			v, err := cfg.SecretResolver().Resolve(ctx, conn.APIKey)
			if err != nil {
				return connRecheckMsg{gen, connection.CheckResult{State: connection.SavedNotChecked, Detail: "couldn't read the key"}}
			}
			key = v
		}
		return connRecheckMsg{gen, check(ctx, prov, conn.BaseURL, key)}
	}
}

func (p *ConnectionPage) applyRecheck(res connection.CheckResult) tea.Cmd {
	note := p.result.note
	switch res.State {
	case connection.KeyWorks:
		text := "Key works"
		if n := len(res.Models); n == 1 {
			text = "Key works · 1 model available"
		} else if n > 1 {
			text = fmt.Sprintf("Key works · %d models available", n)
		}
		p.setResult(saveResult{saved: true, tone: connection.ToneOK, text: text, goChat: true})
	case connection.Rejected:
		text := p.provider().Label + " rejected the key"
		if d := SafeLine(res.Detail); d != "" {
			text += " (" + d + ")"
		}
		p.setResult(saveResult{tone: connection.ToneDanger, text: text + ".", action: "Paste again"})
	default:
		p.setResult(savedResult(res))
	}
	p.result.note = note
	state := ConnectionStateMsg{State: res.State, Rev: p.savedRev}
	return func() tea.Msg { return state }
}

func (p *ConnectionPage) activateAction() tea.Cmd {
	switch p.result.action {
	case "Paste again":
		p.result, p.rejectedPaste = saveResult{}, false
		p.zeroPasted()
		if !p.hasKeyRow() {
			return nil
		}
		p.mode = modeKey
		p.keySel = max(0, slices.Index(p.keyOptions(), keyPaste))
		if p.draft.keyMode != keyPaste {
			return p.setKeyMode(keyPaste)
		}
		p.bumpKey()
	case "Sign in":
		p.result, p.focus = saveResult{}, rowSave
		if p.usesCodex() {
			p.focus = rowLogin
		}
		return p.activateLogin()
	case "Check again":
		return p.recheck()
	case "Reload":
		return p.Load()
	}
	return nil
}

func (p *ConnectionPage) resultMarkSpan(tone connection.Tone) cellSpan {
	if p.theme.Plain {
		return span(plainTonePrefix(tone), p.theme.Body)
	}
	switch tone {
	case connection.ToneOK:
		return span("✓ ", p.theme.OK)
	case connection.ToneWarn:
		return span("▲ ", p.theme.Warn)
	case connection.ToneDanger:
		return span("✗ ", p.theme.Err)
	}
	return spanPlain("")
}

func (p *ConnectionPage) resultSpans() (mark cellSpan, text string, action []cellSpan) {
	if p.saving {
		text := "Checking the key and saving…"
		if p.usesCodex() {
			text = "Checking the sign-in and saving…"
		}
		return p.resultMarkSpan(connection.ToneMuted), text, nil
	}
	r := p.result
	if r.text == "" {
		return cellSpan{}, "", nil
	}
	switch {
	case r.goChat:
		action = []cellSpan{span("1", p.theme.Key), span(" Go to chat", p.theme.AccentPlain)}
	case r.action != "":
		action = []cellSpan{p.markInlineSpan(p.mode == modeEdit && p.focus == rowAction), span(r.action, p.theme.AccentPlain)}
	}
	return p.resultMarkSpan(r.tone), r.text, action
}

func (p *ConnectionPage) buttonSpanRows(line, right []cellSpan, w int) [][]cellSpan {
	mark, text, action := p.resultSpans()
	if text == "" {
		return withRightSpans(line, right, "    ", w)
	}
	st := p.resultStyle()
	inline := make([]cellSpan, 0, len(line)+4+len(action))
	inline = append(inline, line...)
	inline = append(inline, spanPlain("   "), mark, span(text, st))
	if len(action) > 0 {
		inline = append(inline, spanPlain("   "))
		inline = append(inline, action...)
	}
	var rows [][]cellSpan
	if len(right) == 0 && spansWidth(inline)+2 <= w {
		rows = [][]cellSpan{inline}
	} else {
		rows = withRightSpans(line, right, "    ", w)
		markW := ansi.StringWidth(mark.text)
		cont := "    " + strings.Repeat(" ", markW)
		for i, l := range wrapPlain(text, max(8, w-2-len(cont))) {
			if i == 0 {
				rows = append(rows, []cellSpan{spanPlain("    "), mark, span(l, st)})
			} else {
				rows = append(rows, []cellSpan{spanPlain(cont), span(l, st)})
			}
		}
		if len(action) > 0 {
			last := rows[len(rows)-1]
			if spansWidth(last)+3+spansWidth(action)+2 <= w {
				rows[len(rows)-1] = append(append(last, spanPlain("   ")), action...)
			} else {
				rows = append(rows, append([]cellSpan{spanPlain(cont)}, action...))
			}
		}
	}
	if p.result.warn != "" && !p.saving {
		rows = append(rows, p.markedSpanRows(connection.ToneWarn, p.theme.Body, p.result.warn, w)...)
	}
	if p.result.note != "" && !p.saving {
		rows = append(rows, wrapSpanRows("    ", p.theme.Muted, p.result.note, w-2)...)
	}
	return rows
}

func (p *ConnectionPage) markedSpanRows(tone connection.Tone, st lipgloss.Style, text string, w int) [][]cellSpan {
	mark := p.resultMarkSpan(tone)
	cont := "    " + strings.Repeat(" ", ansi.StringWidth(mark.text))
	lines := wrapPlain(text, max(8, w-2-len(cont)))
	out := make([][]cellSpan, len(lines))
	for i, l := range lines {
		if i == 0 {
			out[i] = []cellSpan{spanPlain("    "), mark, span(l, st)}
		} else {
			out[i] = []cellSpan{spanPlain(cont), span(l, st)}
		}
	}
	return out
}

func (p *ConnectionPage) resultStyle() lipgloss.Style {
	switch {
	case p.saving || p.result.tone == connection.ToneMuted:
		return p.theme.Muted
	case p.result.tone == connection.ToneDanger:
		return p.theme.Err
	}
	return p.theme.Body
}
