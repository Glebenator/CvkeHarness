// Implements the Config › Connection page for choosing a provider, key and models in place.

package tui

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"

	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/connection"
	"github.com/glebenator/cvkeharness/internal/sandbox"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

type OpenConnectionMsg struct{}

type connMode int

const (
	modeProviders connMode = iota
	modeEdit
	modeKey
	modeRepair
)

type keyMode int

const (
	keyNone keyMode = iota
	keyPaste
	keyEnv
	keyFile
	keyKeep
)

type editRow int

const (
	rowProvider editRow = iota
	rowKey
	rowLogin
	rowBaseURL
	rowPrimary
	rowFast
	rowReviewer
	rowSave
	rowDiscard
	rowAction
)

type modelsState int

const (
	modelsIdle modelsState = iota
	modelsLoading
	modelsReady
	modelsFailed
	modelsTypeOnly
)

const (
	fileHint = "Absolute path, ~ allowed"
	fileRule = "Must be readable only by the owner (chmod 600)."
)

const (
	maxPastedKey   = 4096
	lmProbeTimeout = 2 * time.Second
	labelWidth     = 16
	valueCol       = 22
	providerCol    = 19
	keyLabelWidth  = 20
)

const (
	unsetReviewer = "Uses Fast"
	reviewerHint  = "A different model family from Primary works best."
)

var connGen atomic.Uint64

type draft struct {
	providerID, baseURL, primary, fast, fastConn string
	reviewer, reviewerConn                       string
	keyMode                                      keyMode
	envVar, filePath                             string
	pasted                                       []byte
}

func sameFields(a, b draft) bool {
	if a.providerID != b.providerID || a.baseURL != b.baseURL || a.primary != b.primary ||
		a.fast != b.fast || a.fastConn != b.fastConn || a.reviewer != b.reviewer || a.reviewerConn != b.reviewerConn || a.keyMode != b.keyMode {
		return false
	}
	switch a.keyMode {
	case keyEnv:
		return a.envVar == b.envVar
	case keyFile:
		return a.filePath == b.filePath
	}
	return true
}

type (
	connectionLoadedMsg struct {
		gen      uint64
		cfg      *config.Config
		problems []string
		err      error
		hash     string
		envKeys  map[string]bool
		sandbox  sandbox.Status
		realDir  string
		homes    []string
	}
	lmStudioProbeMsg struct {
		gen uint64
		res connection.CheckResult
	}
	connModelsMsg struct {
		gen uint64
		res connection.CheckResult
	}
	keyFileCheckMsg struct {
		gen    uint64
		reason string
	}
)

type listEntry struct {
	label, model, conn, note string
	aside, asTyped           bool
}

type listKey struct{ model, conn string }

type ConnectionPage struct {
	opts      ConfigOptions
	theme     Theme
	ctx       context.Context
	lookupEnv func(string) (string, bool)
	check     func(context.Context, connection.Provider, string, string) connection.CheckResult
	sandboxFn func() sandbox.Status
	busy      func() string

	execProcess            func(*exec.Cmd, tea.ExecCallback) tea.Cmd
	codex                  *codexInfo
	codexGen               uint64
	signingIn, signInFirst bool
	preparing              bool

	rewriteNoted          *bool
	saving, rejectedPaste bool
	saveGen, checkGen     uint64
	savedRev              uint64
	result                saveResult

	mode                       connMode
	loading, wantClose         bool
	loadGen, keyGen, fileGen   uint64
	cfg                        *config.Config
	hash, connID, keepRef      string
	loadErr, note, errNote     string
	problems, rawProblems      []string
	envKeys                    map[string]bool
	sandbox                    sandbox.Status
	lmProbe                    *connection.CheckResult
	homes                      []string
	realDir                    string
	orig, draft                draft
	provSel, keySel, repairSel int
	focus                      editRow

	cursor      fieldCursor
	editing     bool
	editBuf     string
	listOpen    bool
	listRow     editRow
	filter      string
	listPick    listKey
	listPicked  bool
	pendingKeys map[uint64]string
	models      []string
	modelSet    map[string]bool
	modelsSt    modelsState
	modelsLine  string
	fileReason  string
	fileChecked bool
}

func newConnectionPage(opts ConfigOptions, theme Theme) *ConnectionPage {
	p := &ConnectionPage{
		opts: opts, theme: theme, ctx: opts.Context, lookupEnv: opts.LookupEnv,
		check: opts.Check, sandboxFn: opts.SandboxStatus, loading: true, rewriteNoted: new(bool),
		homes: []string{operatorHome(opts.HomeDir)}, execProcess: tea.ExecProcess,
	}
	if p.ctx == nil {
		p.ctx = context.Background()
	}
	if p.lookupEnv == nil {
		p.lookupEnv = os.LookupEnv
	}
	if p.check == nil {
		p.check = connection.Check
	}
	if p.sandboxFn == nil {
		p.sandboxFn = func() sandbox.Status { return sandbox.Default().Status() }
	}
	return p
}

func (p *ConnectionPage) Load() tea.Cmd {
	p.loadGen, p.saveGen, p.checkGen, p.codexGen = connGen.Add(1), connGen.Add(1), connGen.Add(1), connGen.Add(1)
	p.codex, p.signingIn, p.signInFirst, p.preparing = nil, false, false, false
	p.loading, p.saving, p.rejectedPaste, p.result = true, false, false, saveResult{}
	gen, dir, lookup, sbFn, home := p.loadGen, configDirOf(p.opts), p.lookupEnv, p.sandboxFn, p.opts.HomeDir
	return func() tea.Msg {
		hash, herr := config.FileHash(dir)
		cfg, problems, err := config.LoadForRepair(dir)
		if err == nil && herr != nil {
			cfg, problems, err = nil, nil, herr
		}
		realDir, _ := evalSymlinks(dir)
		return connectionLoadedMsg{gen: gen, cfg: cfg, problems: problems, err: err, hash: hash, envKeys: connection.DetectEnvKeys(lookup), sandbox: sbFn(), realDir: realDir, homes: resolveHomes(home)}
	}
}

func (p *ConnectionPage) Dirty() bool {
	return len(p.draft.pasted) > 0 || !sameFields(p.draft, p.orig)
}

func (p *ConnectionPage) CapturesInput() bool {
	return !p.loading && (p.mode == modeKey || (p.mode == modeEdit && (p.listOpen || p.editing)))
}

func (p *ConnectionPage) Hints() []KeyHint {
	switch {
	case p.loading:
		return []KeyHint{{"Esc", "Back"}}
	case p.mode == modeProviders:
		return []KeyHint{{"↑↓", "Choose"}, {"Enter", "Continue"}, {"Esc", "Back"}}
	case p.mode == modeRepair:
		return []KeyHint{{"←→", "Choose"}, {"Enter", map[bool]string{true: "Start fresh", false: "Edit config.yaml"}[p.repairSel == 0]}, {"Esc", "Back"}}
	case p.mode == modeKey:
		return []KeyHint{{"↑↓", "Choose"}, {"Enter", p.keyEnterLabel()}, {"Esc", "Back"}}
	case p.listOpen:
		return []KeyHint{{"↑↓", "Choose"}, {"Enter", "Use model"}, {"Esc", "Cancel"}}
	case p.editing:
		return []KeyHint{{"Enter", "Use URL"}, {"Esc", "Cancel"}}
	}
	label := "Edit"
	switch p.normFocus() {
	case rowProvider:
		label = "Change provider"
	case rowLogin:
		label = p.loginEnterLabel()
	case rowSave:
		label = "Save changes"
	case rowDiscard:
		label = "Discard changes"
	case rowAction:
		label = p.result.action
	}
	hints := []KeyHint{{"↑↓", "Move"}, {"Enter", label}}
	if p.result.goChat {
		hints = append(hints, KeyHint{"1", "Go to chat"})
	}
	return append(hints, KeyHint{"Esc", "Back"})
}

func (p *ConnectionPage) Update(msg tea.Msg) (*ConnectionPage, tea.Cmd) {
	switch m := msg.(type) {
	case connectionLoadedMsg:
		if m.gen == p.loadGen {
			return p, p.applyLoaded(m)
		}
	case lmStudioProbeMsg:
		if m.gen == p.loadGen {
			res := m.res
			p.lmProbe = &res
		}
	case connModelsMsg:
		delete(p.pendingKeys, m.gen)
		if m.gen == p.keyGen && p.modelsSt == modelsLoading {
			p.applyModels(m.res)
		}
	case keyFileCheckMsg:
		if m.gen == p.fileGen {
			p.fileReason, p.fileChecked = m.reason, true
		}
	case codexInfoMsg:
		if m.gen == p.codexGen {
			return p, p.applyCodex(m)
		}
	case codexRanMsg:
		if m.gen == p.codexGen {
			return p, p.readCodex(codexInfoMsg{step: codexDone, runErr: m.err})
		}
	case connSaveMsg:
		if m.gen == p.saveGen && p.saving {
			p.saving = false
			return p, p.applySave(m)
		}
		if !p.saving {
			return p, saveFinished
		}
	case connSaveRefusedMsg:
		if m.gen == p.saveGen && p.saving {
			p.saving, p.result, p.errNote = false, saveResult{}, ""
			p.note = waitsText(m.reason)
		}
	case connRecheckMsg:
		if m.gen == p.checkGen {
			return p, p.applyRecheck(m.res)
		}
	case tea.KeyMsg:
		if p.saving {
			return p, nil
		}
		if p.loading {
			if m.Type == tea.KeyEsc {
				p.wantClose = true
			}
			return p, nil
		}
		p.signInFirst = false
		return p, p.handleKey(m)
	}
	return p, nil
}

func (p *ConnectionPage) applyLoaded(m connectionLoadedMsg) tea.Cmd {
	p.zeroPasted()
	p.loading, p.hash, p.envKeys, p.sandbox = false, m.hash, m.envKeys, m.sandbox
	if len(m.homes) > 0 {
		p.homes, p.realDir = m.homes, m.realDir
	}
	p.cfg, p.connID, p.keepRef, p.loadErr, p.problems, p.rawProblems = nil, "", "", "", nil, m.problems
	p.note, p.errNote, p.editing = "", "", false
	p.closeList()
	if m.err != nil && !errors.Is(m.err, config.ErrNoConfig) {
		p.loadErr = p.loadErrorText(m.err, m.realDir)
		p.orig, p.draft = draft{}, draft{}
		p.mode, p.repairSel = modeRepair, 0
	} else {
		p.cfg = m.cfg
		for _, pr := range m.problems {
			p.problems = append(p.problems, problemText(pr))
		}
		p.orig = p.draftFromConfig(m.cfg)
		p.draft = p.orig
		p.enterDraftMode()
	}
	p.bumpKey()
	return tea.Batch(p.probeLMStudio(), p.checkFileCmd(), p.loadCodex())
}

func (p *ConnectionPage) enterDraftMode() {
	if p.draft.providerID == "" {
		p.mode, p.provSel = modeProviders, 0
		if p.loadErr != "" {
			p.mode = modeRepair
		}
		return
	}
	p.mode, p.focus = modeEdit, rowPrimary
	switch {
	case p.hasKeyRow() && p.keyMissing():
		p.focus = rowKey
	case p.usesCodex() && (p.codex == nil || !p.codex.status.OK):
		p.focus, p.signInFirst = rowLogin, p.codex == nil
	}
}

func (p *ConnectionPage) draftFromConfig(cfg *config.Config) draft {
	var d draft
	if cfg == nil {
		return d
	}
	b := cfg.Models.Primary
	conn, ok := cfg.Connections[b.Connection]
	if !ok {
		return d
	}
	p.connID = b.Connection
	d.providerID = strings.ToLower(strings.TrimSpace(conn.Provider))
	d.baseURL, d.primary = strings.TrimSpace(conn.BaseURL), strings.TrimSpace(b.Model)
	optional := func(m config.ModelBinding) (model, conn string) {
		model = strings.TrimSpace(m.Model)
		if model != "" && m.Connection != b.Connection {
			conn = m.Connection
		}
		return model, conn
	}
	d.fast, d.fastConn = optional(cfg.Models.Fast)
	d.reviewer, d.reviewerConn = optional(cfg.Models.Reviewer)
	prov := providerOf(d.providerID)
	d.envVar = prov.EnvVar
	ref := strings.TrimSpace(string(conn.APIKey))
	kind, kerr := conn.APIKey.Kind()
	switch {
	case d.providerID == config.ProviderCodex, conn.APIKey.IsZero() && prov.Keyless:
		d.keyMode = keyNone
	case conn.APIKey.IsZero() && p.envKeys[d.providerID]:
		d.keyMode = keyEnv
	case conn.APIKey.IsZero(), kerr != nil:
		d.keyMode = keyPaste
	case kind == config.SecretRefEnv:
		d.keyMode, d.envVar = keyEnv, strings.TrimPrefix(ref, "env://")
	case kind == config.SecretRefFile:
		d.keyMode, d.filePath = keyFile, refPath(conn.APIKey)
	default:
		d.keyMode, p.keepRef = keyKeep, SafeLine(conn.APIKey.SafeDisplay())
	}
	return d
}

func providerOf(id string) connection.Provider {
	if pr, ok := connection.ProviderByID(id); ok {
		return pr
	}
	return connection.Provider{ID: id, Label: id}
}

func (p *ConnectionPage) provider() connection.Provider { return providerOf(p.draft.providerID) }

func (p *ConnectionPage) knownProvider() bool {
	_, ok := connection.ProviderByID(p.draft.providerID)
	return ok
}

func (p *ConnectionPage) hasKeyRow() bool {
	return !p.usesCodex() && p.knownProvider() && !p.provider().Keyless
}

func (p *ConnectionPage) keyReady() bool {
	switch p.draft.keyMode {
	case keyPaste:
		return len(p.draft.pasted) > 0
	case keyEnv:
		v, ok := p.lookupEnv(p.draft.envVar)
		return envNameRe.MatchString(p.draft.envVar) && ok && strings.TrimSpace(v) != ""
	case keyFile:
		return strings.TrimSpace(p.draft.filePath) != "" && p.fileChecked && p.fileReason == ""
	}
	return true
}

func (p *ConnectionPage) keyMissing() bool {
	if p.draft.keyMode == keyFile {
		return strings.TrimSpace(p.draft.filePath) == "" || (p.fileChecked && p.fileReason != "")
	}
	return !p.keyReady()
}

func (p *ConnectionPage) fileChecking() bool {
	return p.draft.keyMode == keyFile && strings.TrimSpace(p.draft.filePath) != "" && !p.fileChecked
}

func (p *ConnectionPage) keyFilePath() string {
	return expandHome(operatorHome(p.opts.HomeDir), p.draft.filePath)
}

func (p *ConnectionPage) bumpKey() {
	p.keyGen, p.checkGen = connGen.Add(1), connGen.Add(1)
	p.models, p.modelSet, p.modelsSt, p.modelsLine = nil, nil, modelsIdle, ""
}

func (p *ConnectionPage) zeroPasted() {
	clear(p.draft.pasted[:cap(p.draft.pasted)])
	p.draft.pasted = nil
}

func (p *ConnectionPage) discard() tea.Cmd {
	p.zeroPasted()
	p.result, p.rejectedPaste = saveResult{}, false
	p.draft = p.orig
	p.editing, p.note, p.errNote = false, "", ""
	p.closeList()
	p.bumpKey()
	p.enterDraftMode()
	return p.checkFileCmd()
}

func (p *ConnectionPage) probeLMStudio() tea.Cmd {
	lm, ok := connection.ProviderByID("lmstudio")
	if !ok || p.opts.NoHostProbes {
		return nil
	}
	gen, ctx, check := p.loadGen, p.ctx, p.check
	return func() tea.Msg {
		cctx, cancel := context.WithTimeout(ctx, lmProbeTimeout)
		defer cancel()
		return lmStudioProbeMsg{gen, check(cctx, lm, lm.DefaultBaseURL, "")}
	}
}

func (p *ConnectionPage) checkFileCmd() tea.Cmd {
	p.fileGen = connGen.Add(1)
	p.fileChecked, p.fileReason = false, ""
	if p.draft.keyMode != keyFile || strings.TrimSpace(p.draft.filePath) == "" {
		return nil
	}
	gen, raw, home := p.fileGen, p.draft.filePath, operatorHome(p.opts.HomeDir)
	return func() tea.Msg { return keyFileCheckMsg{gen, keyFileProblem(home, raw, runtime.GOOS)} }
}

func expandHome(home, raw string) string {
	path := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(raw), "file://"))
	switch {
	case path == "~":
		return home
	case strings.HasPrefix(path, "~/"), strings.HasPrefix(path, `~\`):
		return filepath.Join(home, path[2:])
	}
	return path
}

func keyFileProblem(home, raw, goos string) string {
	path := expandHome(home, raw)
	if !filepath.IsAbs(path) {
		return "Path isn't absolute. Enter an absolute path, or start it with ~/."
	}
	fi, err := os.Stat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "No file at this path. Check the path and try again."
	case err != nil:
		return "Couldn't check this file. Check the folder's permissions and try again."
	case fi.IsDir():
		return "This is a folder. Enter the path to the key file."
	case !fi.Mode().IsRegular():
		return "This isn't a regular file. Point to a plain file that holds only the key."
	}
	perm := fi.Mode().Perm()
	switch {
	case goos == "windows", perm == 0o600, perm == 0o400:
	case perm&0o077 != 0:
		return fmt.Sprintf("The file's mode is %04o, so other users can open it. Make it readable only by the owner (chmod 600), then try again.", perm)
	default:
		return fmt.Sprintf("The file's mode is %04o, which isn't allowed for a key file. Make it readable only by the owner (chmod 600), then try again.", perm)
	}
	if _, err := (&config.Config{}).SecretResolver().Resolve(context.Background(), fileRefFor(path)); err != nil {
		return keyFileResolveProblem(err)
	}
	return ""
}

func keyFileResolveProblem(err error) string {
	msg := err.Error()
	has := func(subs ...string) bool {
		for _, s := range subs {
			if strings.Contains(msg, s) {
				return true
			}
		}
		return false
	}
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "No file at this path. Check the path and try again."
	case errors.Is(err, config.ErrDirWritable):
		return "A folder above this file can be changed by other users. Move the file to a private folder, then try again."
	case errors.Is(err, config.ErrDirOwner):
		return "A folder above this file belongs to another user. Move the file to a folder this user owns, then try again."
	case errors.Is(err, config.ErrNotDirectory):
		return "A part of this path isn't a folder. Check the path and try again."
	case has("symlink"):
		return "The path is a symlink. Enter the path of the real file."
	case has("hard link"):
		return "The file has more than one hard link. Copy it to a new file, then use the copy."
	case has("changed while"):
		return "The file changed while it was being checked. Try again."
	case has("is owned by uid"):
		return "The file belongs to another user. Make it owned by this user, then try again."
	case has("has permissions", "owner-only file DACL", "validate private file"):
		return "Other users can open this file. Make it readable only by the owner, then try again."
	case has("not a regular file"):
		return "This isn't a regular file. Point to a plain file that holds only the key."
	case has("secret file is empty"):
		return "The file is empty. Write the key to it, then try again."
	case has("size limit", "byte limit", "larger than"):
		return fmt.Sprintf("The file is larger than %d KiB. Point to a file that holds only the key.", config.MaxSecretFileBytes>>10)
	case has("too short to be masked"):
		return "The key in this file is too short to keep hidden. Use a key of at least 6 characters."
	}
	return "Couldn't read a key from this file. Make sure it holds only the key and is readable only by the owner (chmod 600)."
}

func (p *ConnectionPage) fetchModels() tea.Cmd {
	if p.modelsSt != modelsIdle {
		return nil
	}
	prov := p.provider()
	if prov.ID == config.ProviderCodex {
		p.modelsSt = modelsTypeOnly
		if p.codex != nil && len(p.codex.models) > 0 {
			p.applyModels(connection.CheckResult{State: connection.KeyWorks, Models: p.codex.models})
		}
		return nil
	}
	key, why := p.keyForCheck(prov)
	if why != "" {
		p.modelsSt, p.modelsLine = modelsFailed, "Couldn't load models ("+why+"). Type a model ID."
		return nil
	}
	p.modelsSt = modelsLoading
	gen, ctx, check, base := p.keyGen, p.ctx, p.check, p.draft.baseURL
	if key != "" && p.draft.keyMode == keyPaste {
		if p.pendingKeys == nil {
			p.pendingKeys = map[uint64]string{}
		}
		p.pendingKeys[gen] = key
	}
	return func() tea.Msg { return connModelsMsg{gen, check(ctx, prov, base, key)} }
}

func (p *ConnectionPage) keyForCheck(prov connection.Provider) (string, string) {
	if prov.Keyless {
		return "", ""
	}
	switch p.draft.keyMode {
	case keyPaste:
		if len(p.draft.pasted) == 0 {
			return "", "no key yet"
		}
		return string(p.draft.pasted), ""
	case keyEnv:
		if v, ok := p.lookupEnv(p.draft.envVar); ok && envNameRe.MatchString(p.draft.envVar) && strings.TrimSpace(v) != "" {
			return v, ""
		}
		return "", SafeLine(p.draft.envVar) + " isn't set in this process"
	case keyFile:
		return "", "the key file is read when saving"
	}
	return "", "the key is read when saving"
}

func (p *ConnectionPage) applyModels(res connection.CheckResult) {
	switch {
	case res.State == connection.KeyWorks && len(res.Models) > 0:
		p.models, p.modelsSt = slices.Clone(res.Models), modelsReady
		p.modelSet = make(map[string]bool, len(p.models))
		for _, m := range p.models {
			p.modelSet[m] = true
		}
		return
	case res.State == connection.Unreachable:
		p.modelsLine = "Couldn't reach " + SafeLine(res.Detail) + ". Type a model ID."
	case res.Detail != "":
		p.modelsLine = "Couldn't load models (" + SafeLine(res.Detail) + "). Type a model ID."
	case res.State == connection.KeyWorks:
		p.modelsLine = "Couldn't load models (the list was empty). Type a model ID."
	default:
		p.modelsLine = "Couldn't load models (" + strings.ToLower(res.State.Label()) + "). Type a model ID."
	}
	p.modelsSt = modelsFailed
}

func (p *ConnectionPage) handleKey(k tea.KeyMsg) tea.Cmd {
	ks := k.String()
	if k.Type == tea.KeyRunes && p.CapturesInput() {
		ks = ""
	}
	if ks == "esc" || (ks == "left" && !p.CapturesInput() && p.mode != modeRepair) {
		return p.escape()
	}
	switch p.mode {
	case modeProviders:
		return p.keyProviders(ks)
	case modeRepair:
		return p.keyRepair(ks)
	case modeKey:
		return p.keyKeyPage(k, ks)
	}
	switch {
	case p.listOpen:
		p.keyList(k, ks)
		return nil
	case p.editing:
		p.keyBaseURL(k, ks)
		return nil
	}
	return p.keyEdit(ks)
}

func (p *ConnectionPage) escape() tea.Cmd {
	switch {
	case p.listOpen:
		p.closeList()
	case p.editing:
		p.editing, p.errNote = false, ""
	case p.mode == modeKey:
		p.mode, p.focus, p.errNote = modeEdit, rowKey, ""
	case p.mode == modeProviders && p.draft.providerID != "":
		p.mode = modeEdit
	case p.mode == modeProviders && p.loadErr != "":
		p.mode = modeRepair
	case p.Dirty() && p.draft.providerID != "":
		p.mode, p.focus = modeEdit, rowDiscard
	default:
		p.wantClose = true
	}
	return nil
}

func (p *ConnectionPage) keyProviders(ks string) tea.Cmd {
	provs := connection.Providers()
	switch ks {
	case "up", "k":
		p.provSel = clampIdx(p.provSel-1, len(provs))
	case "down", "j":
		p.provSel = clampIdx(p.provSel+1, len(provs))
	case "enter":
		return p.chooseProvider(provs[clampIdx(p.provSel, len(provs))])
	}
	return nil
}

func (p *ConnectionPage) chooseProvider(pr connection.Provider) tea.Cmd {
	p.note, p.errNote = "", ""
	if pr.ID == p.draft.providerID {
		p.enterDraftMode()
		return nil
	}
	p.zeroPasted()
	if pr.ID == p.orig.providerID {
		p.draft = p.orig
	} else {
		d := draft{providerID: pr.ID, baseURL: pr.DefaultBaseURL, envVar: pr.EnvVar, keyMode: keyPaste}
		if p.draft.fastConn != "" {
			d.fast, d.fastConn = p.draft.fast, p.draft.fastConn
		}
		if p.draft.reviewerConn != "" {
			d.reviewer, d.reviewerConn = p.draft.reviewer, p.draft.reviewerConn
		}
		switch {
		case pr.Keyless, pr.ID == config.ProviderCodex:
			d.keyMode = keyNone
		case p.envKeys[pr.ID]:
			d.keyMode = keyEnv
		}
		p.draft = d
	}
	p.bumpKey()
	p.enterDraftMode()
	return tea.Batch(p.checkFileCmd(), p.loadCodex())
}

func (p *ConnectionPage) keyRepair(ks string) tea.Cmd {
	switch ks {
	case "left", "up", "h", "k":
		p.repairSel = 0
	case "right", "down", "l", "j":
		p.repairSel = 1
	case "enter":
		if p.repairSel == 1 {
			p.note = "Edit " + p.cfgPathDisplay() + ", then press r on the Config tab."
			return nil
		}
		p.zeroPasted()
		p.draft, p.note, p.mode, p.provSel = draft{}, "", modeProviders, 0
	}
	return nil
}

func (p *ConnectionPage) cfgPathDisplay() string {
	return SafeLine(p.shorten(config.PathIn(configDirOf(p.opts))))
}

func (p *ConnectionPage) shorten(path string) string {
	return shortenWith(p.homes, path)
}

func (p *ConnectionPage) focusables() []editRow {
	rows := []editRow{rowProvider}
	if p.usesCodex() {
		rows = append(rows, rowLogin)
	}
	if p.hasKeyRow() {
		rows = append(rows, rowKey)
	}
	if p.provider().EditableBaseURL {
		rows = append(rows, rowBaseURL)
	}
	rows = append(rows, rowPrimary, rowFast, rowReviewer, rowSave)
	if p.Dirty() {
		rows = append(rows, rowDiscard)
	}
	if p.result.action != "" {
		rows = append(rows, rowAction)
	}
	return rows
}

func (p *ConnectionPage) normFocus() editRow {
	rows := p.focusables()
	if !slices.Contains(rows, p.focus) {
		if p.focus == rowDiscard || p.focus == rowAction {
			p.focus = rowSave
		} else {
			p.focus = rowPrimary
		}
	}
	return p.focus
}

func (p *ConnectionPage) keyEdit(ks string) tea.Cmd {
	rows := p.focusables()
	i := slices.Index(rows, p.normFocus())
	switch ks {
	case "up", "k":
		p.focus = rows[clampIdx(i-1, len(rows))]
	case "down", "j":
		p.focus = rows[clampIdx(i+1, len(rows))]
	case "right":
		// Opening an editor is safe. Only Enter can save, discard or retry.
		switch rows[i] {
		case rowProvider, rowKey, rowBaseURL, rowPrimary, rowFast, rowReviewer:
			return p.activate(rows[i])
		}
	case "enter":
		return p.activate(rows[i])
	}
	return nil
}

func (p *ConnectionPage) activate(row editRow) tea.Cmd {
	if row != rowLogin {
		p.dropSignIn()
	}
	p.note, p.errNote = "", ""
	if row == rowAction {
		return p.activateAction()
	}
	if row != rowSave {
		p.result = saveResult{}
	}
	switch row {
	case rowProvider:
		p.mode = modeProviders
		p.provSel = max(0, slices.IndexFunc(connection.Providers(), func(pr connection.Provider) bool { return pr.ID == p.draft.providerID }))
	case rowKey:
		p.cursor = 0
		p.mode = modeKey
		p.keySel = max(0, slices.Index(p.keyOptions(), p.draft.keyMode))
	case rowLogin:
		return p.activateLogin()
	case rowBaseURL:
		p.cursor = 0
		p.editing, p.editBuf = true, p.draft.baseURL
	case rowPrimary, rowFast, rowReviewer:
		return p.openList(row)
	case rowSave:
		return p.save()
	case rowDiscard:
		return p.discard()
	}
	return nil
}

func (p *ConnectionPage) draftProblem() string {
	d, prov := p.draft, p.provider()
	switch {
	case d.providerID == "":
		return "No provider is chosen. Choose a provider, then save."
	case !p.knownProvider():
		return "Provider isn't supported. Choose another provider, then save."
	case p.hasKeyRow() && d.keyMode == keyPaste && len(d.pasted) == 0:
		return "API key isn't set. Paste a key, or choose another option."
	case p.hasKeyRow() && d.keyMode == keyEnv && !envNameRe.MatchString(d.envVar):
		return "API key: variable name isn't valid. Use uppercase letters, digits, and _, for example " + prov.EnvVar + "."
	case p.hasKeyRow() && d.keyMode == keyFile && strings.TrimSpace(d.filePath) == "":
		return "API key: no file path is set. Enter the path to a key file."
	case p.hasKeyRow() && d.keyMode == keyFile && p.fileChecking():
		return "API key: the key file is still being checked. Save again in a moment."
	case p.hasKeyRow() && d.keyMode == keyFile && p.fileReason != "":
		return "API key: " + p.fileReason
	case strings.TrimSpace(d.primary) == "":
		return "Primary model isn't set. Choose one, then save."
	case p.secretModel(d.primary) || p.secretModel(d.fast) || p.secretModel(d.reviewer):
		return "A model ID contains the API key. Choose another model, then save."
	case d.fast != "" && d.fastConn != "" && !p.connConfigured(d.fastConn):
		return "Fast model can't be saved: connection " + p.maskKeys(d.fastConn) + " isn't configured. Choose another Fast model, then save."
	case d.reviewer != "" && d.reviewerConn != "" && !p.connConfigured(d.reviewerConn):
		return "Reviewer model can't be saved: connection " + p.maskKeys(d.reviewerConn) + " isn't configured. Choose another Reviewer model, then save."
	}
	return ""
}

func refusalText(r refusal, kind inputField) string {
	switch r {
	case refusedSecret:
		msg := "That looks like an API key, so the field was cleared. Enter " + kind.want() + " instead."
		if kind == fieldEnv || kind == fieldFile {
			msg += " To use the key itself, choose Paste key."
		}
		return msg
	case refusedMultiline:
		return "Multiple lines aren't allowed here, so the field was cleared. Paste a single line."
	case refusedEnvName:
		return "That isn't a valid variable name, so the field was cleared. Paste a name like OPENAI_API_KEY."
	}
	return ""
}

func (p *ConnectionPage) guarded(ptr *string, k tea.KeyMsg, maxLen int, kind inputField) bool {
	changed, refused := p.cursor.edit(ptr, k, maxLen, kind)
	if refused != refusedNone {
		p.errNote = refusalText(refused, kind)
	} else if changed {
		p.errNote = ""
	}
	return changed
}

func validBaseURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" && u.User == nil
}

func (p *ConnectionPage) keyBaseURL(k tea.KeyMsg, ks string) {
	if ks != "enter" {
		p.guarded(&p.editBuf, k, 256, fieldURL)
		return
	}
	v := strings.TrimSpace(p.editBuf)
	if v != "" && !validBaseURL(v) {
		p.errNote = "Base URL isn't valid. Use http:// or https:// with a host and no credentials, for example http://localhost:1234/v1."
		return
	}
	p.editing, p.errNote = false, ""
	if v != p.draft.baseURL {
		p.draft.baseURL = v
		p.bumpKey()
	}
}

func (p *ConnectionPage) openList(row editRow) tea.Cmd {
	p.cursor = 0
	p.listOpen, p.listRow, p.filter, p.errNote, p.listPicked = true, row, "", "", false
	return p.fetchModels()
}

func (p *ConnectionPage) closeList() {
	p.listOpen, p.filter, p.listPicked = false, "", false
}

func (p *ConnectionPage) baseConnLabel(id string) string {
	conn := p.cfg.Connections[id]
	if pr, ok := connection.ProviderByID(conn.Provider); ok {
		return pr.Label
	}
	return SafeLine(fallback(strings.TrimSpace(conn.Name), id))
}

func (p *ConnectionPage) connLabel(id string) string {
	if p.cfg == nil {
		return SafeLine(id)
	}
	label := p.baseConnLabel(id)
	for other := range p.cfg.Connections {
		if other != id && p.baseConnLabel(other) == label {
			return label + " (" + SafeLine(id) + ")"
		}
	}
	return label
}

func (p *ConnectionPage) otherConnIDs() []string {
	if p.cfg == nil {
		return nil
	}
	target, gone := p.targetConnID(), p.replacedConnID()
	var ids []string
	for id := range p.cfg.Connections {
		if id != target && id != gone {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	return ids
}

func (p *ConnectionPage) connConfigured(id string) bool {
	if p.cfg == nil {
		return false
	}
	_, ok := p.cfg.Connections[id]
	return ok
}

func (p *ConnectionPage) otherEntries() []listEntry {
	if p.cfg == nil {
		return nil
	}
	typed := strings.TrimSpace(p.filter)
	var out []listEntry
	for _, id := range p.otherConnIDs() {
		label := p.connLabel(id)
		var known []string
		for _, b := range []config.ModelBinding{
			p.cfg.Models.Primary, p.cfg.Models.Fast, p.cfg.Models.Reviewer,
			{Connection: p.draft.fastConn, Model: p.draft.fast}, {Connection: p.draft.reviewerConn, Model: p.draft.reviewer},
		} {
			if m := strings.TrimSpace(b.Model); b.Connection == id && m != "" && !slices.Contains(known, m) {
				known = append(known, m)
			}
		}
		sort.Strings(known)
		for _, m := range known {
			out = append(out, listEntry{label: label + " · " + m, model: m, conn: id})
		}
		if p.codex != nil && p.cfg.Connections[id].Provider == config.ProviderCodex {
			for _, m := range p.codex.models {
				if !slices.Contains(known, m) {
					known = append(known, m)
					out = append(out, listEntry{label: label + " · " + m, model: m, conn: id, note: "cached"})
				}
			}
		}
		if typed != "" && !slices.Contains(known, typed) && !p.secretModel(typed) {
			out = append(out, listEntry{label: label + " · " + typed, model: typed, conn: id, aside: true})
		}
	}
	return out
}

func (p *ConnectionPage) bindingEntry(k listKey) listEntry {
	if p.connConfigured(k.conn) {
		return listEntry{label: p.connLabel(k.conn) + " · " + k.model, model: k.model, conn: k.conn}
	}
	return listEntry{label: k.conn + " · " + k.model, model: k.model, conn: k.conn, note: "not configured", aside: true}
}

func (p *ConnectionPage) currentKey() listKey {
	switch p.listRow {
	case rowFast:
		return listKey{p.draft.fast, p.draft.fastConn}
	case rowReviewer:
		return listKey{p.draft.reviewer, p.draft.reviewerConn}
	}
	return listKey{p.draft.primary, ""}
}

func (p *ConnectionPage) defaultKey() listKey {
	if typed := strings.TrimSpace(p.filter); typed != "" {
		return listKey{typed, ""}
	}
	return p.currentKey()
}

func (p *ConnectionPage) filtered() []listEntry {
	typed := strings.TrimSpace(p.filter)
	f := strings.ToLower(typed)
	optional := p.listRow != rowPrimary
	var all []listEntry
	seen := map[listKey]bool{}
	add := func(e listEntry) {
		if k := (listKey{e.model, e.conn}); !seen[k] {
			seen[k] = true
			all = append(all, e)
		}
	}
	if optional && f == "" {
		add(listEntry{label: unsetModelLabel(p.listRow)})
	}
	cur := p.currentKey()
	if cur.model != "" && cur.conn == "" && !p.modelSet[cur.model] {
		add(listEntry{label: cur.model, model: cur.model})
	}
	if p.modelsSt == modelsReady {
		for _, m := range p.models {
			add(listEntry{label: m, model: m})
		}
	}
	if optional {
		for _, e := range p.otherEntries() {
			add(e)
		}
		if cur.model != "" && cur.conn != "" {
			add(p.bindingEntry(cur))
		}
	}
	if f == "" {
		return all
	}
	out := make([]listEntry, 0, len(all)+1)
	own := seen[listKey{typed, ""}]
	if p.modelsSt == modelsReady {
		var rest []listEntry
		for _, e := range all {
			switch {
			case !strings.Contains(strings.ToLower(e.label), f):
			case e.aside:
				rest = append(rest, e)
			default:
				out = append(out, e)
			}
		}
		if len(out) > 0 {
			out = append(out, rest...)
			if !own {
				out = append(out, listEntry{label: `Use "` + typed + `" as typed`, model: typed, asTyped: true})
			}
			return out
		}
	}
	if !own {
		out = append(out, listEntry{label: typed, model: typed})
	}
	for _, e := range all {
		if strings.Contains(strings.ToLower(e.label), f) {
			out = append(out, e)
		}
	}
	return out
}

func keyIndex(entries []listEntry, k listKey) int {
	return slices.IndexFunc(entries, func(e listEntry) bool { return e.model == k.model && e.conn == k.conn })
}

func (p *ConnectionPage) highlight(entries []listEntry) int {
	if p.listPicked {
		if i := keyIndex(entries, p.listPick); i >= 0 {
			return i
		}
	}
	k := p.defaultKey()
	if !endsAsTyped(entries) {
		return max(0, keyIndex(entries, k))
	}
	return max(0, slices.IndexFunc(entries, func(e listEntry) bool { return e.model == k.model && !e.aside && !e.asTyped }))
}

func endsAsTyped(entries []listEntry) bool {
	return len(entries) > 0 && entries[len(entries)-1].asTyped
}

func visibleEntries(entries []listEntry, hl, maxItems int) []int {
	n, pinned := len(entries), endsAsTyped(entries)
	if pinned {
		n, maxItems, hl = n-1, maxItems-1, min(hl, n-2)
	}
	var rows []int
	start := min(max(0, hl-maxItems+1), max(0, n-maxItems))
	for i := start; i < min(n, start+maxItems); i++ {
		rows = append(rows, i)
	}
	if pinned {
		rows = append(rows, n)
	}
	return rows
}

func (p *ConnectionPage) keyList(k tea.KeyMsg, ks string) {
	switch ks {
	case "up", "down":
		entries := p.filtered()
		if len(entries) > 0 {
			e := entries[clampIdx(p.highlight(entries)+map[string]int{"up": -1, "down": 1}[ks], len(entries))]
			p.listPick, p.listPicked = listKey{e.model, e.conn}, true
		}
	case "enter":
		p.pick()
	default:
		if p.guarded(&p.filter, k, 128, fieldModel) {
			p.listPicked = false
		}
	}
}

func (p *ConnectionPage) pick() {
	entries := p.filtered()
	if len(entries) == 0 {
		p.closeList()
		return
	}
	e := entries[p.highlight(entries)]
	if p.secretModel(e.model) {
		p.filter, p.listPicked = "", false
		p.errNote = refusalText(refusedSecret, fieldModel)
		return
	}
	switch p.listRow {
	case rowFast:
		p.draft.fast, p.draft.fastConn = e.model, e.conn
	case rowReviewer:
		p.draft.reviewer, p.draft.reviewerConn = e.model, e.conn
	default:
		if e.model != "" {
			p.draft.primary = e.model
		}
	}
	p.closeList()
}

func (p *ConnectionPage) secretModel(m string) bool {
	_, found := p.maskRaw(m)
	return found
}

func (p *ConnectionPage) maskRaw(s string) (string, bool) {
	found := false
	if key := p.draft.pasted; len(key) > 0 {
		var out []byte
		rest := []byte(s)
		for i := bytes.Index(rest, key); i >= 0; i = bytes.Index(rest, key) {
			out = append(append(out, rest[:i]...), strings.Repeat("•", utf8.RuneCount(key))...)
			rest, found = rest[i+len(key):], true
		}
		s = string(append(out, rest...))
	}
	for _, k := range p.pendingKeys {
		if k != "" && strings.Contains(s, k) {
			s, found = strings.ReplaceAll(s, k, strings.Repeat("•", utf8.RuneCountInString(k))), true
		}
	}
	return s, found
}

func (p *ConnectionPage) maskKeys(s string) string {
	masked, _ := p.maskRaw(s)
	return SafeLine(masked)
}

func (p *ConnectionPage) keyOptions() []keyMode {
	var opts []keyMode
	if p.orig.keyMode == keyKeep && p.draft.providerID == p.orig.providerID {
		opts = append(opts, keyKeep)
	}
	return append(opts, keyPaste, keyEnv, keyFile)
}

func (p *ConnectionPage) keyEnterLabel() string {
	if strings.TrimSpace(p.draft.primary) == "" {
		return "Continue"
	}
	return "Save changes"
}

func (p *ConnectionPage) keyKeyPage(k tea.KeyMsg, ks string) tea.Cmd {
	opts := p.keyOptions()
	switch ks {
	case "up", "down":
		p.keySel = clampIdx(p.keySel+map[string]int{"up": -1, "down": 1}[ks], len(opts))
		return p.setKeyMode(opts[p.keySel])
	case "enter":
		if strings.TrimSpace(p.draft.primary) == "" {
			p.mode, p.focus, p.errNote = modeEdit, rowPrimary, ""
			return nil
		}
		return p.save()
	}
	switch p.draft.keyMode {
	case keyPaste:
		p.editPasted(k)
	case keyEnv:
		if p.guarded(&p.draft.envVar, k, 64, fieldEnv) {
			p.result = saveResult{}
			p.bumpKey()
		}
	case keyFile:
		if p.guarded(&p.draft.filePath, k, 1024, fieldFile) {
			p.result = saveResult{}
			p.bumpKey()
			return p.checkFileCmd()
		}
	}
	return nil
}

func (p *ConnectionPage) setKeyMode(m keyMode) tea.Cmd {
	if m == p.draft.keyMode {
		return nil
	}
	p.zeroPasted()
	p.cursor = 0
	p.draft.keyMode, p.errNote, p.result, p.rejectedPaste = m, "", saveResult{}, false
	p.bumpKey()
	return p.checkFileCmd()
}

func (p *ConnectionPage) editPasted(k tea.KeyMsg) {
	switch k.Type {
	case tea.KeyBackspace:
		if n := len(p.draft.pasted); n > 0 {
			p.draft.pasted[n-1] = 0
			p.draft.pasted = p.draft.pasted[:n-1]
		}
	case tea.KeyCtrlU:
		p.zeroPasted()
	case tea.KeyRunes:
		if p.rejectedPaste {
			p.zeroPasted()
			p.rejectedPaste = false
		}
		if p.draft.pasted == nil {
			p.draft.pasted = make([]byte, 0, maxPastedKey)
		}
		for _, r := range k.Runes {
			if unicode.IsSpace(r) || unicode.IsControl(r) || r == utf8.RuneError {
				continue
			}
			if len(p.draft.pasted)+utf8.RuneLen(r) > maxPastedKey {
				break
			}
			p.draft.pasted = utf8.AppendRune(p.draft.pasted, r)
		}
	default:
		return
	}
	p.errNote, p.result = "", saveResult{}
	p.bumpKey()
}

const genericFieldLabel = "Config file"

func configTopLevelKeys() map[string]struct{} {
	t := reflect.TypeOf(config.Config{})
	keys := make(map[string]struct{}, t.NumField())
	for i := range t.NumField() {
		name, _, _ := strings.Cut(t.Field(i).Tag.Get("yaml"), ",")
		if name != "" && name != "-" {
			keys[name] = struct{}{}
		}
	}
	return keys
}

func configRootsPattern(roots map[string]struct{}) string {
	keys := make([]string, 0, len(roots))
	for k := range roots {
		keys = append(keys, regexp.QuoteMeta(k))
	}
	slices.Sort(keys)
	return `(?:` + strings.Join(keys, "|") + `)`
}

var (
	knownConfigRoots = configTopLevelKeys()
	pathSeg          = `(?:"[^"]*"|[A-Za-z0-9_-]+)`
	configRoots      = configRootsPattern(knownConfigRoots)
	leadingPathRe    = regexp.MustCompile(`^(?:([a-z_]+(?:\.` + pathSeg + `)+)(:\s*|\s+|$)|(` + configRoots + `)(:\s*))`)
	connPathRe       = regexp.MustCompile(`\bconnections\.(?:"(?:[^"\\]|\\.)*"(?:\.[a-z_]+)?|[^\s:"/]+)`)
	pathTokenRe      = regexp.MustCompile(`[A-Za-z0-9_.~/@\\-]+`)
	dottedPathRe     = regexp.MustCompile(`^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+$`)
	connFields       = []string{"api_key", "base_url", "provider", "name"}
	notPathEnds      = []string{"yaml", "yml", "json", "db", "toml", "txt", "pem", "lock", "log", "bak", "sock", "md", "com", "org", "net", "io", "ai", "dev", "app", "local", "internal"}
	notPaths         = []string{"e.g", "i.e"}
)

func fieldLabel(path string) string {
	root, rest, _ := strings.Cut(path, ".")
	switch root {
	case "connections":
		for _, f := range connFields {
			if strings.HasSuffix(rest, "."+f) {
				return map[string]string{"api_key": "API key", "base_url": "Base URL", "provider": "Provider", "name": "Connection"}[f]
			}
		}
		return "Connection"
	case "models":
		switch {
		case strings.HasPrefix(rest, "fast"):
			return "Fast model"
		case strings.HasPrefix(rest, "reviewer"):
			return "Reviewer model"
		}
		return "Primary model"
	case "security":
		return "Security profile"
	case "sandbox":
		return "Sandbox"
	case "target":
		return "Target"
	case "tools":
		return "Web search key"
	case "notifications":
		return "Notifications"
	case "scheduler":
		return "Scheduler"
	}
	if s, ok := sp.SettingByID(path); ok {
		return s.Label
	}
	if i := slices.IndexFunc(sp.Lists(), func(l sp.ListSpec) bool { return l.ID == path }); i >= 0 {
		return sp.Lists()[i].Label
	}
	return genericFieldLabel
}

func trimPathEnd(tok string) string { return strings.TrimRight(tok, ".,;)") }

func pathLike(tok string) bool {
	if !dottedPathRe.MatchString(tok) || slices.Contains(notPaths, tok) {
		return false
	}
	return !slices.Contains(notPathEnds, tok[strings.LastIndexByte(tok, '.')+1:])
}

func connLead(text string) (label, sep, rest string, ok bool) {
	lead, after, found := strings.Cut(text, ": ")
	if !found {
		return "", "", text, false
	}
	if path, cut := strings.CutSuffix(lead, " is invalid"); cut {
		return fieldLabel(path), " ", "is invalid: " + after, true
	}
	return fieldLabel(lead), ": ", after, true
}

func leadingField(text string) (label, sep, rest string, ok bool) {
	if strings.HasPrefix(text, "connections.") {
		if label, sep, rest, ok := connLead(text); ok {
			return label, sep, rest, true
		}
	}
	tok := ""
	if loc := connPathRe.FindStringIndex(text); loc != nil && loc[0] == 0 {
		tok = trimPathEnd(text[:loc[1]])
	} else if m := leadingPathRe.FindStringSubmatch(text); m != nil {
		tok = m[1]
		if tok == "" {
			tok = m[3]
		}
	} else if t := trimPathEnd(pathTokenRe.FindString(text)); strings.HasPrefix(text, t) && pathLike(t) {
		tok = t
	}
	if tok == "" {
		return "", "", text, false
	}
	after := text[len(tok):]
	trimmed := strings.TrimLeft(after, " \t")
	switch {
	case strings.HasPrefix(trimmed, ":"):
		sep, rest = ": ", strings.TrimSpace(trimmed[1:])
	case after == "":
		sep = ""
	case trimmed != after:
		sep, rest = " ", trimmed
	default:
		return "", "", text, false
	}
	label = fieldLabel(tok)
	if label == genericFieldLabel && rest != "" {
		sep = ": "
	}
	return label, sep, rest, true
}

func inlineFieldLabel(tok string) (string, bool) {
	if !pathLike(tok) {
		return "", false
	}
	root, _, _ := strings.Cut(tok, ".")
	if _, ok := knownConfigRoots[root]; ok {
		return fieldLabel(tok), true
	}
	if s, ok := sp.SettingByID(tok); ok {
		return s.Label, true
	}
	if i := slices.IndexFunc(sp.Lists(), func(l sp.ListSpec) bool { return l.ID == tok }); i >= 0 {
		return sp.Lists()[i].Label, true
	}
	return "", false
}

func isWordByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func findClosingQuote(s string, start int, quote byte) int {
	for i := start + 1; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
			continue
		}
		if s[i] == quote {
			if quote == '\'' && i+1 < len(s) && isWordByte(s[i+1]) {
				continue
			}
			return i
		}
	}
	return -1
}

func mapUnquoted(s string, fn func(string) string) string {
	var b strings.Builder
	segStart := 0
	for i := 0; i < len(s); i++ {
		q := s[i]
		if q != '"' && q != '\'' {
			continue
		}
		if q == '\'' && i > 0 && isWordByte(s[i-1]) {
			continue
		}
		end := findClosingQuote(s, i, q)
		if end < 0 {
			continue
		}
		if i > segStart {
			b.WriteString(fn(s[segStart:i]))
		}
		b.WriteString(s[i : end+1])
		i = end
		segStart = end + 1
	}
	if segStart < len(s) {
		b.WriteString(fn(s[segStart:]))
	}
	return b.String()
}

func validConnSpan(s string, start, end int) bool {
	if start > 0 && strings.IndexByte("/:.@", s[start-1]) >= 0 {
		return false
	}
	return end >= len(s) || s[end] != '/'
}

func replaceConnPaths(s string) string {
	locs := connPathRe.FindAllStringIndex(s, -1)
	if len(locs) == 0 {
		return s
	}
	var b strings.Builder
	pos := 0
	for _, loc := range locs {
		if !validConnSpan(s, loc[0], loc[1]) {
			continue
		}
		b.WriteString(s[pos:loc[0]])
		m := s[loc[0]:loc[1]]
		tok := trimPathEnd(m)
		b.WriteString(fieldLabel(tok))
		b.WriteString(m[len(tok):])
		pos = loc[1]
	}
	if pos == 0 {
		return s
	}
	b.WriteString(s[pos:])
	return b.String()
}

func replaceUnquotedInlinePaths(s string) string {
	s = replaceConnPaths(s)
	s = pathTokenRe.ReplaceAllStringFunc(s, func(m string) string {
		tok := trimPathEnd(m)
		label, ok := inlineFieldLabel(tok)
		if !ok {
			return m
		}
		return label + m[len(tok):]
	})
	for _, l := range []string{"Primary model", "Fast model", "Reviewer model", "API key", "Base URL", "Provider", "Connection", genericFieldLabel} {
		s = strings.ReplaceAll(s, l+" and "+l, l)
	}
	return s
}

func replaceInlinePaths(s string) string {
	return mapUnquoted(s, replaceUnquotedInlinePaths)
}

func firstInlineLabel(s string) string {
	label := ""
	mapUnquoted(s, func(seg string) string {
		if label != "" {
			return seg
		}
		for _, loc := range connPathRe.FindAllStringIndex(seg, -1) {
			if validConnSpan(seg, loc[0], loc[1]) {
				label = fieldLabel(trimPathEnd(seg[loc[0]:loc[1]]))
				return seg
			}
		}
		for _, m := range pathTokenRe.FindAllString(seg, -1) {
			if l, ok := inlineFieldLabel(trimPathEnd(m)); ok {
				label = l
				return seg
			}
		}
		return seg
	})
	return label
}

func splitFieldPath(raw string) (label, sep, text string) {
	text = strings.TrimSpace(raw)
	if label, sep, rest, ok := leadingField(text); ok {
		return label, sep, replaceInlinePaths(rest)
	}
	if label := firstInlineLabel(text); label != "" {
		return label, ": ", replaceInlinePaths(text)
	}
	return "", "", text
}

func problemText(raw string) string {
	label, sep, text := splitFieldPath(raw)
	if label == "" {
		label, sep = "Config file", ": "
	}
	return SafeLine(label + sep + text)
}

func (p *ConnectionPage) loadErrorText(err error, realDir string) string {
	s := err.Error()
	dir := configDirOf(p.opts)
	dirDisp := p.shorten(dir)
	if realDir == "" {
		realDir = p.realDir
	}
	for _, d := range []string{realDir, dir} {
		if d == "" {
			continue
		}
		path := config.PathIn(d)
		s = strings.TrimPrefix(s, path+": ")
		s = strings.ReplaceAll(s, path, config.PathIn(dirDisp))
		s = strings.ReplaceAll(s, d, dirDisp)
	}
	label, sep, text := splitFieldPath(s)
	return SafeLine(label + sep + text)
}

func (p *ConnectionPage) markSpans(focused bool) []cellSpan {
	return []cellSpan{spanPlain("  "), ptrSpan(p.theme, focused)}
}

func (p *ConnectionPage) markInlineSpan(focused bool) cellSpan {
	return ptrSpan(p.theme, focused)
}

func (p *ConnectionPage) btnSpan(label string) cellSpan {
	return btnSpan(p.theme, label, false)
}

func (p *ConnectionPage) radioSpan(on bool) cellSpan {
	if p.theme.Plain {
		if on {
			return span("(*)", p.theme.Body)
		}
		return span("( )", p.theme.Body)
	}
	if on {
		return span("◉", p.theme.Accent)
	}
	return span("○", p.theme.Muted)
}

func (p *ConnectionPage) statusSpans(tone connection.Tone, text string) []cellSpan {
	if p.theme.Plain {
		return []cellSpan{span(plainTonePrefix(tone)+text, p.theme.Body)}
	}
	switch tone {
	case connection.ToneOK:
		return []cellSpan{span("●", p.theme.OK), span(" "+text, p.theme.Body)}
	case connection.ToneWarn:
		return []cellSpan{span("●", p.theme.Warn), span(" "+text, p.theme.Body)}
	case connection.ToneDanger:
		return []cellSpan{span("●", p.theme.Err), span(" "+text, p.theme.Body)}
	}
	return []cellSpan{span("○ "+text, p.theme.Muted)}
}

func (p *ConnectionPage) errorSpanRows(indent, text string, w int) [][]cellSpan {
	mark := span("✗ ", p.theme.Err)
	if p.theme.Plain {
		mark = span("error: ", p.theme.Body)
	}
	cont := indent + strings.Repeat(" ", ansi.StringWidth(mark.text))
	lines := wrapPlain(text, max(8, w-ansi.StringWidth(cont)-1))
	out := make([][]cellSpan, len(lines))
	for i, l := range lines {
		if i == 0 {
			out[i] = []cellSpan{spanPlain(indent), mark, span(l, p.theme.Err)}
		} else {
			out[i] = []cellSpan{spanPlain(cont), span(l, p.theme.Err)}
		}
	}
	return out
}

func withRightSpans(left, right []cellSpan, indent string, w int) [][]cellSpan {
	if len(right) == 0 {
		return [][]cellSpan{clampSpans(left, w)}
	}
	lw, rw := spansWidth(left), spansWidth(right)
	if lw+2+rw+2 <= w {
		merged := make([]cellSpan, 0, len(left)+1+len(right))
		merged = append(merged, left...)
		merged = append(merged, spanPlain(strings.Repeat(" ", w-2-lw-rw)))
		merged = append(merged, right...)
		return [][]cellSpan{clampSpans(merged, w)}
	}
	return [][]cellSpan{clampSpans(left, w), clampSpans(append([]cellSpan{spanPlain(indent)}, right...), w)}
}

func padTo(s string, n int) string {
	return s + strings.Repeat(" ", max(0, n-ansi.StringWidth(s)))
}

func (p *ConnectionPage) fieldSpan(text string, width int) cellSpan {
	width = max(4, width)
	// Split only after masking, so moving through a redaction cannot reveal it.
	rs := []rune(text)
	cut := max(0, len(rs)-int(p.cursor))
	before, after := string(rs[:cut]), string(rs[cut:])
	room := width - 1
	if after != "" {
		room -= min(ansi.StringWidth(after), width/3)
	}
	if w := ansi.StringWidth(before); w > room {
		before = "…" + ansi.Cut(before, w-room+1, w)
	}
	content := before + "▏" + clipDisplay(after, width-1-ansi.StringWidth(before))
	content = padTo(content, width)
	if p.theme.Plain {
		return span("["+content+"]", p.theme.Body)
	}
	return spanBg(" "+content+" ", p.theme.Field)
}

func (p *ConnectionPage) headerSpans(title string, extra ...string) [][]cellSpan {
	sep := " › "
	if p.theme.Plain {
		sep = " > "
	}
	crumb := strings.Join(append([]string{"Config", "Connection"}, extra...), sep)
	return [][]cellSpan{
		{spanPlain("  "), span(crumb, p.theme.Muted)},
		{spanPlain("  "), span(title, p.theme.Bold)},
	}
}

func (p *ConnectionPage) kvSpanRows(focused bool, label, value string, st lipgloss.Style, right []cellSpan, w int) [][]cellSpan {
	lines := wrapPlain(value, max(8, w-valueCol-2))
	first := append(p.markSpans(focused), span(padTo(label, labelWidth), p.theme.Muted), spanPlain("  "), span(lines[0], st))
	indent := strings.Repeat(" ", valueCol)
	out := [][]cellSpan{first}
	if len(right) > 0 && spansWidth(first)+2+spansWidth(right)+2 <= w {
		out = withRightSpans(first, right, indent, w)
		right = nil
	}
	for _, l := range lines[1:] {
		out = append(out, []cellSpan{spanPlain(indent), span(l, st)})
	}
	if len(right) > 0 {
		out = append(out, append([]cellSpan{spanPlain(indent)}, right...))
	}
	if focused && !p.theme.Plain {
		for i, r := range out {
			out[i] = fillRowSpans(p.theme, r, w, p.theme.Surface)
		}
	}
	return out
}

func (p *ConnectionPage) selectSpanRows(list [][]cellSpan, w int) [][]cellSpan {
	if p.theme.Plain {
		return list
	}
	out := make([][]cellSpan, len(list))
	for i, r := range list {
		out[i] = selRowSpans(p.theme, r, w)
	}
	return out
}

func (p *ConnectionPage) lmStatusSpans() []cellSpan {
	if p.lmProbe == nil {
		return nil
	}
	lm, _ := connection.ProviderByID("lmstudio")
	u, err := url.Parse(lm.DefaultBaseURL)
	if err != nil {
		return nil
	}
	if p.lmProbe.State == connection.KeyWorks {
		return p.statusSpans(connection.ToneOK, "Running on port "+u.Port())
	}
	return p.statusSpans(connection.ToneMuted, "Not reachable at "+u.Host)
}

func (p *ConnectionPage) envStatus(name string) (connection.Tone, string) {
	if !envNameRe.MatchString(name) {
		return connection.ToneDanger, "Not a valid variable name"
	}
	if v, ok := p.lookupEnv(name); ok && strings.TrimSpace(v) != "" {
		return connection.ToneOK, "Set in this process"
	}
	return connection.ToneWarn, "Not set in this process"
}

func (p *ConnectionPage) View(width, height int) string {
	if width <= 0 || height <= 0 {
		return ""
	}
	var rows [][]cellSpan
	if height > 22 {
		rows = append(rows, nil)
	}
	focusLine := 0
	switch {
	case p.loading:
		rows = append(rows, p.headerSpans("Connection")...)
		rows = append(rows, nil, []cellSpan{spanPlain("    "), span("Loading the connection…", p.theme.Muted)})
	case p.mode == modeProviders:
		rows, focusLine = p.viewProviders(rows, width)
	case p.mode == modeKey:
		rows, focusLine = p.viewKey(rows, width)
	case p.mode == modeRepair:
		rows, focusLine = p.viewRepair(rows, width)
	default:
		rows, focusLine = p.viewEdit(rows, width, height)
	}
	if len(rows) > height {
		start := min(max(0, focusLine-height+2), len(rows)-height)
		rows = rows[start : start+height]
	}
	fitted := fitSpanHeight(rows, height)
	lines := make([]string, len(fitted))
	for i, r := range fitted {
		lines[i] = clampFrame(renderSpans(p.theme, clampSpans(r, width)), width)
	}
	return strings.Join(lines, "\n")
}

func (p *ConnectionPage) problemSpanRows(w int) [][]cellSpan {
	var rows [][]cellSpan
	for _, pr := range p.problems {
		rows = append(rows, p.errorSpanRows("    ", pr, w)...)
	}
	return rows
}

func (p *ConnectionPage) noteSpanRows(w int) [][]cellSpan {
	var rows [][]cellSpan
	if p.errNote != "" {
		rows = append(rows, p.errorSpanRows("    ", p.errNote, w)...)
	}
	if p.note != "" {
		rows = append(rows, wrapSpanRows("    ", p.theme.Muted, p.note, w)...)
	}
	return rows
}

func (p *ConnectionPage) viewProviders(rows [][]cellSpan, w int) ([][]cellSpan, int) {
	rows = append(rows, p.headerSpans("Connect a model")...)
	if probs := p.problemSpanRows(w); len(probs) > 0 {
		rows = append(append(rows, nil), probs...)
	}
	rows = append(rows, nil)
	provs := connection.Providers()
	right := func(pr connection.Provider) []cellSpan {
		switch {
		case p.envKeys[pr.ID]:
			return p.statusSpans(connection.ToneOK, "Key found in environment")
		case pr.ID == "lmstudio":
			return p.lmStatusSpans()
		}
		return nil
	}
	single := true
	for _, pr := range provs {
		need := 4 + providerCol + ansi.StringWidth(pr.Description) + 2
		if rw := spansWidth(right(pr)); rw > 0 {
			need += rw + 2
		}
		single = single && need <= w
	}
	focusLine := 0
	for i, pr := range provs {
		sel := i == p.provSel
		st := p.theme.Body
		if sel {
			st, focusLine = p.theme.Bold, len(rows)+1
		}
		left := append(p.markSpans(sel), span(pr.Label, st))
		var block [][]cellSpan
		if single {
			left = append(left, spanPlain(strings.Repeat(" ", max(1, providerCol-ansi.StringWidth(pr.Label)))), span(pr.Description, p.theme.Muted))
			block = withRightSpans(left, right(pr), "    ", w)
		} else {
			block = withRightSpans(left, right(pr), "    ", w)
			block = append(block, wrapSpanRows("    ", p.theme.Muted, pr.Description, w)...)
		}
		if sel {
			block = p.selectSpanRows(block, w)
		}
		rows = append(rows, block...)
	}
	rows = append(rows, nil, []cellSpan{spanPlain("    "), p.btnSpan("Continue")})
	rows = append(rows, p.noteSpanRows(w)...)
	return rows, focusLine
}

func (p *ConnectionPage) viewRepair(rows [][]cellSpan, w int) ([][]cellSpan, int) {
	rows = append(rows, p.headerSpans("Couldn't load config.yaml")...)
	rows = append(rows, nil)
	rows = append(rows, p.errorSpanRows("    ", p.loadErr, w)...)
	rows = append(rows, wrapSpanRows("    ", p.theme.Muted, "Fix the file by hand, or start fresh. Saving a new connection keeps a backup of the current file.", w)...)
	rows = append(rows, nil)
	focusLine := len(rows)
	rows = append(rows, []cellSpan{
		spanPlain("  "),
		p.markInlineSpan(p.repairSel == 0),
		p.btnSpan("Start fresh"),
		spanPlain("  "),
		p.markInlineSpan(p.repairSel == 1),
		span("Edit config.yaml", p.theme.AccentPlain),
	})
	if p.note != "" {
		rows = append(rows, wrapSpanRows("    ", p.theme.Muted, p.note, w)...)
	}
	return rows, focusLine
}

func (p *ConnectionPage) keyPathDisplay() string {
	return SafeLine(p.shorten(filepath.Join(operatorHome(p.opts.HomeDir), config.DirName, "keys")))
}

func unsetModelLabel(row editRow) string {
	switch row {
	case rowFast:
		return "Same as primary model"
	case rowReviewer:
		return unsetReviewer
	}
	return "Not set"
}

func keyModeLabel(m keyMode) string {
	switch m {
	case keyPaste:
		return "Paste key"
	case keyEnv:
		return "Environment variable"
	case keyFile:
		return "File"
	}
	return "Current setting"
}

func (p *ConnectionPage) viewKey(rows [][]cellSpan, w int) ([][]cellSpan, int) {
	prov := p.provider()
	rows = append(rows, p.headerSpans("API key", SafeLine(prov.Label))...)
	rows = append(rows, nil)
	focusLine := 0
	for i, m := range p.keyOptions() {
		sel := i == p.keySel
		on := m == p.draft.keyMode
		left := append(p.markSpans(sel), p.radioSpan(on), spanPlain(" "), span(padTo(keyModeLabel(m), keyLabelWidth), p.theme.Body), spanPlain("  "))
		col := spansWidth(left)
		indent := strings.Repeat(" ", col)
		fw := min(32, max(8, w-col-6))
		if sel {
			focusLine = len(rows)
		}
		var right []cellSpan
		var below [][]cellSpan
		switch m {
		case keyPaste:
			if on {
				left = append(left, p.fieldSpan(strings.Repeat("•", min(len(p.draft.pasted), fw-1)), fw))
			}
			below = wrapSpanRows(indent, p.theme.Muted, "Kept in "+p.keyPathDisplay()+", never in config.yaml.", w)
		case keyEnv:
			name := p.draft.envVar
			if on {
				left = append(left, p.fieldSpan(SafeLine(name), fw))
			} else {
				left = append(left, span(SafeLine(name), p.theme.Body))
			}
			tone, text := p.envStatus(name)
			right = p.statusSpans(tone, text)
			if tone == connection.ToneWarn {
				below = wrapSpanRows(indent, p.theme.Muted, "Variables exported after the TUI started aren't visible to it.", w)
			}
		case keyFile:
			path := strings.TrimSpace(p.draft.filePath)
			switch {
			case on:
				left = append(left, p.fieldSpan(SafeLine(p.draft.filePath), fw))
			case path == "":
				left = append(left, span(fileHint, p.theme.Muted))
			default:
				left = append(left, span(SafeLine(path), p.theme.Body))
			}
			if path == "" {
				below = wrapSpanRows(indent, p.theme.Muted, fileRule, w)
			}
			if on && p.fileChecking() {
				right = p.statusSpans(connection.ToneMuted, "Checking…")
			}
			if on && path != "" && p.fileChecked {
				if p.fileReason == "" {
					right = p.statusSpans(connection.ToneOK, "File found")
				} else {
					right = p.statusSpans(connection.ToneDanger, "Can't use this file")
					below = wrapSpanRows(indent, p.theme.Err, p.fileReason, w)
				}
			}
		case keyKeep:
			left = append(left, span(p.keepRef, p.theme.Body))
			below = wrapSpanRows(indent, p.theme.Muted, "Set in config.yaml. Choose another option to replace it.", w)
		}
		head := withRightSpans(left, right, indent, w)
		if sel {
			head = p.selectSpanRows(head, w)
		}
		rows = append(rows, head...)
		rows = append(rows, below...)
	}
	rows = append(rows, nil)
	rows = append(rows, p.buttonSpanRows([]cellSpan{spanPlain("    "), p.btnSpan(p.keyEnterLabel())}, nil, w)...)
	rows = append(rows, p.noteSpanRows(w)...)
	return rows, focusLine
}

func profileTitle(pr sp.Profile) string {
	switch pr {
	case sp.ProfileExtraStrict:
		return "Extra strict"
	case sp.ProfileReasonable:
		return "Reasonable"
	case sp.ProfileLLMAdvisor:
		return "LLM advisor"
	case sp.ProfileLessStrict:
		return "Less strict"
	case sp.ProfileMinimal:
		return "Minimal"
	case sp.ProfileAuto:
		return "Auto"
	}
	return SafeLine(string(pr))
}

func capFirst(s string) string {
	r, n := utf8.DecodeRuneInString(s)
	if n == 0 {
		return s
	}
	return string(unicode.ToUpper(r)) + s[n:]
}

func (p *ConnectionPage) viewEdit(rows [][]cellSpan, w, h int) ([][]cellSpan, int) {
	prov := p.provider()
	focus := p.normFocus()
	rows = append(rows, p.headerSpans("Connection")...)
	if probs := p.problemSpanRows(w); len(probs) > 0 {
		rows = append(append(rows, nil), probs...)
	}
	rows = append(rows, nil)
	focusLine := 0
	at := func(row editRow) bool {
		if focus == row {
			focusLine = len(rows)
			return true
		}
		return false
	}

	provVal := SafeLine(prov.Label)
	var provRight []cellSpan
	switch {
	case !p.knownProvider():
		provRight = p.statusSpans(connection.ToneDanger, "Not supported")
	case prov.ID == "lmstudio" && (p.draft.baseURL == "" || p.draft.baseURL == prov.DefaultBaseURL):
		provRight = p.lmStatusSpans()
	}
	rows = append(rows, p.kvSpanRows(at(rowProvider), "Provider", provVal, p.theme.Body, provRight, w)...)

	switch {
	case prov.Keyless:
		rows = append(rows, p.kvSpanRows(false, "API key", "No key needed", p.theme.Muted, nil, w)...)
	case p.hasKeyRow():
		rows = append(rows, p.keySpanRow(at(rowKey), w)...)
	case p.usesCodex():
		rows = append(rows, p.loginSpanRows(at(rowLogin), w)...)
	}

	if prov.EditableBaseURL {
		focused := at(rowBaseURL)
		switch {
		case p.editing:
			first := append(p.markSpans(focused), span(padTo("Base URL", labelWidth), p.theme.Muted), spanPlain("  "), p.fieldSpan(SafeLine(p.editBuf), min(48, max(8, w-valueCol-6))))
			rows = append(rows, first)
		case p.draft.baseURL == "":
			rows = append(rows, p.kvSpanRows(focused, "Base URL", "Default", p.theme.Muted, nil, w)...)
		default:
			rows = append(rows, p.kvSpanRows(focused, "Base URL", SafeLine(p.draft.baseURL), p.theme.Body, nil, w)...)
		}
	}

	for _, m := range []struct {
		row                editRow
		label, model, conn string
	}{
		{rowPrimary, "Primary model", p.draft.primary, ""},
		{rowFast, "Fast model", p.draft.fast, p.draft.fastConn},
		{rowReviewer, "Reviewer model", p.draft.reviewer, p.draft.reviewerConn},
	} {
		focused := at(m.row)
		value, st := p.maskKeys(m.model), p.theme.Body
		switch {
		case m.model == "":
			value, st = unsetModelLabel(m.row), p.theme.Muted
		case m.conn != "":
			value = p.maskKeys(p.connLabel(m.conn) + " · " + m.model)
		}
		if p.listOpen && p.listRow == m.row {
			rows, focusLine = p.listSpanRows(rows, focused, m.label, w, h)
		} else {
			rows = append(rows, p.kvSpanRows(focused, m.label, value, st, nil, w)...)
		}
		if m.row == rowReviewer {
			rows = append(rows, wrapSpanRows(strings.Repeat(" ", valueCol), p.theme.Muted, reviewerHint, w-2)...)
		}
	}

	prof := sp.ProfileReasonable
	if p.cfg != nil && p.cfg.Security != nil && p.cfg.Security.Profile != "" {
		prof = p.cfg.Security.Profile
	}
	rows = append(rows, p.kvSpanRows(false, "Security profile", profileTitle(prof), p.theme.Body, []cellSpan{span("Change in Config", p.theme.Muted)}, w)...)
	rows = append(rows, wrapSpanRows(strings.Repeat(" ", valueCol), p.theme.Muted, profileDescription(prof), w-2)...)
	rows = append(rows, noProjectSandboxRows(p.theme, p.opts, prof, strings.Repeat(" ", valueCol), w-2)...)
	rows = append(rows, p.sandboxSpanRows(w)...)

	rows = append(rows, nil)
	if focus == rowSave || focus == rowDiscard || focus == rowAction {
		focusLine = len(rows)
	}
	line := []cellSpan{spanPlain("  "), p.markInlineSpan(focus == rowSave), p.btnSpan("Save changes")}
	var right []cellSpan
	if p.Dirty() {
		line = append(line, spanPlain("  "), p.markInlineSpan(focus == rowDiscard), span("Discard changes", p.theme.AccentPlain))
		right = p.statusSpans(connection.ToneWarn, "Unsaved changes")
	}
	rows = append(rows, p.buttonSpanRows(line, right, w)...)
	if !p.listOpen {
		rows = append(rows, p.noteSpanRows(w)...)
	}
	if focus == rowSave || focus == rowDiscard || focus == rowAction {
		focusLine = len(rows) - 1
	}
	return rows, focusLine
}

func (p *ConnectionPage) keySpanRow(focused bool, w int) [][]cellSpan {
	avail := max(8, w-valueCol-2)
	switch p.draft.keyMode {
	case keyPaste:
		if n := len(p.draft.pasted); n > 0 {
			right := p.statusSpans(connection.ToneMuted, "Checked when saved")
			room := max(8, w-valueCol-4-spansWidth(right))
			return p.kvSpanRows(focused, "API key", strings.Repeat("•", min(n, 32, avail, room)), p.theme.Body, right, w)
		}
		return p.kvSpanRows(focused, "API key", "Not set", p.theme.Muted, p.statusSpans(connection.ToneWarn, "Needs a key"), w)
	case keyEnv:
		tone, text := p.envStatus(p.draft.envVar)
		return p.kvSpanRows(focused, "API key", SafeLine(p.draft.envVar), p.theme.Body, p.statusSpans(tone, text), w)
	case keyFile:
		var right []cellSpan
		switch {
		case p.fileChecking():
			right = p.statusSpans(connection.ToneMuted, "Checking…")
		case p.fileChecked && p.fileReason == "":
			right = p.statusSpans(connection.ToneOK, "File found")
		case p.fileChecked:
			right = p.statusSpans(connection.ToneDanger, "Can't use this file")
		}
		path := SafeLine(p.shorten(p.keyFilePath()))
		rows := p.kvSpanRows(focused, "API key", fallback(path, "Not set"), p.theme.Body, right, w)
		if p.fileChecked && p.fileReason != "" {
			rows = append(rows, wrapSpanRows(strings.Repeat(" ", valueCol), p.theme.Err, p.fileReason, w)...)
		}
		return rows
	}
	return p.kvSpanRows(focused, "API key", p.keepRef, p.theme.Body, nil, w)
}

func (p *ConnectionPage) listSpanRows(rows [][]cellSpan, focused bool, label string, w, h int) ([][]cellSpan, int) {
	indent := strings.Repeat(" ", valueCol)
	var right []cellSpan
	entries := p.filtered()
	if p.modelsSt == modelsReady {
		n := 0
		for _, e := range entries {
			if e.conn == "" && p.modelSet[e.model] {
				n++
			}
		}
		kind := "models"
		if p.usesCodex() {
			kind = "cached models"
		}
		right = []cellSpan{span(fmt.Sprintf("%d of %d %s", n, len(p.models), kind), p.theme.Muted)}
	}
	first := append(p.markSpans(focused), span(padTo(label, labelWidth), p.theme.Muted), spanPlain("  "), p.fieldSpan(p.maskKeys(p.filter), min(32, max(8, w-valueCol-8))))
	rows = append(rows, withRightSpans(first, right, indent, w)...)
	switch p.modelsSt {
	case modelsLoading:
		rows = append(rows, []cellSpan{spanPlain(indent), span("Loading models…", p.theme.Muted)})
	case modelsFailed:
		rows = append(rows, wrapSpanRows(indent, p.theme.Warn, p.modelsLine, w)...)
	}
	maxItems := 6
	if h < 26 {
		maxItems = 4
	}
	hl := p.highlight(entries)
	focusLine := len(rows)
	for _, i := range visibleEntries(entries, hl, maxItems) {
		e, sel := entries[i], i == hl
		st := p.theme.Body
		if e.model == "" {
			st = p.theme.Muted
		}
		if sel {
			focusLine = len(rows)
		}
		prefix := []cellSpan{spanPlain(indent), p.markInlineSpan(sel)}
		lbl := p.maskKeys(e.label)
		if e.note == "" {
			row := clampSpans(append(prefix, span(lbl, st)), w)
			if sel && !p.theme.Plain {
				row = selRowSpans(p.theme, row, w)
			}
			rows = append(rows, row)
			continue
		}
		noteSp := span(e.note, p.theme.Muted)
		prefixW, noteW := spansWidth(prefix), ansi.StringWidth(noteSp.text)
		if avail := w - prefixW - 2 - noteW; avail >= 12 {
			row := clampSpans(append(prefix, span(clipDisplay(lbl, avail), st), spanPlain("  "), noteSp), w)
			if sel && !p.theme.Plain {
				row = selRowSpans(p.theme, row, w)
			}
			rows = append(rows, row)
			continue
		}
		row := clampSpans(append(prefix, span(lbl, st)), w)
		if sel && !p.theme.Plain {
			row = selRowSpans(p.theme, row, w)
		}
		rows = append(rows, row)
		rows = append(rows, wrapSpanRows(indent+"  ", p.theme.Muted, e.note, w)...)
	}
	switch p.modelsSt {
	case modelsTypeOnly:
		rows = append(rows, wrapSpanRows(indent, p.theme.Muted, "Type the full model ID and press Enter.", w)...)
	case modelsReady, modelsIdle:
		hint := "Not listed? Type the full model ID and press Enter."
		if endsAsTyped(entries) {
			hint = "Not listed? Choose the last row."
		}
		rows = append(rows, wrapSpanRows(indent, p.theme.Muted, hint, w)...)
	}
	if p.errNote != "" {
		rows = append(rows, p.errorSpanRows(indent, p.errNote, w)...)
	}
	return rows, max(focusLine, len(rows)-1)
}

func (p *ConnectionPage) sandboxSpanRows(w int) [][]cellSpan {
	mode := config.SandboxPreferred
	if p.cfg != nil {
		mode = p.cfg.EffectiveSandboxMode(false)
	}
	var st []cellSpan
	var note string
	switch {
	case p.sandbox.Available:
		st = p.statusSpans(connection.ToneOK, "On ("+capFirst(SafeLine(fallback(p.sandbox.Mechanism, "sandbox")))+")")
		note = "routine reads run in a read-only sandbox"
	case mode == config.SandboxRequired:
		st, note = p.statusSpans(connection.ToneWarn, "Off"), "commands that need it are blocked"
	case p.cfg != nil && p.cfg.Security != nil && p.cfg.Security.Profile == sp.ProfileAuto:
		st, note = p.statusSpans(connection.ToneWarn, "Off"), autoReadsNote
	default:
		st, note = p.statusSpans(connection.ToneWarn, "Off"), "reads ask first"
	}
	head := append(append(p.markSpans(false), span(padTo("Sandbox", labelWidth), p.theme.Muted), spanPlain("  ")), st...)
	if spansWidth(head)+3+ansi.StringWidth(note) <= w {
		return [][]cellSpan{append(head, span(" · "+note, p.theme.Muted))}
	}
	return append([][]cellSpan{head}, wrapSpanRows(strings.Repeat(" ", valueCol), p.theme.Muted, capFirst(note)+".", w)...)
}
