// Implements the multi-step TUI onboarding wizard for creating and verifying a v2 configuration.

package tui

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	tea "github.com/charmbracelet/bubbletea"
	"gopkg.in/yaml.v3"

	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/doctor"
	"github.com/glebenator/cvkeharness/internal/sandbox"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

type OnboardingCompletedMsg struct {
	Config     *config.Config
	Report     doctor.Report
	BackupPath string
}

type OnboardingCancelledMsg struct{}

type OnboardingOptions struct {
	Theme         Theme
	ConfigDir     string
	HomeDir       string
	OS            string
	Context       context.Context
	Now           func() time.Time
	LookupEnv     func(string) (string, bool)
	SandboxStatus func() sandbox.Status
	RunDoctor     func(ctx context.Context, noResolve bool) doctor.Report
	StartupIssue  string
}

type providerPreset struct {
	ID, Label, DefaultEnv, DefaultURL, HintModel, Description string
	Local, Login                                              bool
}

var providerPresets = []providerPreset{
	{"openai", "OpenAI / OpenAI-compatible", "OPENAI_API_KEY", "", "gpt-4o", "OpenAI API or any OpenAI-compatible endpoint.", false, false},
	{"openrouter", "OpenRouter", "OPENROUTER_API_KEY", "", "anthropic/claude-sonnet-4.6", "Access multiple model providers through one key.", false, false},
	{"lmstudio", "LM Studio (local)", "LMSTUDIO_API_KEY", "http://localhost:1234/v1", "local-model", "Local OpenAI-compatible server (no cloud key needed).", true, false},
	{"anthropic", "Anthropic", "ANTHROPIC_API_KEY", "", "claude-sonnet-4-20250514", "Direct Anthropic Claude API.", false, false},
	{config.ProviderCodex, "ChatGPT subscription (Codex CLI login)", "", "", "gpt-6.2-sol", "Uses the Codex CLI's Sign in with ChatGPT login; no API key.", false, true},
}

type (
	refChoice          int
	onboardStep        int
	onboardingSavedMsg struct {
		cfg        *config.Config
		backupPath string
		report     doctor.Report
		err        error
	}
	onboardingDoctorMsg struct{ report doctor.Report }
)

const (
	refEnv refChoice = iota
	refFile
	refKeychain
	refNone
	refLogin
)

const (
	stepExisting onboardStep = iota
	stepProvider
	stepSecretRef
	stepModels
	stepSecurity
	stepReview
	stepDoctorResult
)

type OnboardingView struct {
	opts                                            OnboardingOptions
	theme                                           Theme
	goos                                            string
	ctx                                             context.Context
	nowFn                                           func() time.Time
	lookupEnv                                       func(string) (string, bool)
	sbStatus                                        sandbox.Status
	step                                            onboardStep
	hasExisting, existingNonV2, replaceApproved     bool
	saving, baseEdited, envEdited                   bool
	existingDetail, stepErr                         string
	provIdx, provFocus, modelField, profileIdx, scr int
	baseURL, envVar, filePath, keychainIn           string
	primaryModel, fastModel, savedBackup            string
	refKind                                         refChoice
	savedCfg                                        *config.Config
	docReport                                       doctor.Report
}

func NewOnboardingView(opts OnboardingOptions) *OnboardingView {
	goos, ctx, now, lookup, sbFn := opts.OS, opts.Context, opts.Now, opts.LookupEnv, opts.SandboxStatus
	if goos == "" {
		goos = runtime.GOOS
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if now == nil {
		now = time.Now
	}
	if lookup == nil {
		lookup = os.LookupEnv
	}
	if sbFn == nil {
		sbFn = func() sandbox.Status { return sandbox.Default().Status() }
	}
	v := &OnboardingView{opts: opts, theme: opts.Theme, goos: goos, ctx: ctx, nowFn: now, lookupEnv: lookup, sbStatus: sbFn(), step: stepProvider, envVar: providerPresets[0].DefaultEnv, profileIdx: 1}
	if dir := v.configDir(); dir != "" {
		if _, err := os.Lstat(config.PathIn(dir)); err == nil {
			v.hasExisting, v.step = true, stepExisting
			if cfg, lerr := config.LoadFromDir(dir); lerr != nil {
				v.existingNonV2, v.existingDetail = true, SafeLine(lerr.Error())
			} else if rerr := cfg.CheckReady(); rerr != nil {
				v.existingDetail = SafeLine(strings.TrimPrefix(rerr.Error(), cfg.SourcePath()+": "))
			}
			if v.existingDetail == "" && opts.StartupIssue != "" {
				v.existingDetail = SafeLine(opts.StartupIssue)
			}
		}
	}
	return v
}

func (v *OnboardingView) configDir() string {
	if v.opts.ConfigDir != "" {
		return v.opts.ConfigDir
	}
	dir, _ := config.Dir()
	return dir
}

func (v *OnboardingView) ID() ViewID    { return ViewChat }
func (v *OnboardingView) Title() string { return "Setup" }
func (v *OnboardingView) Badge() string { return "" }
func (v *OnboardingView) Init() tea.Cmd { return nil }
func (v *OnboardingView) CapturesInput() bool {
	return (v.step == stepProvider && v.provFocus == len(providerPresets)) || (v.step == stepSecretRef && v.refKind != refNone && v.refKind != refLogin) || v.step == stepModels
}

func (v *OnboardingView) Hints() []KeyHint {
	switch v.step {
	case stepExisting:
		return []KeyHint{{"Enter", "back up & create new"}, {"Esc", "cancel"}}
	case stepReview:
		return []KeyHint{{"Enter", "write config"}, {"↑↓", "scroll"}, {"Esc", "back"}}
	case stepDoctorResult:
		return []KeyHint{{"r", "re-run doctor"}, {"Enter", "continue to Chat"}, {"4", "Config & Doctor"}}
	case stepProvider:
		return []KeyHint{{"↑↓", "move"}, {"Space", "select"}, {"Enter", "next"}, {"Esc", "back"}}
	}
	return []KeyHint{{"↑↓", "choose"}, {"Enter", "next"}, {"Esc", "back"}}
}

func (v *OnboardingView) Update(msg tea.Msg) (View, tea.Cmd) {
	switch m := msg.(type) {
	case onboardingSavedMsg:
		v.saving = false
		if m.err != nil {
			v.stepErr = SafeLine(m.err.Error())
			return v, nil
		}
		v.savedCfg, v.savedBackup, v.docReport = m.cfg, m.backupPath, m.report
		if m.report.Summary.Problems == 0 {
			return v, v.completeCmd()
		}
		v.step = stepDoctorResult
	case onboardingDoctorMsg:
		v.docReport = m.report
		if m.report.Summary.Problems == 0 && v.savedCfg != nil {
			return v, v.completeCmd()
		}
	case tea.KeyMsg:
		if !v.saving {
			return v.handleKey(m)
		}
	}
	return v, nil
}

func (v *OnboardingView) completeCmd() tea.Cmd {
	cfg, rep, bak := v.savedCfg, v.docReport, v.savedBackup
	return func() tea.Msg { return OnboardingCompletedMsg{cfg, rep, bak} }
}

func (v *OnboardingView) handleKey(k tea.KeyMsg) (View, tea.Cmd) {
	ks := k.String()
	if ks == "esc" {
		v.stepErr = ""
		switch v.step {
		case stepExisting:
			return v, func() tea.Msg { return OnboardingCancelledMsg{} }
		case stepProvider:
			if v.hasExisting {
				v.step = stepExisting
				return v, nil
			}
			return v, func() tea.Msg { return OnboardingCancelledMsg{} }
		case stepDoctorResult:
			return v, v.completeCmd()
		}
		v.step--
		return v, nil
	}
	switch v.step {
	case stepExisting:
		if ks == "enter" {
			v.replaceApproved, v.stepErr, v.step = true, "", stepProvider
		}
	case stepProvider:
		switch ks {
		case "up", "down":
			v.provFocus = clampIdx(v.provFocus+map[string]int{"up": -1, "down": 1}[ks], len(providerPresets)+1)
		case " ":
			if v.provFocus < len(providerPresets) {
				v.selectProvider(v.provFocus)
			} else if v.editField(&v.baseURL, k, 256, fieldURL) {
				v.baseEdited = true
			}
		case "enter":
			if v.provFocus < len(providerPresets) {
				v.selectProvider(v.provFocus)
			}
			if u := strings.TrimSpace(v.baseURL); u != "" {
				if fieldSecretLike(u, fieldURL) {
					v.refuseSecret(&v.baseURL, fieldURL)
					return v, nil
				}
				tmp := config.DefaultConfig()
				tmp.Connections = map[string]config.Connection{"p": {Provider: v.preset().ID, BaseURL: u}}
				tmp.Models.Primary = config.ModelBinding{Connection: "p", Model: "m"}
				if err := tmp.Validate(); err != nil {
					v.stepErr = SafeLine(err.Error())
					return v, nil
				}
			}
			v.alignRefKind()
			if v.preset().Local && v.refKind == refEnv && !v.envEdited {
				v.refKind = refNone
			}
			v.stepErr, v.step = "", stepSecretRef
		default:
			if v.provFocus == len(providerPresets) && v.editField(&v.baseURL, k, 256, fieldURL) {
				v.baseEdited = true
			}
		}
	case stepSecretRef:
		choices, pos := v.refChoices(), 0
		for i, c := range choices {
			if c == v.refKind {
				pos = i
			}
		}
		switch ks {
		case "up", "down":
			v.refKind, v.stepErr = choices[clampIdx(pos+map[string]int{"up": -1, "down": 1}[ks], len(choices))], ""
		case "enter":
			ref, err := v.buildSecretRef()
			if err == nil {
				err = ref.Validate()
			}
			if err != nil {
				v.stepErr = SafeLine(err.Error())
				return v, nil
			}
			v.stepErr, v.step = "", stepModels
		default:
			ptr := map[refChoice]*string{refEnv: &v.envVar, refFile: &v.filePath, refKeychain: &v.keychainIn}[v.refKind]
			kind := map[refChoice]onboardField{refEnv: fieldEnv, refFile: fieldFile, refKeychain: fieldKeychain}[v.refKind]
			if ptr != nil && v.editField(ptr, k, 256, kind) && v.refKind == refEnv {
				v.envEdited = true
			}
		}
	case stepModels:
		switch ks {
		case "up":
			v.modelField = 0
		case "down":
			v.modelField = 1
		case "enter":
			for _, f := range []*string{&v.primaryModel, &v.fastModel} {
				if secretLike(*f) {
					v.refuseSecret(f, fieldModel)
					return v, nil
				}
			}
			if strings.TrimSpace(v.primaryModel) == "" {
				v.stepErr = "Enter a Primary model ID to continue (for example: " + v.preset().HintModel + ")."
				return v, nil
			}
			v.stepErr, v.step = "", stepSecurity
		default:
			v.editField(map[int]*string{0: &v.primaryModel, 1: &v.fastModel}[v.modelField], k, 128, fieldModel)
		}
	case stepSecurity:
		switch ks {
		case "up", "k":
			v.profileIdx = max(0, v.profileIdx-1)
		case "down", "j":
			v.profileIdx = min(len(securityProfiles)-1, v.profileIdx+1)
		case "enter":
			v.stepErr, v.scr, v.step = "", 0, stepReview
		}
	case stepReview:
		switch ks {
		case "up", "k":
			v.scr = max(0, v.scr-1)
		case "down", "j":
			v.scr++
		case "enter":
			return v, v.saveCmd()
		}
	case stepDoctorResult:
		if ks == "r" {
			dir, home := v.configDir(), v.opts.HomeDir
			return v, func() tea.Msg { return onboardingDoctorMsg{v.evalDoctor(dir, home)} }
		}
		if ks == "enter" {
			return v, v.completeCmd()
		}
	}
	return v, nil
}

func (v *OnboardingView) preset() providerPreset { return providerPresets[v.provIdx] }

func (v *OnboardingView) modelHint() string {
	if v.preset().Login {
		return "e.g. " + v.preset().HintModel + "; which models work depends on your subscription"
	}
	return "e.g. " + v.preset().HintModel
}

func (v *OnboardingView) selectProvider(i int) {
	if i == v.provIdx {
		return
	}
	v.provIdx = i
	if !v.envEdited {
		v.envVar = v.preset().DefaultEnv
	}
	if !v.baseEdited {
		v.baseURL = v.preset().DefaultURL
	}
	v.alignRefKind()
}

func (v *OnboardingView) alignRefKind() {
	switch p := v.preset(); {
	case p.Login:
		v.refKind = refLogin
	case v.refKind == refLogin, !p.Local && v.refKind == refNone:
		v.refKind = refEnv
	}
}

func (v *OnboardingView) codexStatus() config.CodexLoginStatus {
	return config.CheckCodexLogin(v.lookupEnv, operatorHome(v.opts.HomeDir), v.nowFn())
}

func (v *OnboardingView) refChoices() []refChoice {
	if v.preset().Login {
		return []refChoice{refLogin}
	}
	var out []refChoice
	if v.preset().Local {
		out = append(out, refNone)
	}
	out = append(out, refEnv, refFile)
	if v.goos == "darwin" {
		out = append(out, refKeychain)
	}
	return out
}

func (v *OnboardingView) buildSecretRef() (config.SecretRef, error) {
	switch v.refKind {
	case refLogin:
		if !v.preset().Login {
			return "", errors.New("choose an env://, file://, or keychain:// reference for this provider")
		}
		return "", nil
	case refNone:
		if !v.preset().Local {
			return "", errors.New("choose an env://, file://, or keychain:// reference for this provider")
		}
		return "", nil
	case refEnv:
		name := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(v.envVar), "env://"))
		if name == "" {
			return "", errors.New("enter an environment variable name such as " + v.preset().DefaultEnv)
		}
		if secretLike(name) {
			v.envVar = ""
			return "", errors.New("that looks like an API key — enter only the environment variable name")
		}
		if !envNameRe.MatchString(name) {
			return "", errors.New("environment variable names start with a capital letter and use capitals, digits and _ (2–64 characters), for example " + v.preset().DefaultEnv)
		}
		return config.SecretRef("env://" + name), nil
	case refFile:
		p := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(v.filePath), "file://"))
		if secretLike(p) {
			v.filePath = ""
			return "", errors.New("that looks like an API key — enter the path to a 0600 file holding the key")
		}
		if v.goos == "windows" {
			return "", errors.New("Windows refuses file:// secret references — use env:// instead")
		}
		if p == "" || strings.ContainsFunc(p, unicode.IsControl) || (!filepath.IsAbs(p) && !strings.HasPrefix(p, "/")) {
			return "", errors.New("file:// path must be an absolute path to a mode 0600 secret file")
		}
		if fi, err := os.Stat(filepath.Dir(p)); err != nil || !fi.IsDir() {
			return "", errors.New("file:// path must be an absolute path in an existing directory; create the directory for the 0600 key file first")
		}
		return config.SecretRef("file://" + p), nil
	case refKeychain:
		item := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(v.keychainIn), "keychain://"))
		if secretLike(item) {
			v.keychainIn = ""
			return "", errors.New("that looks like an API key — enter service/account instead")
		}
		service, account, ok := strings.Cut(item, "/")
		if !ok || !keychainPartRe.MatchString(service) || !keychainPartRe.MatchString(account) {
			return "", errors.New("enter service/account for keychain://service/account (each 1–64 of A–Z a–z 0–9 . _ @ -)")
		}
		return config.SecretRef("keychain://" + item), nil
	}
	return "", errors.New("choose a secret reference")
}

func (v *OnboardingView) BuildConfig() (*config.Config, error) {
	p := v.preset()
	ref, err := v.buildSecretRef()
	if err != nil {
		return nil, err
	}
	cfg := &config.Config{
		Version:     config.SchemaVersion,
		Connections: map[string]config.Connection{p.ID: {Name: p.Label, Provider: p.ID, BaseURL: strings.TrimSpace(v.baseURL), APIKey: ref}},
		Models:      config.ModelsConfig{Primary: config.ModelBinding{Connection: p.ID, Model: strings.TrimSpace(v.primaryModel)}},
		Security:    &sp.Selection{Version: sp.SchemaVersion, Profile: securityProfiles[v.profileIdx].Profile},
	}
	if fast := strings.TrimSpace(v.fastModel); fast != "" {
		cfg.Models.Fast = config.ModelBinding{Connection: p.ID, Model: fast}
	}
	cfg.Normalize()
	return cfg, cfg.Validate()
}

func (v *OnboardingView) evalDoctor(dir, home string) doctor.Report {
	noResolve := v.refKind != refEnv && v.refKind != refFile && v.refKind != refLogin
	if v.opts.RunDoctor != nil {
		return v.opts.RunDoctor(v.ctx, noResolve)
	}
	home = operatorHome(home)
	return doctor.Run(v.ctx, doctor.Options{ConfigDir: dir, HomeDir: home, NoResolve: noResolve})
}

func (v *OnboardingView) reviewedConfig() (*config.Config, string, error) {
	cfg, err := v.BuildConfig()
	if err != nil {
		return nil, "", err
	}
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return nil, "", err
	}
	raw := string(data)
	for _, line := range strings.Split(strings.TrimRight(raw, "\n"), "\n") {
		shown := SafeLine(line)
		if key, val, ok := strings.Cut(line, "api_key: "); ok && strings.TrimSpace(key) == "" {
			shown = key + "api_key: " + SafeLine(val)
		}
		if shown != line {
			return nil, "", errors.New("a field contains text that looks like a secret or a control sequence; go back and correct it")
		}
	}
	return cfg, raw, nil
}

func (v *OnboardingView) saveCmd() tea.Cmd {
	cfg, _, err := v.reviewedConfig()
	if err != nil {
		v.stepErr = SafeLine(err.Error())
		return nil
	}
	dir, home, replaceOK, now := v.configDir(), v.opts.HomeDir, v.replaceApproved, v.nowFn()
	v.saving, v.stepErr = true, ""
	return func() tea.Msg {
		cfgPath := config.PathIn(dir)
		var bak string
		if fi, serr := os.Lstat(cfgPath); serr == nil {
			if !replaceOK {
				return onboardingSavedMsg{err: errors.New("config file already exists; confirm replacement before overwriting")}
			}
			if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
				return onboardingSavedMsg{err: errors.New("existing config.yaml is not a regular file; move it aside manually")}
			}
			raw, rerr := os.ReadFile(cfgPath)
			if rerr != nil {
				return onboardingSavedMsg{err: fmt.Errorf("read existing config for backup: %w", rerr)}
			}
			bak = filepath.Join(dir, "config.yaml.bak-"+now.UTC().Format("20060102-150405"))
			f, ferr := os.OpenFile(bak, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
			if ferr != nil {
				return onboardingSavedMsg{err: fmt.Errorf("write backup: %w", ferr)}
			}
			_, werr := f.Write(raw)
			if cerr := errors.Join(werr, f.Sync(), f.Close()); cerr != nil {
				return onboardingSavedMsg{err: fmt.Errorf("write backup: %w", cerr)}
			}
		} else if !errors.Is(serr, os.ErrNotExist) {
			return onboardingSavedMsg{err: serr}
		}
		if err := cfg.SaveToDir(dir); err != nil {
			return onboardingSavedMsg{err: err}
		}
		return onboardingSavedMsg{cfg, bak, v.evalDoctor(dir, home), nil}
	}
}

func (v *OnboardingView) View(width, height int) string {
	if width <= 0 || height <= 0 {
		return ""
	}
	w := max(1, width-2)
	pathDisp := SafeLine(shortenHomePath(v.opts.HomeDir, config.PathIn(v.configDir())))
	head := func(num int, title, explain string) []string {
		rows := []string{" " + v.theme.Accent.Render(clipDisplay(fmt.Sprintf("Setup · Step %d of 5 — %s", num, title), w))}
		for _, l := range wrapPlain(SafeLine(explain), max(1, w-2)) {
			rows = append(rows, " "+v.theme.Muted.Render(l))
		}
		return append(rows, "")
	}
	radio := func(sel bool) string { return map[bool]string{true: "(*)", false: "( )"}[sel] }
	var rows []string
	switch v.step {
	case stepExisting:
		rows = []string{" " + v.theme.Accent.Render("Setup — Existing configuration detected"), ""}
		if v.existingNonV2 {
			rows = append(rows, " "+v.theme.WarnBold.Render(clipDisplay("This file is not a v2 config: "+pathDisp, w)),
				" "+v.theme.Body.Render(clipDisplay("CvkeHarness v2 does not read or migrate v1 configs. Back it up and create a new v2 config.", w)))
		} else {
			rows = append(rows, " "+v.theme.WarnBold.Render(clipDisplay("A configuration file already exists: "+pathDisp, w)))
			if v.existingDetail != "" {
				rows = append(rows, wrapRows(" ", v.theme.Muted, "Current issue: "+v.existingDetail, w)...)
				rows = append(rows, " "+v.theme.Body.Render(clipDisplay("You can also fix config.yaml by hand and restart; setup is optional.", w)))
			}
		}
		rows = append(rows, "", " "+v.theme.Accent.Render(clipDisplay("Press Enter to back up the existing file and start setup.", w)),
			" "+v.theme.Muted.Render(clipDisplay("Nothing is changed until you confirm on the final review screen. Press Esc to cancel.", w)))
	case stepProvider:
		rows = head(1, "Choose your model provider", "Pick the service for your Primary model. Add a custom base URL if you use a gateway.")
		for i, p := range providerPresets {
			st := v.theme.Body
			if v.provFocus == i {
				st = v.theme.Selected
			}
			rows = append(rows, " "+st.Render(clipDisplay(fmt.Sprintf("%s%s %s — %s", selPtr(v.provFocus == i), radio(i == v.provIdx), p.Label, p.Description), w)))
		}
		foc := v.provFocus == len(providerPresets)
		val, st := fallback(SafeLine(v.baseURL), "(default)"), v.theme.Body
		if foc {
			val, st = SafeLine(v.baseURL)+"_", v.theme.Selected
		}
		rows = append(rows, "", " "+st.Render(clipDisplay(selPtr(foc)+"Base URL for "+v.preset().Label+" (optional): "+val, w)))
	case stepSecretRef:
		if v.preset().Login {
			rows = head(2, "Your ChatGPT sign-in", "CvkeHarness reads the Codex CLI login when it calls the model. It never copies, stores or refreshes it.")
			st := v.codexStatus()
			style, label := v.theme.OK, "Ready: "
			switch {
			case !st.OK:
				style, label = v.theme.WarnBold, "Not ready: "
			case st.Soon:
				style, label = v.theme.WarnBold, "Expiring soon: "
			}
			rows = append(rows, wrapRows(" ", style, label+SafeLine(st.Message), w)...)
			if st.NextStep != "" {
				rows = append(rows, wrapRows(" ", v.theme.Body, "Next: "+SafeLine(st.NextStep), w)...)
			}
			rows = append(rows, "", " "+v.theme.Muted.Render(clipDisplay("Press Enter to continue; you can sign in later and rerun cvkeharness doctor.", w)))
			break
		}
		rows = head(2, "Where your API key lives", "CvkeHarness never stores raw API keys in config.yaml. Point to an environment variable, a 0600 file, or Keychain.")
		for _, c := range v.refChoices() {
			sel, st, line := c == v.refKind, v.theme.Body, ""
			if sel {
				st = v.theme.Selected
			}
			switch c {
			case refEnv:
				disp, status := SafeLine(v.envVar), "not currently set"
				if sel {
					disp += "_"
				}
				if name := strings.TrimSpace(v.envVar); name != "" {
					if val, ok := v.lookupEnv(name); ok && strings.TrimSpace(val) != "" {
						status = "currently set"
					}
				}
				line = fmt.Sprintf("%s%s env://%s  (%s)", selPtr(sel), radio(sel), disp, status)
			case refFile:
				disp := fallback(SafeLine(v.filePath), "/abs/path/to/key")
				if sel {
					disp = SafeLine(v.filePath) + "_"
				}
				line = fmt.Sprintf("%s%s file://%s", selPtr(sel), radio(sel), disp)
			case refKeychain:
				disp := fallback(SafeLine(v.keychainIn), "service/account")
				if sel {
					disp = SafeLine(v.keychainIn) + "_"
				}
				line = fmt.Sprintf("%s%s keychain://%s", selPtr(sel), radio(sel), disp)
			case refNone:
				line = fmt.Sprintf("%s%s No API key (local server)", selPtr(sel), radio(sel))
			}
			rows = append(rows, " "+st.Render(clipDisplay(line, w)))
		}
		hint := map[refChoice]string{
			refEnv:      "Type the environment variable name only (for example: " + v.preset().DefaultEnv + ").",
			refFile:     "The secret file must be owner-only (mode 0600): chmod 600 " + fallback(SafeLine(strings.TrimSpace(v.filePath)), "/path/to/key"),
			refKeychain: "Reads a macOS Keychain generic password item via /usr/bin/security.",
			refNone:     "Local providers can run without a key.",
		}[v.refKind]
		rows = append(rows, "", " "+v.theme.Muted.Render(clipDisplay(hint, w)))
	case stepModels:
		rows = head(3, "Choose Primary and Fast/Advisor models", "Primary runs the agent loop. Fast is optional — used for quick tasks and approval advice; leave empty to use the Primary.")
		for i, f := range [2][3]string{{"Primary model (required)", v.primaryModel, v.modelHint()}, {"Fast / Advisor model (optional)", v.fastModel, "leave empty to use Primary"}} {
			sel, st, disp := v.modelField == i, v.theme.Body, fallback(SafeLine(f[1]), "("+f[2]+")")
			if sel {
				st, disp = v.theme.Selected, SafeLine(f[1])+"_"
			}
			rows = append(rows, " "+st.Render(clipDisplay(selPtr(sel)+f[0]+": "+disp, w)))
		}
		rows = append(rows, "", " "+v.theme.Muted.Render(clipDisplay("Use ↑/↓ to switch fields, then press Enter to continue.", w)))
	case stepSecurity:
		rows = head(4, "Pick a security profile", "Controls which actions run automatically, ask for approval, or are denied.")
		for i, p := range securityProfiles {
			sel, tag, st := i == v.profileIdx, "", v.theme.Body
			if p.Recommended {
				tag = " (recommended)"
			}
			if sel {
				st = v.theme.Selected
			}
			rows = append(rows, " "+st.Render(clipDisplay(fmt.Sprintf("%s%s %s%s — %s", selPtr(sel), radio(sel), p.Label, tag, p.Description), w)))
		}
		rows = append(rows, "")
		if v.sbStatus.Available {
			rows = append(rows, " "+v.theme.OK.Render(clipDisplay("Sandbox on this machine: confined ("+fallback(SafeLine(v.sbStatus.Mechanism), "sandbox")+") — routine reads run inside a read-only sandbox.", w)))
		} else {
			msg := "Sandbox on this machine: UNCONFINED"
			if r := SafeLine(strings.TrimSpace(v.sbStatus.Reason)); r != "" {
				msg += " (" + r + ")"
			}
			rows = append(rows, " "+v.theme.WarnBold.Render(clipDisplay(msg+" — reads will ask for approval; unattended jobs require confinement.", w)))
		}
	case stepReview:
		explain := "This exact YAML will be written to " + pathDisp + " (mode 0600, no secrets)."
		if v.hasExisting {
			explain += " A timestamped backup of the existing file will be saved first."
		}
		rows = head(5, "Review and save", explain)
		if _, raw, err := v.reviewedConfig(); err != nil {
			rows = append(rows, " "+v.theme.ErrBold.Render(clipDisplay("Cannot save: "+SafeLine(err.Error()), w)))
		} else {
			yl := strings.Split(strings.TrimRight(raw, "\n"), "\n")
			avail := max(3, height-len(rows)-4)
			v.scr = min(max(0, v.scr), max(0, len(yl)-avail))
			for _, l := range yl[v.scr:min(len(yl), v.scr+avail)] {
				rows = append(rows, "   "+v.theme.Body.Render(clipDisplay(l, max(1, w-4))))
			}
			rows = append(rows, "")
			if v.saving {
				rows = append(rows, " "+v.theme.Accent.Render("Saving config and running doctor…"))
			} else {
				rows = append(rows, " "+v.theme.Accent.Render(clipDisplay("Press Enter to write "+pathDisp+" and run doctor · Esc goes back", w)))
			}
		}
	case stepDoctorResult:
		s := v.docReport.Summary
		rows = []string{" " + v.theme.WarnBold.Render(clipDisplay(fmt.Sprintf("Config saved, but doctor found %d problem(s) (%d warning(s))", s.Problems, s.Warnings), w)), ""}
		if v.savedBackup != "" {
			rows = append(rows, " "+v.theme.Muted.Render(clipDisplay("Backup written: "+SafeLine(shortenHomePath(v.opts.HomeDir, v.savedBackup)), w)))
		}
		for _, c := range v.docReport.Checks {
			if c.Status == doctor.StatusOK {
				continue
			}
			rows = append(rows, doctorCheckRows(v.theme, " ", c, true, w)...)
		}
		rows = append(rows, "", " "+v.theme.Accent.Render(clipDisplay("Press r to re-run doctor · Enter to continue to Chat · 4 for Config & Doctor", w)))
	}
	if v.stepErr != "" {
		rows = append(rows, "", " "+v.theme.ErrBold.Render(clipDisplay(v.stepErr, w)))
	}
	return clampFrame(strings.Join(rows[:min(len(rows), height)], "\n"), width)
}

func editTextField(dst *string, k tea.KeyMsg, maxLen int) bool {
	switch k.Type {
	case tea.KeyCtrlU:
		*dst = ""
		return true
	case tea.KeyBackspace:
		if len(*dst) > 0 {
			_, sz := utf8.DecodeLastRuneInString(*dst)
			*dst = (*dst)[:len(*dst)-sz]
			return true
		}
	case tea.KeySpace:
		if len(*dst) < maxLen {
			*dst += " "
			return true
		}
	case tea.KeyRunes:
		changed := false
		for _, r := range k.Runes {
			if r >= 0x20 && r != 0x7f && len(*dst) < maxLen {
				*dst += string(r)
				changed = true
			}
		}
		return changed
	}
	return false
}
