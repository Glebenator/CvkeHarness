// Shows the ChatGPT plan sign-in on the Connection page and runs the Codex CLI to sign in.

package tui

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/connection"
	"github.com/glebenator/cvkeharness/internal/proc"
)

const (
	codexHelpTimeout  = 5 * time.Second
	codexCancelStatus = 130
	codexDeviceFlag   = "--device-auth"
	codexSaveDetail   = "the first message tests the sign-in"
	codexPreparing    = "Checking the sign-in…"
	codexInstallHint  = "Install the Codex CLI, then run codex login."
)

var codexDeviceRe = regexp.MustCompile(`(?m)^\s*(?:-\w,\s+)?` + regexp.QuoteMeta(codexDeviceFlag) + `(?:\s|$)`)

type codexStep int

const (
	codexLoaded codexStep = iota
	codexStart
	codexDone
)

type codexInfo struct {
	status           config.CodexLoginStatus
	models           []string
	cli, path        string
	cliErr           error
	homeSet, homeDir string
}

type (
	codexInfoMsg struct {
		gen    uint64
		step   codexStep
		again  bool
		info   codexInfo
		args   []string
		runErr error
	}
	codexRanMsg struct {
		gen uint64
		err error
	}
)

func (p *ConnectionPage) usesCodex() bool { return p.draft.providerID == config.ProviderCodex }

func (p *ConnectionPage) needsCodex() bool {
	if p.usesCodex() {
		return true
	}
	if p.cfg != nil {
		for _, c := range p.cfg.Connections {
			if c.Provider == config.ProviderCodex {
				return true
			}
		}
	}
	return false
}

func (p *ConnectionPage) codexStatusFn() func() config.CodexLoginStatus {
	lookup, home, now := p.lookupEnv, operatorHome(p.opts.HomeDir), time.Now
	return func() config.CodexLoginStatus { return config.CheckCodexLogin(lookup, home, now()) }
}

func (p *ConnectionPage) loadCodex() tea.Cmd {
	if !p.needsCodex() {
		return nil
	}
	return p.readCodex(codexInfoMsg{step: codexLoaded})
}

func (p *ConnectionPage) readCodex(msg codexInfoMsg) tea.Cmd {
	p.codexGen = connGen.Add(1)
	msg.gen = p.codexGen
	ctx, status, lookup, home, work := p.ctx, p.codexStatusFn(), p.lookupEnv, operatorHome(p.opts.HomeDir), p.opts.WorkDir
	return func() tea.Msg {
		in := codexInfo{status: status(), homeDir: home}
		if in.status.Path != "" {
			in.models, _ = config.CodexCachedModels(in.status.Path)
		}
		if v, ok := lookup("CODEX_HOME"); ok && in.status.Path != "" {
			if v = strings.TrimSpace(v); v != "" {
				in.homeSet = filepath.Clean(v)
			}
		}
		cwd, _ := os.Getwd()
		pathEnv, _ := lookup("PATH")
		in.cli, in.path, in.cliErr = proc.FindUserTool("codex", pathEnv, work, cwd)
		msg.info = in
		if msg.step == codexStart && in.cliErr == nil {
			msg.args = []string{"login"}
			if overSSH(lookup) && in.offersDeviceLogin(ctx) {
				msg.args = append(msg.args, codexDeviceFlag)
			}
		}
		return msg
	}
}

func overSSH(lookup func(string) (string, bool)) bool {
	for _, name := range []string{"SSH_CONNECTION", "SSH_TTY"} {
		if v, ok := lookup(name); ok && strings.TrimSpace(v) != "" {
			return true
		}
	}
	return false
}

func (in codexInfo) command(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, in.cli, args...)
	cmd.Dir = in.homeDir
	for _, kv := range os.Environ() {
		switch name, _, _ := strings.Cut(kv, "="); name {
		case "PATH", "HOME", "PWD", "OLDPWD", "CODEX_HOME":
		default:
			cmd.Env = append(cmd.Env, kv)
		}
	}
	cmd.Env = append(cmd.Env, "PATH="+in.path, "HOME="+in.homeDir, "PWD="+in.homeDir)
	if in.homeSet != "" {
		cmd.Env = append(cmd.Env, "CODEX_HOME="+in.homeSet)
	}
	return cmd
}

func (in codexInfo) offersDeviceLogin(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, codexHelpTimeout)
	defer cancel()
	cmd := in.command(ctx, "login", "--help")
	cmd.WaitDelay = time.Second
	out, err := cmd.Output()
	return err == nil && codexDeviceRe.Match(out)
}

func (p *ConnectionPage) dropSignIn() {
	if !p.preparing {
		return
	}
	p.preparing, p.signingIn = false, false
	if p.note == codexPreparing {
		p.note = ""
	}
}

func (p *ConnectionPage) applyCodex(m codexInfoMsg) tea.Cmd {
	prepared := p.preparing
	if prepared {
		p.dropSignIn()
	}
	p.codex, p.signingIn = &m.info, false
	st := m.info.status
	if p.usesCodex() {
		p.bumpKey()
		if p.listOpen {
			p.fetchModels()
		}
	}
	switch m.step {
	case codexStart:
		if prepared {
			return p.startSignIn(m)
		}
	case codexDone:
		p.reportSignIn(st, m.runErr)
	default:
		if p.signInFirst && st.OK {
			p.focus = rowPrimary
		}
	}
	p.signInFirst = false
	return nil
}

func (p *ConnectionPage) activateLogin() tea.Cmd {
	if p.signingIn {
		return nil
	}
	if p.codex == nil || !p.codex.status.OK {
		return p.requestSignIn(false)
	}
	lines := []string{
		"The Codex CLI is already signed in to ChatGPT.",
		"Signing in again replaces that sign-in for the Codex CLI too.",
	}
	modal := NewConfirmModal("Sign in again?", lines, "Sign in again", p.theme, func() tea.Cmd { return p.requestSignIn(true) })
	return func() tea.Msg { return OpenModalMsg{Modal: modal} }
}

func (p *ConnectionPage) requestSignIn(again bool) tea.Cmd {
	if reason := p.busyReason(); reason != "" {
		p.note = waitsText(reason)
		return nil
	}
	p.signingIn, p.preparing = true, true
	if !p.usesCodex() {
		p.note = codexPreparing
	}
	return p.readCodex(codexInfoMsg{step: codexStart, again: again})
}

func (p *ConnectionPage) startSignIn(m codexInfoMsg) tea.Cmd {
	in := m.info
	if in.status.OK && !m.again {
		p.note = "Signed in with ChatGPT."
		return nil
	}
	if !in.status.SignInHelps {
		return nil
	}
	if in.cliErr != nil {
		p.signInProblem(connection.ToneDanger, codexMissingText(in.cliErr))
		return nil
	}
	if in.homeSet != "" {
		if fi, err := os.Stat(in.homeSet); err != nil || !fi.IsDir() {
			p.signInProblem(connection.ToneDanger, "The CODEX_HOME folder doesn't exist. Create it, then try again.")
			return nil
		}
	}
	if reason := p.busyReason(); reason != "" {
		p.note = waitsText(reason)
		return nil
	}
	p.signingIn = true
	gen := p.codexGen
	return p.execProcess(in.command(p.ctx, m.args...), func(err error) tea.Msg { return codexRanMsg{gen: gen, err: err} })
}

func codexMissingText(err error) string {
	if errors.Is(err, proc.ErrInProject) {
		return "The Codex CLI is inside the project folder, so it isn't started from here. Run codex login in another terminal."
	}
	return "The Codex CLI isn't installed. " + codexInstallHint
}

func (p *ConnectionPage) reportSignIn(st config.CodexLoginStatus, runErr error) {
	p.note, p.errNote = "", ""
	switch {
	case runErr == nil && st.OK:
		p.note, p.focus = "Signed in with ChatGPT.", rowPrimary
		if !p.usesCodex() {
			p.focus = rowSave
		}
	case runErr == nil:
		p.signInProblem(connection.ToneDanger, "Codex finished, but there's no usable sign-in. Press Enter to try again.")
	case signInCancelled(runErr):
		p.signInProblem(connection.ToneMuted, "Sign-in was cancelled.")
	default:
		p.signInProblem(connection.ToneDanger, signInFailure(runErr))
	}
}

func (p *ConnectionPage) signInProblem(tone connection.Tone, text string) {
	switch {
	case !p.usesCodex():
		p.setResult(saveResult{tone: tone, text: text, action: "Sign in"})
	case tone == connection.ToneDanger:
		p.errNote = text
	default:
		p.note = text
	}
}

func signInCancelled(err error) bool {
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		return false
	}
	sig, stopped := stopSignal(exit)
	return stopped && sig == syscall.SIGINT || exit.ExitCode() == codexCancelStatus
}

func stopSignal(exit *exec.ExitError) (syscall.Signal, bool) {
	ws, ok := exit.Sys().(syscall.WaitStatus)
	if !ok || !ws.Signaled() {
		return 0, false
	}
	return ws.Signal(), true
}

func signInFailure(err error) string {
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		reason := fmt.Sprintf("exit code %d", exit.ExitCode())
		if sig, stopped := stopSignal(exit); stopped {
			reason = "stopped by a signal: " + sig.String()
		}
		return "Sign-in didn't finish (" + reason + "). Press Enter to try again, or run codex login in another terminal to see why."
	}
	return "Couldn't start the Codex CLI. Run codex login in another terminal."
}

func timeLeft(d time.Duration) string {
	if d < time.Hour {
		return fmt.Sprintf("%d min", max(1, int(d/time.Minute)))
	}
	return fmt.Sprintf("%d h", int(d/time.Hour))
}

func (p *ConnectionPage) loginState() (connection.Tone, string, string) {
	if p.codex == nil || p.signingIn {
		return connection.ToneMuted, "Checking…", ""
	}
	st := p.codex.status
	enter := func(text string) string {
		if p.codex.cliErr != nil {
			if errors.Is(p.codex.cliErr, proc.ErrInProject) {
				return codexMissingText(p.codex.cliErr)
			}
			return codexInstallHint
		}
		return text
	}
	switch st.State {
	case config.CodexSignedIn:
		if st.Soon {
			return connection.ToneWarn, "Signed in, expires in " + timeLeft(time.Until(st.Expires)), "Run codex once to renew it, or press Enter to sign in again."
		}
		return connection.ToneOK, "Signed in", ""
	case config.CodexNotSignedIn:
		return connection.ToneWarn, "Not signed in", enter("Press Enter to sign in with the Codex CLI.")
	case config.CodexExpired:
		return connection.ToneDanger, "Expired", enter("Press Enter to sign in again, or run codex once to renew it.")
	case config.CodexAPIKeyMode:
		return connection.ToneDanger, "API-key mode", enter("Press Enter to sign in with ChatGPT. This replaces the Codex CLI's API key.")
	}
	text := strings.TrimRight(st.Message, ".")
	for _, h := range p.homes {
		if h = strings.TrimRight(h, `/\`); h != "" {
			text = strings.ReplaceAll(text, h+string(filepath.Separator), "~"+string(filepath.Separator))
		}
	}
	text = strings.ReplaceAll(text, "`", "") + "."
	switch {
	case st.SignInHelps:
		text += " " + enter("Press Enter to sign in again.")
	case runtime.GOOS != "windows":
		text += " Fix this, then press Enter to check again."
	}
	return connection.ToneDanger, "Can't read the login", SafeLine(text)
}

func (p *ConnectionPage) loginEnterLabel() string {
	switch {
	case p.codex == nil || p.codex.status.State == config.CodexNotSignedIn:
		return "Sign in"
	case p.codex.status.SignInHelps:
		return "Sign in again"
	}
	return "Check again"
}

func (p *ConnectionPage) loginSpanRows(focused bool, w int) [][]cellSpan {
	tone, word, next := p.loginState()
	rows := p.kvSpanRows(focused, "Sign-in", "Codex login", p.theme.Body, p.statusSpans(tone, word), w)
	if next != "" {
		rows = append(rows, wrapSpanRows(strings.Repeat(" ", valueCol), p.theme.Muted, next, w-2)...)
	}
	return rows
}

func loginSaveProblem(st config.CodexLoginStatus) string {
	switch st.State {
	case config.CodexNotSignedIn:
		return "ChatGPT sign-in is missing. Not saved."
	case config.CodexExpired:
		return "ChatGPT sign-in has expired. Not saved."
	case config.CodexAPIKeyMode:
		return "The Codex CLI uses an API key, not a ChatGPT plan. Not saved."
	}
	return "Can't read the Codex login. Not saved."
}

func loginSaveDetail(st config.CodexLoginStatus) string {
	switch st.State {
	case config.CodexSignedIn:
		return codexSaveDetail
	case config.CodexNotSignedIn:
		return "the ChatGPT sign-in is missing"
	case config.CodexExpired:
		return "the ChatGPT sign-in has expired"
	case config.CodexAPIKeyMode:
		return "the Codex CLI uses an API key"
	}
	return "the Codex login can't be read"
}

func codexBindingsChanged(old, next *config.Config) bool {
	if old == nil {
		old = &config.Config{}
	}
	for _, b := range [][2]config.ModelBinding{
		{old.Models.Primary, next.Models.Primary},
		{old.Models.Fast, next.Models.Fast},
		{old.Models.Reviewer, next.Models.Reviewer},
	} {
		was, now := b[0], b[1]
		if !now.IsZero() && next.Connections[now.Connection].Provider == config.ProviderCodex &&
			(was != now || old.Connections[was.Connection].Provider != config.ProviderCodex) {
			return true
		}
	}
	return false
}
