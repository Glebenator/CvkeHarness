// Package shell classifies shell requests without launching anything. Its only
// assessment-time filesystem operation is the caller-injectable glob expansion.
// Executable trust and local symlink checks belong to execution preflight.
package shell

import (
	"fmt"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/glebenator/cvkeharness/internal/proc"
	"github.com/glebenator/cvkeharness/internal/protected"
	"github.com/glebenator/cvkeharness/internal/secrets"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
	"mvdan.cc/sh/v3/syntax"
)

// AnalyzerVersion should be pinned in Authority grants.
const AnalyzerVersion = "shell-ast-v1"

// Options is the host snapshot used in assessment. Dir and Home should be
// absolute. Callers normally construct Protected once with protected.Host.
type Options struct {
	Dir, Home string
	Protected protected.Set
	// Glob returns matches in the spelling the command should receive (relative
	// to dir for relative patterns). Nil uses bounded filesystem globbing.
	Glob func(dir, pattern string) ([]string, error)
	// GOOS is the platform the command will run on; empty means
	// runtime.GOOS.
	GOOS string
}

type Mode string

const (
	LocalRead  Mode = "local-read"
	RemoteRead Mode = "remote-read"
)

type Redirect string

const (
	StdoutNull     Redirect = "stdout-null"
	StderrToStdout Redirect = "stderr-to-stdout"
)

type Stage struct {
	Argv      []string
	Redirects []Redirect
}

type Plan struct {
	Mode   Mode
	Stages []Stage
}

type Assessment struct {
	// Plan is the expanded read subset, before runtime trust and confinement
	// checks. Nil means approval-only or blocked. Remote plans are Tier B.
	Plan    *Plan
	Effects []sp.Effect
	Verdict sp.Verdict
	// Decision additionally applies mandatory approval and hard stops.
	Decision sp.Decision
	Reasons  []string
	Host     string
	Blocked  bool

	bashOnly       bool
	sudo           []string
	paths          []string
	localPrivilege bool
	executables    []string
}

// AssessShellCommand computes the effects of exact command bytes under policy.
// Even when a rule permits an effect, a command outside the read subset still
// needs explicit approval.
func AssessShellCommand(command string, policy sp.EffectivePolicy, opts Options) Assessment {
	a := analyzer{opts: opts, policy: policy, seen: make(map[sp.Effect]bool)}
	a.result.Host = "localhost"
	if opts.Glob == nil {
		a.opts.Glob = glob
	}
	limit := policy.Int(sp.SettingMaxCommandBytes)
	switch {
	case !displayable(command):
		a.block("command contains invalid UTF-8 or hidden control bytes")
	case limit <= 0 || len(command) > limit:
		a.block("command exceeds the policy byte limit")
	default:
		if secrets.PolicyTrigger(command) {
			a.add(sp.SettingCredentialAccess, "literal credential in command", "")
		}
		a.result.Plan = a.source(command, false, 0)
	}
	r := a.result
	r.Verdict = policy.Evaluate(r.Effects)
	r.Decision = r.Verdict.Decision
	r.Reasons = append(r.Reasons, r.Verdict.Reasons...)
	switch {
	case r.Blocked:
		r.Plan = nil
		r.Decision = sp.DecisionDeny
	case r.Plan != nil && slices.ContainsFunc(r.Effects, func(e sp.Effect) bool {
		return e.Setting != sp.SettingReadCommands && e.Setting != sp.SettingRemoteRead
	}):
		r.Plan = nil
	}
	if !r.Blocked && r.Plan == nil && r.Decision == sp.DecisionAllow {
		r.Decision = sp.DecisionAsk
		r.Reasons = append(r.Reasons, "execution outside the read subset requires explicit approval")
	}
	return r
}

type analyzer struct {
	opts     Options
	policy   sp.EffectivePolicy
	result   Assessment
	seen     map[sp.Effect]bool
	segments int
	expanded int
}

func (a *analyzer) add(setting, detail, target string) {
	e := sp.Effect{Setting: setting, Detail: secrets.Mask(detail), Target: secrets.Mask(target)}
	if !a.seen[e] {
		a.seen[e] = true
		a.result.Effects = append(a.result.Effects, e)
	}
}

func (a *analyzer) unknown(reason string) {
	a.add(sp.SettingUnknownCommands, reason, "")
}

func (a *analyzer) block(reason string) {
	a.unknown(reason)
	a.result.Blocked = true
}

func displayable(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, ch := range s {
		if (unicode.IsControl(ch) && ch != '\n' && ch != '\t') ||
			unicode.In(ch, unicode.Cf, unicode.Zl, unicode.Zp) {
			return false
		}
	}
	return true
}

func parse(s string, lang syntax.LangVariant) (*syntax.File, error) {
	return syntax.NewParser(syntax.Variant(lang), syntax.KeepComments(true)).Parse(strings.NewReader(s), "")
}

func (a *analyzer) source(command string, remote bool, depth int) *Plan {
	if depth > 6 || !displayable(command) {
		a.unknown("unclassifiable nested command")
		return nil
	}
	bash, err := parse(command, syntax.LangBash)
	if err != nil {
		if depth == 0 {
			a.block("command could not be parsed")
		} else {
			a.unknown("nested command could not be parsed")
		}
		return nil
	}
	portable := false
	posix, err := parse(command, syntax.LangPOSIX)
	switch {
	case err != nil:
		if depth == 0 {
			a.result.bashOnly = true
		}
		a.unknown("command uses non-POSIX syntax")
	case !reflect.DeepEqual(bash, posix):
		if depth == 0 {
			a.block("Bash and POSIX parse the command differently")
		} else {
			a.unknown("nested command differs between Bash and POSIX")
		}
	default:
		portable = true
	}

	// Walk compound syntax for effects even when it is unsuitable for direct
	// execution. The separate subset visitor below admits only known nodes.
	before := a.segments
	calls := make(map[*syntax.CallExpr]Stage)
	redirs := make(map[*syntax.Redirect]Redirect)
	sshStages := make(map[*syntax.CallExpr]bool)
	syntax.Walk(bash, func(n syntax.Node) bool {
		switch n := n.(type) {
		case *syntax.CallExpr:
			a.segments++
			if a.segments > a.policy.Int(sp.SettingMaxSegments) {
				a.block("command exceeds the policy segment limit")
				return false
			}
			stage, safe, ssh := a.call(n, remote, depth)
			if safe {
				calls[n] = stage
				sshStages[n] = ssh
			}
		case *syntax.Redirect:
			redirs[n] = a.redirect(n, remote)
		}
		return true
	})
	if a.segments == before {
		a.unknown("no simple command")
	}
	if len(bash.Stmts) != 1 || len(bash.Last) != 0 || strings.Contains(command, "\\\n") {
		if depth == 0 {
			a.result.sudo = nil
		}
		a.unknown("statement separators, comments or line continuations require approval")
		return nil
	}
	if depth == 0 && (!portable || !plainCall(bash.Stmts[0]) || a.segments != before+1) {
		a.result.sudo = nil
	}

	plan := &Plan{Mode: LocalRead}
	if !collect(bash.Stmts[0], calls, sshStages, redirs, plan) {
		a.unknown("syntax or operands are outside the direct-execution subset")
		return nil
	}
	if plan.Mode == RemoteRead && (len(plan.Stages) != 1 || len(plan.Stages[0].Redirects) != 0) {
		a.unknown("SSH reads require a single local SSH invocation")
		return nil
	}
	if !portable {
		return nil
	}
	return plan
}

func collect(stmt *syntax.Stmt, calls map[*syntax.CallExpr]Stage, ssh map[*syntax.CallExpr]bool, redirs map[*syntax.Redirect]Redirect, plan *Plan) bool {
	if hasStatementControl(stmt) {
		return false
	}
	switch node := stmt.Cmd.(type) {
	case *syntax.CallExpr:
		stage, ok := calls[node]
		if !ok || len(node.Assigns) != 0 {
			return false
		}
		for _, r := range stmt.Redirs {
			redirect := redirs[r]
			if redirect == "" {
				return false
			}
			stage.Redirects = append(stage.Redirects, redirect)
		}
		if ssh[node] {
			plan.Mode = RemoteRead
		}
		plan.Stages = append(plan.Stages, stage)
		return true
	case *syntax.BinaryCmd:
		return node.Op == syntax.Pipe && len(stmt.Redirs) == 0 &&
			collect(node.X, calls, ssh, redirs, plan) && collect(node.Y, calls, ssh, redirs, plan)
	default:
		return false
	}
}

func hasStatementControl(stmt *syntax.Stmt) bool {
	return stmt.Negated || stmt.Background || stmt.Coprocess || stmt.Disown ||
		stmt.Semicolon.IsValid() || len(stmt.Comments) != 0
}

func plainCall(stmt *syntax.Stmt) bool {
	_, ok := stmt.Cmd.(*syntax.CallExpr)
	return ok && !hasStatementControl(stmt) && len(stmt.Redirs) == 0
}

func (a *analyzer) call(call *syntax.CallExpr, remote bool, depth int) (Stage, bool, bool) {
	if len(call.Args) == 0 {
		return Stage{}, false, false
	}
	var argv []string
	safe := len(call.Assigns) == 0
	for i, w := range call.Args {
		word, ok := decodeWord(w)
		if !ok {
			// Preserve the position so a dynamic operand cannot become an
			// option or make the next word look like a command name.
			argv = append(argv, "")
			safe = false
			continue
		}
		values, ok := a.expand(word, i > 0, remote)
		safe = safe && ok
		argv = append(argv, values...)
		a.expanded += len(values)
		if a.expanded > maxExpandedArgs {
			a.block("command expansion exceeds the argument limit")
			return Stage{}, false, false
		}
	}
	if len(argv) > 0 && secrets.PolicyTrigger(strings.Join(argv, " ")) {
		a.add(sp.SettingCredentialAccess, "literal credential in decoded arguments", "")
	}
	read, ssh := a.command(argv, remote, depth)
	if read && !remote && !trustedSpelling(argv[0]) {
		a.add(sp.SettingUnknownCommands, "executable path is outside the trusted search directories", argv[0])
		read = false
	}
	if len(call.Assigns) == 0 && safe && len(argv) != 0 && !remote && depth == 0 &&
		baseName(argv[0], false) == "sudo" && a.segments == 1 {
		a.result.sudo = argv
	}
	return Stage{Argv: argv}, safe && read, ssh
}

// Bare names are resolved against TrustedPath at preflight. Restrict
// qualified candidates lexically here, then require the same SystemOwned
// realpath at preflight. Both checks preserve the command's other effects.
func trustedSpelling(arg string) bool {
	if filepath.Base(arg) == arg {
		return true
	}
	return filepath.IsAbs(arg) && filepath.Clean(arg) == arg &&
		slices.Contains(proc.TrustedPath(), filepath.Dir(arg))
}

func (a *analyzer) redirect(r *syntax.Redirect, remote bool) Redirect {
	w, literal := decodeWord(r.Word)
	n := ""
	if r.N != nil {
		n = r.N.Value
	}
	if literal && r.Hdoc == nil && w.pattern == "" && !w.tilde {
		switch {
		case r.Op == syntax.DplOut && n == "2" && w.text == "1":
			return StderrToStdout
		case r.Op == syntax.RdrOut && w.text == "/dev/null" && (n == "" || n == "1"):
			return StdoutNull
		case r.Op == syntax.RdrOut && w.text == "/dev/null" && n == "2":
			// Harmless descriptor plumbing outside the specified subset.
			return ""
		}
	}
	var values []string
	if literal {
		values, _ = a.expand(w, true, remote)
	}
	if len(values) == 0 {
		values = []string{""}
	}
	for _, value := range values {
		switch r.Op {
		case syntax.RdrIn, syntax.DplIn:
			a.pathEffect(sp.SettingReadCommands, "input redirection", value, remote)
		case syntax.AppOut, syntax.AppAll:
			a.pathEffect(sp.SettingFileAppend, "output append", value, remote)
			a.pathEffect(sp.SettingFileCreate, "output redirection may create a file", value, remote)
		case syntax.Hdoc, syntax.DashHdoc, syntax.WordHdoc:
			a.add(sp.SettingScriptExecution, "here-document or here-string", "")
		case syntax.RdrInOut:
			a.pathEffect(sp.SettingReadCommands, "input/output redirection", value, remote)
			a.pathEffect(sp.SettingFileOverwrite, "input/output redirection", value, remote)
			a.pathEffect(sp.SettingFileCreate, "input/output redirection may create a file", value, remote)
		default:
			// Includes >&file, the Bash shorthand for redirecting both streams.
			a.pathEffect(sp.SettingFileOverwrite, "output redirection may overwrite", value, remote)
			a.pathEffect(sp.SettingFileCreate, "output redirection may create a file", value, remote)
		}
	}
	return ""
}

func baseName(word string, remote bool) string {
	if remote {
		_, name, ok := strings.Cut(word, "/")
		for ok {
			word = name
			_, name, ok = strings.Cut(word, "/")
		}
		return word
	}
	return filepath.Base(word)
}

func (a *analyzer) expand(w decodedWord, allow bool, remote bool) ([]string, bool) {
	if w.tilde {
		if remote || !allow || a.opts.Home == "" || (w.text != "~" && !strings.HasPrefix(w.text, "~/")) {
			a.unknown("unresolved home expansion")
			return []string{w.text}, false
		}
		w.text = a.opts.Home + w.text[1:]
		if w.pattern != "" {
			w.pattern = quoteGlob(a.opts.Home) + w.pattern[1:]
		}
	}
	if w.pattern == "" {
		return []string{w.text}, true
	}
	if rawPath(cleanTarget(a.opts.Dir, w.text, remote)) {
		a.add(sp.SettingRawDeviceAccess, "unstable raw-device glob", w.text)
		a.result.Blocked = true
		return []string{w.text}, false
	}
	if remote || !allow || !filepath.IsAbs(a.opts.Dir) {
		a.unknown("glob expansion is unavailable for this operand")
		return []string{w.text}, false
	}
	matches, err := a.opts.Glob(a.opts.Dir, w.pattern)
	if err != nil || len(matches) > maxExpandedArgs {
		a.unknown("glob expansion failed or exceeded its limit")
		return []string{w.text}, false
	}
	if len(matches) == 0 {
		return []string{w.text}, true
	}
	matches = slices.Clone(matches)
	slices.Sort(matches)
	for i, match := range matches {
		if strings.HasPrefix(match, "-") {
			matches[i] = "./" + match
		}
		if !displayable(match) {
			a.block(fmt.Sprintf("glob result %q contains hidden bytes", match))
			return []string{w.text}, false
		}
	}
	return matches, true
}
