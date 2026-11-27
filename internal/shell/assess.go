// Package shell assesses and executes model-proposed shell commands.
// Assessment uses assess.go for the AST walk, effects.go and targets.go for
// policy effects, wrappers.go for nested commands, reads.go for the direct
// execution subset, and words.go for decoding and bounded expansion. The
// assessment can expand globs and inspect the directories they would read.
//
// childenv.go builds the hermetic child environment. ssh.go handles remote
// reads. run.go preflights and executes commands, paths.go verifies local
// paths, and output.go bounds and masks child output. Approved commands
// with identical POSIX and Bash parses run under /bin/sh. Bash-only syntax
// requires a system-owned Bash version 4 or newer.
package shell

import (
	"errors"
	"maps"
	"path/filepath"
	"reflect"
	"runtime"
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
const AnalyzerVersion = "shell-ast-v2"

// Options is the host snapshot used in assessment. Dir and Home should be
// absolute. Callers normally construct Protected once with protected.Host.
type Options struct {
	Dir, Home string
	Protected protected.Set
	// Glob returns matches in the spelling the command should receive (relative
	// to dir for relative patterns). Nil uses bounded filesystem globbing,
	// which refuses to read any protected directory. A caller-supplied Glob
	// is checked on its pattern's literal prefix and on every result.
	Glob func(dir, pattern string) ([]string, error)
	// GOOS is the platform the command will run on; empty means
	// runtime.GOOS.
	GOOS string
}

// cleaned returns o with Dir and Home in canonical spelling: every home,
// working-directory and protected-path rule compares lexically, so a
// trailing slash or "//" in $HOME must not weaken them.
func (o Options) cleaned() Options {
	if filepath.IsAbs(o.Dir) {
		o.Dir = filepath.Clean(o.Dir)
	}
	if filepath.IsAbs(o.Home) {
		o.Home = filepath.Clean(o.Home)
	}
	return o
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
	// localMutationFloor identifies a classified local mutation whose
	// policy still receives the non-direct-execution approval effect.
	localMutationFloor bool
	// pathUse records, per local path operand (as in paths), whether the
	// command reads it (pathRead) or only changes it (pathWrite).
	pathUse map[string]pathUse
}

type pathUse uint8

const (
	pathRead pathUse = 1 << iota
	pathWrite
)

// writeOnly reports a local path operand the command only writes,
// appends to or removes: its content never reaches the output.
func (a Assessment) writeOnly(operand string) bool { return a.pathUse[operand] == pathWrite }

// Executables returns the local commands the command would invoke, as
// spelled in their argv[0], including those reached through wrappers (env,
// nohup, exec, timeout, ...) and shells (sh -c). A command whose name is
// only known at run time is not listed; it adds an unknown-command effect
// instead.
func (a Assessment) Executables() []string { return slices.Clone(a.executables) }

// AssessShellCommand computes the effects of exact command bytes under policy.
// Even when a rule permits an effect, a command outside the read subset still
// needs explicit approval.
func AssessShellCommand(command string, policy sp.EffectivePolicy, opts Options) Assessment {
	a := analyzer{opts: opts.cleaned(), policy: policy, seen: make(map[sp.Effect]bool)}
	a.result.Host = "localhost"
	if a.opts.GOOS == "" {
		a.opts.GOOS = runtime.GOOS
	}
	limit := policy.Int(sp.SettingMaxCommandBytes)
	switch {
	case (opts.Home != "" && !filepath.IsAbs(opts.Home)) || (opts.Dir != "" && !filepath.IsAbs(opts.Dir)):
		a.block("the home and working directories must be absolute")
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

// maxDepth bounds nested shells, wrappers and launchers; maxWork bounds the
// commands classified for one assessment, which over-approximation (both
// parse readings, watch's two readings, xargs items) can multiply.
const (
	maxDepth = 6
	maxWork  = 4096
)

type analyzer struct {
	opts     Options
	policy   sp.EffectivePolicy
	result   Assessment
	seen     map[sp.Effect]bool
	segments int
	expanded int
	work     int
	// stdin is what the command being classified reads on standard input.
	stdin stdinInfo
	// writing marks the path pathEffect is inspecting as one the command
	// changes (see Assessment.pathUse).
	writing bool
	// vars are prefix and env assignments visible to the command being
	// classified and the code it runs.
	vars               map[string]string
	stableTopLevelCall bool
}

// stdinInfo describes a command's standard input: literal texts known
// statically (a here-document, a here-string, the arguments of an echo or
// printf piped into it) and whether other, unknown data may arrive. The
// zero value is inherited input, which is unknown.
type stdinInfo struct {
	texts  []string
	opaque bool
}

func (in stdinInfo) unknown() bool { return in.opaque || len(in.texts) == 0 }

func (a *analyzer) add(setting, detail, target string) {
	e := sp.Effect{Setting: setting, Detail: secrets.Mask(shown(detail)), Target: secrets.Mask(shown(target))}
	if !a.seen[e] {
		a.seen[e] = true
		a.result.Effects = append(a.result.Effects, e)
	}
}

// shown renders dynMark for effect cards and reasons.
func shown(s string) string { return strings.ReplaceAll(s, dynMark, "*") }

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

const nonDirectEffect = "runs unconfined (not a sandboxed read)"

func (a *analyzer) source(command string, remote bool, depth int) *Plan {
	if depth > maxDepth || !displayable(command) {
		a.unknown("unclassifiable nested command")
		return nil
	}
	bash, bashErr := parse(command, syntax.LangBash)
	posix, posixErr := parse(command, syntax.LangPOSIX)
	// files are the readings whose effects count. Where Bash and POSIX
	// disagree, the shell that runs the text decides which applies, so both
	// are classified (a nested sh reads ((cat - x)) as two subshells, Bash
	// as arithmetic).
	var files []*syntax.File
	portable := false
	switch {
	case bashErr != nil && posixErr != nil:
		if depth == 0 {
			a.block("command could not be parsed")
		} else {
			a.unknown("nested command could not be parsed")
		}
		return nil
	case bashErr != nil:
		// Never run directly, but a POSIX sh would run it, so its effects
		// still count.
		if depth == 0 {
			a.block("command parses only as POSIX shell")
		} else {
			a.unknown("nested command parses only as POSIX shell")
		}
		files = []*syntax.File{posix}
	case posixErr != nil:
		if depth == 0 {
			a.result.bashOnly = true
		}
		a.unknown("command uses non-POSIX syntax")
		files = []*syntax.File{bash}
	case !reflect.DeepEqual(bash, posix):
		if depth == 0 {
			a.block("Bash and POSIX parse the command differently")
		} else {
			a.unknown("nested command differs between Bash and POSIX")
		}
		files = []*syntax.File{bash, posix}
	default:
		portable = true
		files = []*syntax.File{bash}
	}

	// Walk compound syntax for effects even when it is unsuitable for direct
	// execution. The separate subset visitor below admits only known nodes.
	before := a.segments
	calls := make(map[*syntax.CallExpr]Stage)
	redirs := make(map[*syntax.Redirect]Redirect)
	sshStages := make(map[*syntax.CallExpr]bool)
	for i, file := range files {
		if !a.walk(file, remote, depth, i == 0, calls, redirs, sshStages) {
			return nil
		}
	}
	if a.segments == before {
		a.unknown("no simple command")
	}
	if bashErr != nil {
		return nil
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
		a.result.localMutationFloor = depth == 0 && portable && plainRedirectedCall(bash.Stmts[0]) &&
			a.segments == before+1 && a.stableTopLevelCall && slices.ContainsFunc(a.result.Effects, func(effect sp.Effect) bool {
			return filesystemChange(effect.Setting)
		})
		a.unknown(nonDirectEffect)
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

// walk classifies every simple command, redirection and assignment of one
// reading. primary is false for the second reading of a parse differential,
// which neither counts segments again nor contributes plan stages. It
// reports false when the segment limit stopped the walk.
func (a *analyzer) walk(file *syntax.File, remote bool, depth int, primary bool,
	calls map[*syntax.CallExpr]Stage, redirs map[*syntax.Redirect]Redirect, sshStages map[*syntax.CallExpr]bool) bool {
	inputs := a.stdinMap(file)
	ok := true
	syntax.Walk(file, func(n syntax.Node) bool {
		switch n := n.(type) {
		case *syntax.CallExpr:
			if primary {
				a.segments++
				if a.segments > a.policy.Int(sp.SettingMaxSegments) {
					a.block("command exceeds the policy segment limit")
					ok = false
					return false
				}
			}
			stage, safe, ssh := a.call(n, remote, depth, inputs[n])
			if safe && primary {
				calls[n] = stage
				sshStages[n] = ssh
			}
		case *syntax.Redirect:
			r := a.redirect(n, remote)
			if primary {
				redirs[n] = r
			}
		case *syntax.Assign:
			a.assignment(n, remote)
		}
		return true
	})
	return ok
}

// stdinMap records the standard input of every simple command in file:
// redirected input, here-documents and here-strings, and the output of the
// left side of a pipe. Compound commands pass their input to every command
// inside them.
func (a *analyzer) stdinMap(file *syntax.File) map[*syntax.CallExpr]stdinInfo {
	m := make(map[*syntax.CallExpr]stdinInfo)
	mark := func(node syntax.Node, in stdinInfo) {
		if node == nil || reflect.ValueOf(node).IsNil() {
			return
		}
		syntax.Walk(node, func(n syntax.Node) bool {
			if c, ok := n.(*syntax.CallExpr); ok {
				cur := m[c]
				cur.texts = append(cur.texts, in.texts...)
				cur.opaque = cur.opaque || in.opaque
				m[c] = cur
			}
			return true
		})
	}
	syntax.Walk(file, func(n syntax.Node) bool {
		switch n := n.(type) {
		case *syntax.Stmt:
			if in, ok := a.redirectedInput(n.Redirs); ok {
				mark(n.Cmd, in)
			}
		case *syntax.BinaryCmd:
			if n.Op == syntax.Pipe || n.Op == syntax.PipeAll {
				mark(n.Y, a.pipeOutput(n.X))
			}
		}
		return true
	})
	return m
}

func (a *analyzer) redirectedInput(redirs []*syntax.Redirect) (stdinInfo, bool) {
	var in stdinInfo
	found := false
	for _, r := range redirs {
		if r.N != nil && r.N.Value != "0" {
			continue
		}
		switch r.Op {
		case syntax.RdrIn, syntax.DplIn, syntax.RdrInOut:
			in.opaque, found = true, true
		case syntax.Hdoc, syntax.DashHdoc:
			found = true
			if r.Hdoc == nil {
				continue
			}
			text, dynamic := a.heredocText(r.Hdoc)
			in.texts = append(in.texts, text)
			in.opaque = in.opaque || dynamic
		case syntax.WordHdoc:
			found = true
			w := a.decodeWord(r.Word)
			in.texts = append(in.texts, w.text+"\n")
			in.opaque = in.opaque || w.dynamic
		}
	}
	return in, found
}

// pipeOutput is what the left side of a pipe writes: the arguments of a
// plain echo or printf (each one, all of them joined, and for printf the
// arguments after the format joined), or unknown data.
func (a *analyzer) pipeOutput(stmt *syntax.Stmt) stdinInfo {
	call, ok := stmt.Cmd.(*syntax.CallExpr)
	if !ok || len(call.Args) == 0 {
		return stdinInfo{opaque: true}
	}
	name := a.decodeWord(call.Args[0])
	if base := baseName(name.text, false); name.dynamic || (base != "echo" && base != "printf") {
		return stdinInfo{opaque: true}
	}
	var in stdinInfo
	var args []string
	for _, w := range call.Args[1:] {
		d := a.decodeWord(w)
		in.opaque = in.opaque || d.dynamic || d.pattern != ""
		args = append(args, a.tildeText(d))
	}
	in.texts = append(slices.Clone(args), strings.Join(args, " "))
	if baseName(name.text, false) == "printf" && len(args) > 1 {
		in.texts = append(in.texts, strings.Join(args[1:], " "))
	}
	return in
}

// tildeText is the inspection text of a decoded word with a leading ~ or ~/
// replaced by the operator's home.
func (a *analyzer) tildeText(d decodedWord) string {
	if d.tilde && a.opts.Home != "" && (d.text == "~" || strings.HasPrefix(d.text, "~/")) {
		return a.opts.Home + d.text[1:]
	}
	return d.text
}

// assignment inspects an assignment's value (with Bash's tilde expansion)
// as a possible path: X=/dev/disk0 sh -c 'dd of="$X"' writes the device.
func (a *analyzer) assignment(as *syntax.Assign, remote bool) {
	var words []*syntax.Word
	if as.Value != nil {
		words = append(words, as.Value)
	}
	if as.Array != nil {
		for _, e := range as.Array.Elems {
			if e.Value != nil {
				words = append(words, e.Value)
			}
		}
	}
	for _, w := range words {
		a.inspectArg(a.tildeText(a.decodeWord(w)), remote)
	}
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

// plainRedirectedCall is a plain call whose redirections only read a file
// or send its output to one (<, >, >>, &>, &>> on stdin, stdout or
// stderr): the classifier turned each into a file effect, so a classified
// command with them (echo A >> notes) is still a classified local mutation.
func plainRedirectedCall(stmt *syntax.Stmt) bool {
	if _, ok := stmt.Cmd.(*syntax.CallExpr); !ok || hasStatementControl(stmt) {
		return false
	}
	for _, r := range stmt.Redirs {
		switch r.Op {
		case syntax.RdrOut, syntax.AppOut, syntax.RdrIn, syntax.RdrAll, syntax.AppAll:
		default:
			return false
		}
		if r.N != nil && r.N.Value != "0" && r.N.Value != "1" && r.N.Value != "2" {
			return false
		}
	}
	return true
}

func (a *analyzer) call(call *syntax.CallExpr, remote bool, depth int, in stdinInfo) (Stage, bool, bool) {
	// Prefix assignments are visible to the command and to code it runs.
	savedVars, savedIn := a.vars, a.stdin
	defer func() { a.vars, a.stdin = savedVars, savedIn }()
	a.stdin = in
	if len(call.Assigns) != 0 {
		a.vars = maps.Clone(a.vars)
		if a.vars == nil {
			a.vars = make(map[string]string)
		}
		for _, as := range call.Assigns {
			if as.Name != nil && as.Value != nil {
				a.vars[as.Name.Value] = a.tildeText(a.decodeWord(as.Value))
			}
		}
	}
	if len(call.Args) == 0 {
		return Stage{}, false, false
	}
	var argv []string
	var expanded []bool
	safe := len(call.Assigns) == 0
	for i, w := range call.Args {
		// Bash expands braces, a POSIX sh does not: classify both readings.
		words := []*syntax.Word{w}
		if alts, braced := braceWords(w); braced {
			safe = false
			if alts == nil {
				a.unknown("brace expansion exceeds its limit")
			}
			words = append(words, alts...)
		}
		for _, word := range words {
			d := a.decodeWord(word)
			safe = safe && !d.dynamic
			values, ok := a.expand(d, i > 0, remote)
			safe = safe && ok
			for _, v := range values {
				argv = append(argv, v)
				expanded = append(expanded, d.tilde || d.pattern != "")
			}
			a.expanded += len(values)
			if a.expanded > maxExpandedArgs {
				a.block("command expansion exceeds the argument limit")
				return Stage{}, false, false
			}
		}
	}
	if len(argv) > 0 && secrets.PolicyTrigger(strings.Join(argv, " ")) {
		a.add(sp.SettingCredentialAccess, "literal credential in decoded arguments", "")
	}
	read, ssh := a.command(argv, expanded, remote, depth)
	if depth == 0 && len(argv) != 0 {
		a.stableTopLevelCall = safe && trustedSpelling(argv[0])
	}
	if read && !remote && !trustedSpelling(argv[0]) {
		a.add(sp.SettingUnknownCommands, "executable path is outside the root-owned system directories", argv[0])
		read = false
	}
	if len(call.Assigns) == 0 && safe && len(argv) != 0 && !remote && depth == 0 &&
		baseName(argv[0], false) == "sudo" && a.segments == 1 {
		a.result.sudo = argv
	}
	return Stage{Argv: argv}, safe && read, ssh
}

// pathLike reports whether an unclassified word looks like a path.
func pathLike(s string) bool {
	return strings.ContainsAny(s, `/\`) || strings.HasPrefix(s, "~") || strings.HasPrefix(s, ".")
}

// Bare names are resolved against TrustedPath at preflight. A qualified
// spelling qualifies from the pure seam only in a root-owned system
// directory; /usr/local and the Homebrew prefixes are usually writable by the
// operator, so commands there keep their effects but always need the
// preflight's SystemOwned check, which this seam cannot make.
func trustedSpelling(arg string) bool {
	if filepath.Base(arg) == arg {
		return true
	}
	dir := filepath.Dir(arg)
	return filepath.IsAbs(arg) && filepath.Clean(arg) == arg &&
		slices.Contains(proc.TrustedPath(), dir) && !userWritablePrefix(dir)
}

func userWritablePrefix(dir string) bool {
	s := filepath.ToSlash(dir)
	return under(s, "/usr/local") || under(s, "/opt")
}

func (a *analyzer) redirect(r *syntax.Redirect, remote bool) Redirect {
	switch r.Op {
	case syntax.Hdoc, syntax.DashHdoc, syntax.WordHdoc:
		// The body is data; a shell reading it is classified by its stdin.
		a.add(sp.SettingScriptExecution, "here-document or here-string", "")
		return ""
	}
	w := a.decodeWord(r.Word)
	n := ""
	if r.N != nil {
		n = r.N.Value
	}
	if !w.dynamic && w.pattern == "" && !w.tilde {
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
	values, _ := a.expand(w, true, remote)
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
	if w.dynamic {
		return []string{w.text}, false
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
	matches, err := a.glob(w.pattern)
	if errors.Is(err, errProtectedGlob) {
		// The pattern, never a match, names what was refused.
		a.add(sp.SettingCredentialAccess, "glob expansion would enumerate a protected directory", cleanTarget(a.opts.Dir, w.text, false))
		return []string{w.text}, false
	}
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
			a.block("glob result contains hidden bytes")
			return []string{w.text}, false
		}
	}
	return matches, true
}

// glob expands pattern in the working directory without ever opening or
// statting a protected or credential-bearing directory or name (also through
// a symlink, for the default walker). Protected names therefore never reach
// argv, effect targets or reasons.
func (a *analyzer) glob(pattern string) ([]string, error) {
	if a.opts.Glob == nil {
		return globChecked(a.opts.Dir, pattern, func(name string) bool { return a.globDenied(name, true) })
	}
	if prefix := literalGlobPrefix(pattern); prefix != "" && a.globDenied(absoluteGlobPath(a.opts.Dir, prefix), false) {
		return nil, errProtectedGlob
	}
	matches, err := a.opts.Glob(a.opts.Dir, pattern)
	if err != nil {
		return nil, err
	}
	for _, m := range matches {
		if a.globDenied(cleanTarget(a.opts.Dir, m, false), false) {
			return nil, errProtectedGlob
		}
	}
	return matches, nil
}

func (a *analyzer) globDenied(name string, resolve bool) bool {
	protect := a.policy.Bool(sp.SettingProtectCritical)
	if deniedPath(filepath.Clean(name), a.opts, protect) {
		return true
	}
	if !resolve {
		return false
	}
	real, err := filepath.EvalSymlinks(name)
	return err == nil && deniedPath(real, a.opts, protect)
}
