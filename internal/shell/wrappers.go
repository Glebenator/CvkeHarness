package shell

import (
	"maps"
	"slices"
	"strconv"
	"strings"

	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

// Wrappers and launchers run another command. Each is classified with its
// own option grammar (combined short clusters, attached and separate values,
// long options) so the wrapped command is found where the program finds it,
// and the wrapped command's effects are added to the wrapper's own. A
// wrapper is therefore never assessed with weaker effects than its target.
//
// Opaque input rule: where the code or arguments a wrapper runs are not
// statically known (a shell reading unknown stdin or a script file, sh -c
// "$X", eval of dynamic text, env -S "$X", an interactive shell), the
// classifier assumes every effect an operator could approve (opaqueCode).
// The hard-stop kinds, raw devices and credential access, are only emitted
// on evidence, so an opaque script stays approvable. Statically unknown
// arguments (xargs reading names from stdin, find's {}) become a dynamic
// operand of the target command, which then contributes its own effect kinds
// on an unknown target, and a static prefix still decides: xargs -I{} dd
// of=/dev/{} is a raw-device write.

type optKind byte

const (
	optFlag optKind = iota
	optValue
	optOptional // value only when attached
)

// optGrammar describes a program's options. Short options in value take a
// value (rest of the cluster, else the next word); those in optional take
// one only when attached. Unknown short options and long options are flags.
type optGrammar struct {
	value, optional string
	long            map[string]optKind
}

type option struct{ name, value string }

// scanOptions consumes leading options. It returns them, the index of the
// first operand and whether "--" ended the options. A lone "-" is an
// operand.
func scanOptions(g optGrammar, args []string) ([]option, int, bool) {
	var opts []option
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--":
			return opts, i + 1, true
		case arg == "-" || !strings.HasPrefix(arg, "-"):
			return opts, i, false
		case strings.HasPrefix(arg, "--"):
			name, value, attached := strings.Cut(arg[2:], "=")
			if g.long[name] == optValue && !attached && i+1 < len(args) {
				i++
				value = args[i]
			}
			opts = append(opts, option{"--" + name, value})
		default:
			for j := 1; j < len(arg); j++ {
				c := arg[j]
				switch {
				case strings.IndexByte(g.value, c) >= 0:
					value := arg[j+1:]
					if value == "" && i+1 < len(args) {
						i++
						value = args[i]
					}
					opts = append(opts, option{string(c), value})
					j = len(arg)
				case strings.IndexByte(g.optional, c) >= 0:
					opts = append(opts, option{string(c), arg[j+1:]})
					j = len(arg)
				default:
					opts = append(opts, option{name: string(c)})
				}
			}
		}
	}
	return opts, len(args), false
}

// scanPermuted is scanOptions with GNU getopt permutation: options may
// follow operands until "--".
func scanPermuted(g optGrammar, args []string) ([]option, []string) {
	var opts []option
	var operands []string
	for len(args) > 0 {
		o, n, dashes := scanOptions(g, args)
		opts = append(opts, o...)
		args = args[n:]
		if dashes {
			operands = append(operands, args...)
			break
		}
		if len(args) > 0 {
			operands = append(operands, args[0])
			args = args[1:]
		}
	}
	return opts, operands
}

func hasOption(opts []option, names ...string) bool {
	return slices.ContainsFunc(opts, func(o option) bool { return slices.Contains(names, o.name) })
}

func optionValue(opts []option, names ...string) string {
	v := ""
	for _, o := range opts {
		if slices.Contains(names, o.name) {
			v = o.value
		}
	}
	return v
}

var wrapperGrammars = map[string]optGrammar{
	"env": {value: "uCSPa", long: map[string]optKind{"unset": optValue, "chdir": optValue, "split-string": optValue,
		"argv0": optValue, "block-signal": optOptional, "default-signal": optOptional, "ignore-signal": optOptional}},
	"nice":       {value: "n", long: map[string]optKind{"adjustment": optValue}},
	"nohup":      {},
	"timeout":    {value: "ks", long: map[string]optKind{"kill-after": optValue, "signal": optValue}},
	"stdbuf":     {value: "ioe", long: map[string]optKind{"input": optValue, "output": optValue, "error": optValue}},
	"setsid":     {},
	"chroot":     {long: map[string]optKind{"userspec": optValue, "groups": optValue}},
	"caffeinate": {value: "tw"},
	"ionice":     {value: "cnpPu", long: map[string]optKind{"class": optValue, "classdata": optValue, "pid": optValue, "pgid": optValue, "uid": optValue}},
	"chrt":       {value: "TPD", long: map[string]optKind{"sched-runtime": optValue, "sched-period": optValue, "sched-deadline": optValue}},
	"taskset":    {},
	"flock":      {value: "wE", long: map[string]optKind{"timeout": optValue, "wait": optValue, "conflict-exit-code": optValue}},
	"watch": {value: "nq", optional: "d", long: map[string]optKind{"interval": optValue, "differences": optOptional,
		"equexit": optValue, "shotsdir": optValue}},
	"time":    {value: "of", long: map[string]optKind{"output": optValue, "format": optValue}},
	"command": {},
	"exec":    {value: "a"},
	"builtin": {},
	"xargs": {value: "adEIJLnPRSs", optional: "eil", long: map[string]optKind{"arg-file": optValue, "delimiter": optValue,
		"eof": optOptional, "replace": optOptional, "max-lines": optOptional, "max-args": optValue, "max-procs": optValue,
		"max-chars": optValue, "process-slot-var": optValue}},
}

// nested classifies a wrapped command one level deeper.
func (a *analyzer) nested(argv []string, remote bool, depth int) {
	if len(argv) != 0 {
		a.command(argv, nil, remote, depth+1)
	}
}

// wrapperEffects classifies a known non-privileged wrapper and reports
// whether key was one.
func (a *analyzer) wrapperEffects(key string, args []string, remote bool, depth int) bool {
	switch key {
	case "arch", "xcrun":
		// Multi-letter options: arch -arch NAME -e K=V prog; xcrun --sdk X tool.
		a.unknown(key + " wraps a command")
		values := map[string]bool{"-arch": true, "-d": true, "-e": true, "--sdk": true, "-sdk": true, "--toolchain": true, "-toolchain": true}
		i := 0
		for i < len(args) && strings.HasPrefix(args[i], "-") {
			if values[args[i]] {
				i++
			}
			i++
		}
		if i < len(args) {
			a.nested(args[i:], remote, depth)
		}
		return true
	case "busybox", "toybox":
		a.unknown(key + " wraps a command")
		if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
			a.nested(args, remote, depth)
		}
		return true
	}
	g, ok := wrapperGrammars[key]
	if !ok {
		return false
	}
	a.unknown(key + " wraps a command")
	if key == "nice" && len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' &&
		strings.Trim(strings.TrimLeft(args[0], "-+"), "0123456789") == "" {
		args = args[1:] // nice -10 cmd
	}
	opts, i, _ := scanOptions(g, args)
	rest := args[i:]
	switch key {
	case "env":
		a.envEffects(opts, rest, remote, depth)
	case "xargs":
		a.xargsEffects(opts, rest, remote, depth)
	case "timeout":
		if len(rest) > 0 {
			a.nested(rest[1:], remote, depth)
		}
	case "chrt":
		if hasOption(opts, "p", "--pid") {
			return true
		}
		if len(rest) > 0 {
			if _, err := strconv.Atoi(rest[0]); err == nil {
				rest = rest[1:]
			}
		}
		a.nested(rest, remote, depth)
	case "taskset":
		if !hasOption(opts, "p", "--pid") && len(rest) > 0 {
			a.nested(rest[1:], remote, depth)
		}
	case "ionice":
		if !hasOption(opts, "p", "P", "u", "--pid", "--pgid", "--uid") {
			a.nested(rest, remote, depth)
		}
	case "flock":
		if len(rest) < 2 {
			return true
		}
		a.pathEffect(sp.SettingFileCreate, "flock creates its lock file", rest[0], remote)
		if rest[1] == "-c" || rest[1] == "--command" {
			if len(rest) > 2 {
				a.sourceDynamic(rest[2], remote, depth)
			}
			return true
		}
		a.nested(rest[1:], remote, depth)
	case "watch":
		// watch joins its arguments for sh -c unless -x; classify both.
		if len(rest) > 0 {
			a.sourceDynamic(strings.Join(rest, " "), remote, depth)
			a.nested(rest, remote, depth)
		}
	case "time":
		for _, o := range opts {
			if o.name == "o" || o.name == "--output" {
				if hasOption(opts, "a", "--append") {
					a.pathEffect(sp.SettingFileAppend, "time appends its report", o.value, remote)
					a.pathEffect(sp.SettingFileCreate, "time may create its report", o.value, remote)
				} else {
					a.writeEffect("time writes its report", o.value, remote)
				}
			}
		}
		a.nested(rest, remote, depth)
	case "chroot":
		if len(rest) == 0 {
			return true
		}
		a.inspectPath(rest[0], remote)
		if len(rest) == 1 {
			a.opaqueCode("chroot starts an interactive shell")
		}
		a.nested(rest[1:], remote, depth)
	case "command":
		if !hasOption(opts, "v", "V") {
			a.nested(rest, remote, depth)
		}
	default: // nice nohup stdbuf setsid caffeinate exec builtin
		a.nested(rest, remote, depth)
	}
	return true
}

// envEffects: env [-iv0] [-u NAME] [-C DIR] [-S STRING] [NAME=VALUE...] cmd.
func (a *analyzer) envEffects(opts []option, rest []string, remote bool, depth int) {
	dir := ""
	for _, o := range opts {
		switch o.name {
		case "S", "--split-string":
			// The string is split into words that stand where it stood,
			// and may itself hold options and assignments.
			if strings.Contains(o.value, dynMark) {
				a.opaqueCode("env -S splits a string only known at run time")
			}
			if depth < maxDepth {
				a.wrapperEffects("env", append(splitEnvString(o.value), rest...), remote, depth+1)
			}
			return
		case "C", "--chdir":
			dir = o.value
		case "P":
			a.inspectPath(o.value, remote)
		}
	}
	rest = a.assignments(rest, remote)
	a.withDir(dir, remote, func() { a.nested(rest, remote, depth) })
}

// assignments consumes leading NAME=VALUE words (env, sudo), inspects each
// value and makes it visible to the wrapped command. The caller's scope is
// restored by the enclosing call.
func (a *analyzer) assignments(rest []string, remote bool) []string {
	for len(rest) > 0 {
		name, value, ok := strings.Cut(rest[0], "=")
		if !ok || name == "" || strings.HasPrefix(name, "-") {
			break
		}
		if strings.HasPrefix(value, "~/") && a.opts.Home != "" {
			// Bash expands ~ in assignment-like arguments.
			value = a.opts.Home + value[1:]
		}
		a.inspectPath(value, remote)
		a.vars = maps.Clone(a.vars)
		if a.vars == nil {
			a.vars = make(map[string]string)
		}
		a.vars[name] = value
		rest = rest[1:]
	}
	return rest
}

// splitEnvString splits an env -S string: whitespace separates words,
// single quotes are literal, double quotes and backslashes escape, and
// ${VAR} or $VAR expand at run time.
func splitEnvString(s string) []string {
	var words []string
	var b strings.Builder
	inWord, single, double := false, false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case single:
			if c == '\'' {
				single = false
			} else {
				b.WriteByte(c)
			}
		case c == '\\' && i+1 < len(s):
			i++
			inWord = true
			switch s[i] {
			case '_':
				b.WriteByte(' ')
			case 't':
				b.WriteByte('\t')
			case 'n':
				b.WriteByte('\n')
			default:
				b.WriteByte(s[i])
			}
		case c == '"':
			double, inWord = !double, true
		case c == '\'' && !double:
			single, inWord = true, true
		case c == '$':
			inWord = true
			b.WriteString(dynMark)
			if i+1 < len(s) && s[i+1] == '{' {
				if end := strings.IndexByte(s[i:], '}'); end > 0 {
					i += end
				}
			} else {
				for i+1 < len(s) && (s[i+1] == '_' || s[i+1] >= 'a' && s[i+1] <= 'z' || s[i+1] >= 'A' && s[i+1] <= 'Z' || s[i+1] >= '0' && s[i+1] <= '9') {
					i++
				}
			}
		case !double && (c == ' ' || c == '\t' || c == '\n'):
			if inWord {
				words = append(words, b.String())
				b.Reset()
				inWord = false
			}
		default:
			inWord = true
			b.WriteByte(c)
		}
	}
	if inWord {
		words = append(words, b.String())
	}
	return words
}

// withDir classifies f as if the working directory were dir (env -C,
// sudo -D, run0 -D).
func (a *analyzer) withDir(dir string, remote bool, f func()) {
	if dir == "" || remote {
		f()
		return
	}
	if strings.Contains(dir, dynMark) {
		a.unknown("working directory is only known at run time")
		f()
		return
	}
	if strings.HasPrefix(dir, "~/") && a.opts.Home != "" {
		dir = a.opts.Home + dir[1:]
	}
	a.pathEffect(sp.SettingReadCommands, "working directory of the wrapped command", dir, remote)
	saved := a.opts.Dir
	a.opts.Dir = cleanTarget(saved, dir, false)
	defer func() { a.opts.Dir = saved }()
	f()
}

// xargsEffects: the target command receives arguments read from stdin (or
// -a FILE), appended or substituted for the -I/-J/-i replacement string.
func (a *analyzer) xargsEffects(opts []option, rest []string, remote bool, depth int) {
	a.add(sp.SettingScriptExecution, "xargs launches a nested command", "")
	replace := ""
	unknown := a.stdin.unknown()
	for _, o := range opts {
		switch o.name {
		case "I", "J":
			replace = o.value
		case "i", "--replace":
			replace = o.value
			if replace == "" {
				replace = "{}"
			}
		case "a", "--arg-file":
			a.pathEffect(sp.SettingReadCommands, "xargs argument file", o.value, remote)
			unknown = true
		}
	}
	inner := rest
	if len(inner) == 0 {
		inner = []string{"echo"}
	}
	var items []string
	if !hasOption(opts, "a", "--arg-file") {
		for _, text := range a.stdin.texts {
			for _, f := range strings.Fields(text) {
				if !slices.Contains(items, f) && len(items) < 32 {
					items = append(items, f)
				}
			}
		}
	}
	if unknown {
		items = append(items, dynMark)
	}
	// The target's own stdin is not xargs's input (GNU xargs gives it
	// /dev/null), so a nested xargs cannot multiply these items again.
	saved := a.stdin
	a.stdin = stdinInfo{}
	defer func() { a.stdin = saved }()
	if replace == "" {
		a.nested(append(slices.Clone(inner), items...), remote, depth)
		return
	}
	for _, item := range items {
		argv := make([]string, len(inner))
		for i, arg := range inner {
			argv[i] = strings.ReplaceAll(arg, replace, item)
		}
		a.nested(argv, remote, depth)
	}
}

// opaqueCode records what statically unknown code may do: every effect an
// operator could approve. The hard-stop kinds are left to evidence.
func (a *analyzer) opaqueCode(detail string) {
	for _, setting := range []string{
		sp.SettingScriptExecution, sp.SettingUnknownCommands, sp.SettingFileCreate, sp.SettingFileOverwrite,
		sp.SettingFileAppend, sp.SettingFileDelete, sp.SettingPrivilegeEscalation, sp.SettingServiceChanges,
		sp.SettingPackageChanges, sp.SettingNetworkAccess, sp.SettingRemoteMutation, sp.SettingCloudChanges,
		sp.SettingContainerChanges, sp.SettingDatabaseDestructive, sp.SettingScheduledChanges,
	} {
		a.add(setting, detail, "")
	}
}

// sourceDynamic classifies text as nested shell code. Dynamic parts make it
// opaque; they are classified as "*" so static prefixes still decide.
func (a *analyzer) sourceDynamic(text string, remote bool, depth int) {
	if strings.Contains(text, dynMark) {
		a.opaqueCode("shell code is only known at run time")
		text = shown(text)
		if strings.Trim(text, "* \t\n") == "" {
			return
		}
	}
	a.source(text, remote, depth+1)
}

// shellEffects classifies sh, bash and the other shells: -c in any cluster
// position, a script operand, or commands read from stdin.
func (a *analyzer) shellEffects(args []string, remote bool, depth int) {
	a.add(sp.SettingScriptExecution, "shell interpreter", "")
	hasC, fromStdin := false, false
	i := 0
scan:
	for ; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--" || arg == "-":
			i++
			break scan
		case strings.HasPrefix(arg, "--"):
			name, value, attached := strings.Cut(arg[2:], "=")
			switch name {
			case "command": // fish
				if !attached && i+1 < len(args) {
					i++
					value = args[i]
				}
				a.sourceDynamic(value, remote, depth)
				return
			case "rcfile", "init-file", "init-command":
				if !attached && i+1 < len(args) {
					i++
					value = args[i]
				}
				a.pathEffect(sp.SettingReadCommands, "shell startup file", value, remote)
				a.opaqueCode("the shell runs a startup file")
			}
		case len(arg) > 1 && (arg[0] == '-' || arg[0] == '+'):
			for _, c := range arg[1:] {
				switch c {
				case 'c':
					hasC = true
				case 's':
					fromStdin = true
				case 'o', 'O':
					i++ // the option name is the next word
				}
			}
		default:
			break scan
		}
	}
	operands := args[min(i, len(args)):]
	switch {
	case hasC && len(operands) == 0:
		a.opaqueCode("shell -c without a command string")
	case hasC:
		a.sourceDynamic(operands[0], remote, depth)
	case len(operands) > 0 && !fromStdin:
		a.pathEffect(sp.SettingReadCommands, "shell script", operands[0], remote)
		a.opaqueCode("the shell runs a script file")
	default:
		var seen []string
		for _, text := range a.stdin.texts {
			if !slices.Contains(seen, text) {
				seen = append(seen, text)
				a.sourceDynamic(text, remote, depth)
			}
		}
		if a.stdin.unknown() {
			a.opaqueCode("the shell reads commands from standard input")
		}
	}
}

var (
	sudoGrammar = optGrammar{value: "aCcDgpRrTtUu", optional: "h", long: map[string]optKind{
		"auth-type": optValue, "close-from": optValue, "chdir": optValue, "group": optValue, "host": optValue,
		"prompt": optValue, "chroot": optValue, "role": optValue, "type": optValue, "command-timeout": optValue,
		"other-user": optValue, "user": optValue, "login-class": optValue, "preserve-env": optOptional}}
	doasGrammar = optGrammar{value: "Cu"}
	suGrammar   = optGrammar{value: "cgGsuw", long: map[string]optKind{"command": optValue, "session-command": optValue,
		"group": optValue, "supp-group": optValue, "shell": optValue, "user": optValue, "whitelist-environment": optValue}}
	pkexecGrammar = optGrammar{long: map[string]optKind{"user": optValue}}
	run0Grammar   = optGrammar{value: "ugD", long: map[string]optKind{"user": optValue, "group": optValue, "chdir": optValue,
		"setenv": optValue, "nice": optValue, "property": optValue, "description": optValue, "slice": optValue,
		"unit": optValue, "machine": optValue, "background": optValue}}
)

// launcherEffects classifies the command a privilege launcher runs.
func (a *analyzer) launcherEffects(key string, args []string, remote bool, depth int) {
	switch key {
	case "sudo", "sudoedit":
		opts, i, _ := scanOptions(sudoGrammar, args)
		rest := a.assignments(args[i:], remote)
		if key == "sudoedit" || hasOption(opts, "e", "--edit") {
			for _, f := range rest {
				a.writeEffect("sudoedit edits a file as another user", f, remote)
			}
			return
		}
		if len(rest) == 0 {
			if hasOption(opts, "s", "--shell", "i", "--login") {
				a.opaqueCode("sudo starts an interactive shell")
			}
			return
		}
		a.withDir(optionValue(opts, "D", "--chdir"), remote, func() { a.nested(rest, remote, depth) })
	case "doas":
		opts, i, _ := scanOptions(doasGrammar, args)
		if i == len(args) {
			if hasOption(opts, "s") {
				a.opaqueCode("doas starts a shell")
			}
			return
		}
		a.nested(args[i:], remote, depth)
	case "su", "runuser":
		a.suEffects(key, args, remote, depth)
	case "pkexec":
		_, i, _ := scanOptions(pkexecGrammar, args)
		if i == len(args) {
			a.opaqueCode("pkexec starts a shell")
			return
		}
		a.nested(args[i:], remote, depth)
	case "run0":
		opts, i, _ := scanOptions(run0Grammar, args)
		if i == len(args) {
			a.opaqueCode("run0 starts a shell")
			return
		}
		a.withDir(optionValue(opts, "D", "--chdir"), remote, func() { a.nested(args[i:], remote, depth) })
	case "runas":
		if len(args) > 0 {
			a.sourceDynamic(args[len(args)-1], remote, depth)
		}
	case "sg":
		// sg [-] group [-c] command
		rest := args
		if len(rest) > 0 && rest[0] == "-" {
			rest = rest[1:]
		}
		if len(rest) > 0 {
			rest = rest[1:]
		}
		if len(rest) > 0 && rest[0] == "-c" {
			rest = rest[1:]
		}
		if len(rest) == 0 {
			a.opaqueCode("sg starts a shell")
			return
		}
		a.sourceDynamic(strings.Join(rest, " "), remote, depth)
	case "newgrp":
		a.opaqueCode("newgrp starts a shell")
	case "ksu":
		for i, arg := range args {
			switch arg {
			case "-e":
				a.nested(args[i+1:], remote, depth)
				return
			case "-a":
				a.shellEffects(args[i+1:], remote, depth)
				return
			}
		}
		a.opaqueCode("ksu starts a shell")
	default: // pfexec and any other launcher: options, then the command
		i := 0
		for i < len(args) && strings.HasPrefix(args[i], "-") {
			i++
		}
		if i == len(args) {
			a.opaqueCode(key + " starts a shell")
			return
		}
		a.nested(args[i:], remote, depth)
	}
}

// suEffects: su and runuser permute their options, so -c may follow the
// user (su root -c CMD). runuser -u USER runs a command directly.
func (a *analyzer) suEffects(key string, args []string, remote bool, depth int) {
	if key == "runuser" {
		opts, i, _ := scanOptions(suGrammar, args)
		if hasOption(opts, "u", "--user") && !hasOption(opts, "c", "--command", "--session-command") {
			a.nested(args[i:], remote, depth)
			return
		}
	}
	opts, _ := scanPermuted(suGrammar, args)
	found := false
	for _, o := range opts {
		switch o.name {
		case "c", "--command", "--session-command":
			a.sourceDynamic(o.value, remote, depth)
			found = true
		case "s", "--shell":
			a.inspectPath(o.value, remote)
		}
	}
	if !found {
		a.opaqueCode(key + " starts a login shell")
	}
}
