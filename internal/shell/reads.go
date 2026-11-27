package shell

import (
	"slices"
	"strconv"
	"strings"
)

type flagValue byte

const (
	noValue flagValue = iota
	number
	text
)

type readRule struct {
	short  string
	values map[byte]flagValue
	long   map[string]flagValue
	// skip is the number of non-path positionals. -1 means no positionals,
	// -2 means all positionals are literals.
	skip    int
	min     int
	max     int // zero means unlimited
	pattern bool
}

// readRules is the direct-exec table. Every flag must mean the same,
// read-only thing in GNU and BSD userlands. rg is deliberately absent: with
// no operand it searches the working directory recursively, it honours
// .ignore/.rgignore un-ignores, and -L means --follow there (S1-09 review);
// recursive search is the file_search tool's job.
var readRules = map[string]readRule{
	"ls":       {short: "1aAdFlhinqrStU", long: flags("all", "almost-all", "directory", "human-readable", "reverse")},
	"cat":      {short: "benstuv", long: flags("number", "number-nonblank", "squeeze-blank")},
	"head":     {short: "qv", values: map[byte]flagValue{'n': number, 'c': number}, long: sizes("lines", "bytes")},
	"tail":     {short: "qv", values: map[byte]flagValue{'n': number, 'c': number}, long: sizes("lines", "bytes")},
	"wc":       {short: "clmwL", long: flags("bytes", "chars", "lines", "words", "max-line-length")},
	"grep":     {short: "EFGivnclLqswxHh", values: map[byte]flagValue{'e': text, 'm': number}, long: grepLong(), pattern: true},
	"df":       {short: "ahHikmP", long: flags("all", "human-readable", "si", "inodes", "portability")},
	"du":       {short: "shakmx", values: map[byte]flagValue{'d': number}, long: duLong()},
	"stat":     {short: "L", min: 1},
	"file":     {short: "bhiL", long: flags("brief", "mime", "mime-type", "mime-encoding"), min: 1},
	"pwd":      {short: "LP", skip: -1},
	"uname":    {short: "amnrsv", long: flags("all", "machine", "nodename", "kernel-release", "kernel-name", "kernel-version"), skip: -1},
	"hostname": {skip: -1},
	"whoami":   {skip: -1},
	"id":       {short: "Ggunr", skip: -2, max: 1},
	"uptime":   {skip: -1},
	"free":     {short: "bhkmg", long: flags("bytes", "human", "kibi", "mebi", "gibi"), skip: -1},
	"date":     {short: "u", skip: -2, max: 1},
	"ps":       {short: "AaHflx", skip: -2},
	"sort":     {short: "bfghinru", long: flags("ignore-leading-blanks", "ignore-case", "general-numeric-sort", "human-numeric-sort", "numeric-sort", "reverse", "unique")},
	"uniq":     {short: "cdiu", max: 1},
	"cut":      {short: "s", values: map[byte]flagValue{'b': text, 'c': text, 'd': text, 'f': text}},
	"tr":       {short: "cdsC", skip: -2, min: 1, max: 2},
	"printf":   {skip: -2, min: 1},
	// echo prints its operands; -n (no newline) is the one option GNU and
	// BSD echo share. Any other option leaves it unclassified.
	"echo": {short: "n", skip: -2},
}

func flags(names ...string) map[string]flagValue {
	r := make(map[string]flagValue, len(names))
	for _, name := range names {
		r[name] = noValue
	}
	return r
}

func sizes(names ...string) map[string]flagValue {
	r := make(map[string]flagValue, len(names))
	for _, name := range names {
		r[name] = number
	}
	return r
}

func duLong() map[string]flagValue {
	r := flags("summarize", "human-readable", "all", "one-file-system")
	r["max-depth"] = number
	return r
}

func grepLong() map[string]flagValue {
	r := flags("fixed-strings", "ignore-case", "invert-match", "line-number", "count", "files-with-matches", "quiet", "word-regexp", "line-regexp", "with-filename", "no-filename")
	r["regexp"] = text
	r["max-count"] = number
	return r
}

func validValue(kind flagValue, value string) bool {
	switch kind {
	case number:
		_, err := strconv.ParseUint(value, 10, 32)
		return err == nil
	case text:
		return true
	default:
		return false
	}
}

// scanRead consumes only the declared options and their exact values. Keep
// flags before operands to avoid BSD and GNU option-permutation differences.
// When requested, record attached values by their option word index.
func scanRead(rule readRule, args []string, attachedValues map[int]string) ([]string, bool) {
	var operands []string
	afterDash, hasPattern := false, false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case afterDash || arg == "-" || !strings.HasPrefix(arg, "-"):
			operands = append(operands, arg)
		case len(operands) != 0:
			return nil, false
		case arg == "--":
			afterDash = true
		case strings.HasPrefix(arg, "--"):
			name, value, attached := strings.Cut(arg[2:], "=")
			kind, ok := rule.long[name]
			if !ok || (attached && kind == noValue) {
				return nil, false
			}
			if kind != noValue {
				if !attached {
					i++
					if i == len(args) {
						return nil, false
					}
					value = args[i]
				} else if attachedValues != nil {
					attachedValues[i] = value
				}
				if !validValue(kind, value) {
					return nil, false
				}
			}
			hasPattern = hasPattern || name == "regexp"
		default:
			rest := arg[1:]
			for j := 0; j < len(rest); j++ {
				flag := rest[j]
				if strings.ContainsRune(rule.short, rune(flag)) {
					continue
				}
				kind, ok := rule.values[flag]
				if !ok {
					return nil, false
				}
				value := rest[j+1:]
				if value == "" {
					i++
					if i == len(args) {
						return nil, false
					}
					value = args[i]
				} else if attachedValues != nil {
					attachedValues[i] = value
				}
				if !validValue(kind, value) {
					return nil, false
				}
				hasPattern = hasPattern || flag == 'e'
				break
			}
		}
	}
	switch {
	case rule.skip == -1:
		return nil, len(operands) == 0
	case len(operands) < rule.min || (rule.max > 0 && len(operands) > rule.max):
		return nil, false
	case rule.skip == -2:
		return nil, true
	case rule.pattern && !hasPattern:
		if len(operands) == 0 {
			return nil, false
		}
		return operands[1:], true
	default:
		return operands[rule.skip:], true
	}
}

func readOperands(command string, args []string, attachedValues map[int]string) ([]string, bool) {
	switch command {
	case "date":
		// Bare numeric operands set the time on both BSD and GNU date.
		operands := args
		if len(operands) != 0 && operands[0] == "-u" {
			operands = operands[1:]
		}
		return nil, len(operands) == 0 ||
			(len(operands) == 1 && strings.HasPrefix(operands[0], "+"))
	case "ps":
		// BSD ps flags also work without a dash. Never admit e, E,
		// -o (arbitrary fields), --cols aliases, or Linux --env.
		if len(args) == 1 && args[0] != "" && strings.Trim(args[0], "axu") == "" {
			return nil, true
		}
		return nil, slices.IndexFunc(args, func(arg string) bool {
			return arg == "-" || !strings.HasPrefix(arg, "-")
		}) == -1 && scanOnly("ps", args)
	case "find":
		return findReads(args)
	case "git":
		return gitReads(args)
	default:
		rule, ok := readRules[command]
		if !ok {
			return nil, false
		}
		return scanRead(rule, args, attachedValues)
	}
}

func scanOnly(command string, args []string) bool {
	_, ok := scanRead(readRules[command], args, nil)
	return ok
}

func findReads(args []string) ([]string, bool) {
	var roots []string
	for len(args) > 0 && !strings.HasPrefix(args[0], "-") && args[0] != "!" && args[0] != "(" && args[0] != ")" && args[0] != "," {
		roots = append(roots, args[0])
		args = args[1:]
	}
	for len(args) > 0 {
		switch args[0] {
		case "-print", "-print0", "-xdev":
			args = args[1:]
		case "-name", "-iname", "-type", "-maxdepth", "-mindepth":
			if len(args) < 2 || strings.HasPrefix(args[1], "-") {
				return nil, false
			}
			args = args[2:]
		default:
			return nil, false
		}
	}
	if len(roots) == 0 {
		roots = []string{"."}
	}
	return roots, true
}

func gitReads(args []string) ([]string, bool) {
	if len(args) == 0 {
		return nil, false
	}
	verb, args := args[0], args[1:]
	switch verb {
	case "branch":
		return nil, slices.Equal(args, []string{"--list"})
	case "remote":
		return nil, slices.Equal(args, []string{"-v"})
	case "rev-parse":
		return nil, len(args) == 1 && slices.Contains([]string{"HEAD", "--show-toplevel", "--is-inside-work-tree"}, args[0])
	case "ls-files":
		return scanRead(readRule{short: "z", long: flags("cached", "stage", "full-name")}, args, nil)
	case "log":
		return nil, scanOnlyGitLog(args)
	case "show":
		return nil, len(args) == 0 || (len(args) == 1 && revision(args[0]))
	case "diff":
		// Worktree comparisons can run clean/smudge/process filters.
		if len(args) == 0 || args[0] != "--cached" {
			return nil, false
		}
		return scanRead(readRule{long: flags("stat", "name-only", "name-status", "no-ext-diff", "no-textconv")}, args[1:], nil)
	default:
		return nil, false
	}
}

func revision(s string) bool {
	if s == "HEAD" {
		return true
	}
	return len(s) >= 7 && len(s) <= 64 && strings.Trim(s, "0123456789abcdefABCDEF") == ""
}

func scanOnlyGitLog(args []string) bool {
	if len(args) > 0 && revision(args[len(args)-1]) {
		args = args[:len(args)-1]
	}
	_, ok := scanRead(readRule{short: "", values: map[byte]flagValue{'n': number},
		long: map[string]flagValue{"oneline": noValue, "max-count": number}, skip: -1}, args, nil)
	return ok
}
