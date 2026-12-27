// Decides how the auto profile handles a classified command and records the facts it needs.

package shell

import (
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

type Route string

const (
	RouteBlocked Route = "blocked"
	RouteRead    Route = "read"
	RouteSandbox Route = "sandbox"
	RoutePerson  Route = "person"
	RouteReview  Route = "review"
)

const maxPossible = 4096

type routeFacts struct {
	goos, dir     string
	guessed       map[sp.Effect]bool
	possible      map[sp.Effect]bool
	gitChange     bool
	runsHelper    bool
	unresolved    bool
	setsVariable  bool
	globalPackage bool
	formatsDisk   bool
	startsHarness bool
	unclear       string

	deletes        []deletion
	recursive      bool
	pushes         []gitPush
	gitWork        []gitWork
	gitPublish     []gitPublish
	movesGit       bool
	movesPush      bool
	movesBranch    bool
	repeats        bool
	changesRemotes bool
	scripts        []string
}

func (f *routeFacts) guess(e sp.Effect) {
	if f.guessed == nil {
		f.guessed = make(map[sp.Effect]bool)
	}
	f.guessed[e] = true
}

func (a *analyzer) possible(setting, detail, target string) {
	e := sp.Effect{Setting: setting, Detail: detail, Target: target}
	if a.result.facts.possible == nil {
		a.result.facts.possible = make(map[sp.Effect]bool)
	}
	if len(a.result.facts.possible) <= maxPossible {
		a.result.facts.possible[e] = true
	}
}

func (a *analyzer) possibleTargets(setting, detail, value string, remote bool) {
	if remote || !a.floating(value, false) {
		return
	}
	for _, place := range a.places {
		a.possible(setting, detail, cleanTarget(place, value, false))
	}
}

func (a Assessment) Route(home, dir string) (Route, string) {
	if a.Blocked {
		return RouteBlocked, "the command cannot be classified safely" + a.blockedWhy()
	}
	if len(a.facts.possible) > maxPossible {
		return RouteBlocked, "it may change too many places to check"
	}
	if a.facts.formatsDisk {
		return RouteBlocked, diskErasureReason
	}
	possible := slices.SortedFunc(maps.Keys(a.facts.possible), func(x, y sp.Effect) int {
		return strings.Compare(x.Target+x.Detail, y.Target+y.Detail)
	})
	if reason := Disaster(append(slices.Clone(a.Effects), possible...), home, dir); reason != "" {
		return RouteBlocked, reason
	}
	if a.facts.startsHarness {
		return RoutePerson, nestedReason
	}
	if a.localRead() {
		return RouteRead, "it only reads local data"
	}
	if reason := PersonReason(a.Concrete()); reason != "" {
		return RoutePerson, reason
	}
	if reason := a.reviewReason(dir); reason != "" {
		return RouteReview, reason
	}
	if !ProjectRootAllowed(dir, home) {
		return RouteReview, "this folder is too broad for the project sandbox"
	}
	return RouteSandbox, "it can run in the project sandbox"
}

func (a Assessment) localRead() bool {
	if a.Plan != nil {
		return a.Plan.Mode == LocalRead
	}
	if !a.ReadOnly() || a.facts.runsHelper || a.facts.unresolved || a.facts.setsVariable {
		return false
	}
	return !slices.ContainsFunc(a.Effects, func(e sp.Effect) bool {
		return e.Setting == sp.SettingNetworkAccess || e.Setting == sp.SettingRemoteRead
	})
}

func PersonReason(effects []sp.Effect) string {
	for _, e := range effects {
		switch e.Setting {
		case sp.SettingCredentialAccess:
			return "it touches credentials or startup files: " + e.Detail
		case sp.SettingScheduledChanges:
			return "it changes scheduled work"
		}
	}
	return ""
}

func (a Assessment) reviewReason(dir string) string {
	if a.facts.gitChange {
		return "it changes a Git repository"
	}
	if a.facts.unclear != "" {
		return a.facts.unclear
	}
	for _, e := range a.Concrete() {
		switch {
		case filesystemChange(e.Setting):
			if !a.inProject(e.Target, dir) {
				return "it changes files outside the project"
			}
		case e.Detail == unstableMutationEffect || e.Detail == criticalResolutionEffect:
			return "it is not clear which files it changes"
		case !strings.HasPrefix(e.Setting, "commands."):
			return "it reaches beyond the project: " + e.Detail
		}
	}
	return ""
}

func (a Assessment) inProject(target, dir string) bool {
	if target == "" || target == "/dev/null" {
		return true
	}
	if !filepath.IsAbs(target) || !filepath.IsAbs(dir) || strings.ContainsAny(target, "*?[") {
		return false
	}
	target, ok := realPath(target)
	if !ok {
		return false
	}
	if root, ok := realPath(dir); ok && a.within(target, root) {
		return true
	}
	temp, ok := realPath(privateTempFolder())
	return ok && a.within(target, temp)
}

func realPath(name string) (string, bool) {
	name = filepath.Clean(name)
	for rest := ""; ; {
		real, err := filepath.EvalSymlinks(name)
		if err == nil {
			return filepath.Join(real, rest), true
		}
		parent := filepath.Dir(name)
		if !errors.Is(err, fs.ErrNotExist) || parent == name {
			return "", false
		}
		if _, err := os.Lstat(name); err == nil {
			return "", false
		}
		name, rest = parent, filepath.Join(filepath.Base(name), rest)
	}
}

func leavesThroughLink(dir, value string) bool {
	if !filepath.IsAbs(value) {
		value = dir + string(filepath.Separator) + value
	}
	parts := strings.Split(filepath.ToSlash(value), "/")
	for i := len(parts) - 1; i >= 0; i-- {
		if parts[i] == ".." {
			prefix := filepath.FromSlash(strings.Join(parts[:i+1], "/"))
			return !sameFolder(prefix, filepath.Clean(prefix))
		}
	}
	return false
}

func (a Assessment) within(target, root string) bool {
	target, root = filepath.Clean(target), filepath.Clean(root)
	return under(filepath.ToSlash(target), filepath.ToSlash(root)) || a.facts.goos == "darwin" && keyUnder(target, root)
}

func ProjectRootAllowed(dir, home string) bool {
	if !filepath.IsAbs(dir) || !filepath.IsAbs(home) {
		return false
	}
	for _, d := range withRealPath(dir) {
		for _, h := range withRealPath(home) {
			if vitalFolder(d, h) != "" || keyUnder(d, filepath.Join(h, harnessFolder)) {
				return false
			}
		}
	}
	return true
}

func withRealPath(name string) []string {
	name = filepath.Clean(name)
	if real, err := filepath.EvalSymlinks(name); err == nil && real != name {
		return []string{name, real}
	}
	return []string{name}
}

func (a Assessment) Concrete() []sp.Effect {
	var out []sp.Effect
	for _, e := range a.Effects {
		if !a.facts.guessed[e] {
			out = append(out, e)
		}
	}
	return out
}

var confinablePackages = []string{"npm", "pnpm", "yarn", "cargo", "pip", "pip3"}

func (a Assessment) NetworkConfinable() bool {
	if a.Blocked || a.localPrivilege || a.facts.gitChange || a.facts.globalPackage || a.facts.unclear != "" {
		return false
	}
	return !slices.ContainsFunc(a.Concrete(), func(e sp.Effect) bool {
		switch {
		case filesystemChange(e.Setting):
			return !a.inProject(e.Target, a.facts.dir)
		case e.Detail == unstableMutationEffect || e.Detail == criticalResolutionEffect:
			return true
		case strings.HasPrefix(e.Setting, "commands."), e.Setting == sp.SettingNetworkAccess:
			return false
		case e.Setting == sp.SettingRemoteMutation:
			return e.Detail != "curl"+transferMutation && e.Detail != "wget"+transferMutation
		case e.Setting == sp.SettingPackageChanges:
			manager, _, _ := strings.Cut(e.Detail, " ")
			return !slices.Contains(confinablePackages, manager)
		}
		return true
	})
}

const transferMutation = " may issue a mutating request"

func (a *analyzer) routeFacts(key string, args []string) {
	f := &a.result.facts
	f.startsHarness = f.startsHarness || a.policy.AutoReview() && a.startsHarness(key, args)
	dynamic := func(s string) bool { return strings.Contains(s, dynMark) }
	if key != "echo" && key != "printf" && slices.ContainsFunc(args, dynamic) {
		f.unresolved = true
	}
	if !a.remoteShell && movesBranch(key, args) {
		a.branchMoved, f.movesBranch = true, true
	}
	switch key {
	case "git":
		f.runsHelper = true
		f.gitChange = f.gitChange || gitChanges(args)
		a.notePush(args)
		a.noteGitWork(args)
		a.noteGitPublish(args)
	case "rm":
		f.recursive = f.recursive || shortFlag(args, 'r') || shortFlag(args, 'R') ||
			slices.ContainsFunc(args, func(s string) bool { return strings.HasPrefix(s, "--r") })
	case "find":
		f.recursive = f.recursive || slices.Contains(args, "-delete")
	case "rg":
		f.runsHelper = f.runsHelper || slices.ContainsFunc(args, func(s string) bool {
			return strings.HasPrefix(s, "--pre") || strings.HasPrefix(s, "--hostname-bin")
		})
	case "npm", "pnpm", "yarn", "cargo", "pip", "pip3":
		f.runsHelper = true
		f.globalPackage = f.globalPackage || key == "yarn" && slices.Contains(looseOperands(args), "global") ||
			slices.ContainsFunc(args, func(s string) bool {
				return s == "-g" || s == "--user" || s == "--global" || strings.HasPrefix(s, "--global=") || s == "--location=global"
			})
	}
	if strings.HasPrefix(key, "mkfs.") || strings.HasPrefix(key, "newfs") {
		f.formatsDisk = true
	}
}

type packageGrammar struct {
	options        optGrammar
	flags          []string
	folders        []string
	developerVerbs []string
}

var scriptVerbs = []string{"test", "run", "start", "build", "lint"}

var packageGrammars = map[string]packageGrammar{
	"npm": {
		options: valueOptions("wC", "prefix", "workspace", "loglevel", "registry", "cache", "userconfig", "globalconfig", "script-shell", "omit", "include"),
		flags: []string{"s", "q", "d", "y", "f", "--silent", "--quiet", "--verbose", "--workspaces", "--ws", "--include-workspace-root", "--if-present",
			"--offline", "--prefer-offline", "--no-audit", "--no-fund", "--no-color", "--no-progress", "--yes", "--force", "--json"},
		folders: []string{"C", "--prefix"}, developerVerbs: scriptVerbs,
	},
	"pnpm": {
		options: valueOptions("CF", "dir", "filter", "loglevel", "reporter", "workspace-concurrency"),
		flags: []string{"r", "w", "s", "--recursive", "--workspace-root", "--silent", "--stream", "--parallel", "--aggregate-output", "--if-present",
			"--offline", "--no-bail", "--color", "--no-color"},
		folders: []string{"C", "--dir"}, developerVerbs: scriptVerbs,
	},
	"yarn": {
		options: valueOptions("", "cwd", "registry", "cache-folder", "modules-folder", "network-timeout"),
		flags:   []string{"s", "--silent", "--verbose", "--offline", "--json", "--no-progress", "--non-interactive"},
		folders: []string{"--cwd", "--cache-folder", "--modules-folder"}, developerVerbs: scriptVerbs,
	},
	"cargo": {
		options: valueOptions("CZ", "manifest-path", "color", "config", "target-dir"),
		flags:   []string{"q", "v", "--quiet", "--verbose", "--frozen", "--locked", "--offline"},
		folders: []string{"C", "--manifest-path", "--target-dir"}, developerVerbs: []string{"build", "test", "check", "clippy", "fmt", "run"},
	},
}

func packageVerb(key string, args []string) (verb string, certain bool) {
	g := packageGrammars[key]
	if key == "cargo" && len(args) > 0 && strings.HasPrefix(args[0], "+") {
		args = args[1:]
	}
	opts, start, _ := scanOptions(g.options, args)
	if start == len(args) {
		return "", true
	}
	for _, o := range opts {
		_, takesValue := g.options.long[strings.TrimPrefix(o.name, "--")]
		if !takesValue && !strings.Contains(g.options.value, o.name) && !slices.Contains(g.flags, o.name) {
			return "", false
		}
	}
	return args[start], true
}

func (a *analyzer) developerVerb(key string, args []string) bool {
	g := packageGrammars[key]
	verb, certain := packageVerb(key, args)
	if !certain || !slices.Contains(g.developerVerbs, verb) {
		return false
	}
	opts, _ := scanPermuted(g.options, args)
	return !slices.ContainsFunc(opts, func(o option) bool {
		folder := a.here().join(o.value)
		return slices.Contains(g.folders, o.name) && (!folder.known || !a.result.inProject(folder.dir, a.startDir))
	})
}

var (
	gitGlobalOptions = valueOptions("Cc", "git-dir", "work-tree", "namespace", "super-prefix", "config-env", "attr-source")
	gitListOptions   = optGrammar{optional: "n", long: map[string]optKind{"sort": optValue, "format": optValue, "points-at": optValue}}
	gitListFilters   = []string{"l", "--list", "--contains", "--no-contains", "--merged", "--no-merged", "--points-at"}
	gitListDisplay   = []string{"i", "--ignore-case", "--sort", "--format", "--column", "--no-column", "--color", "--no-color"}
	gitBranchDisplay = []string{"a", "r", "v", "q", "--all", "--remotes", "--verbose", "--quiet", "--show-current", "--abbrev", "--no-abbrev"}
	gitTagDisplay    = []string{"n"}
)

func gitChanges(args []string) bool {
	if _, ok := gitReads(args); ok {
		return false
	}
	opts, start, _ := scanOptions(gitGlobalOptions, args)
	if hasOption(opts, "c", "--config-env", "--exec-path") {
		return true
	}
	rest := args[start:]
	if len(rest) == 0 {
		return !hasOption(opts, "v", "--version")
	}
	switch rest[0] {
	case "status", "diff", "log", "show", "rev-parse", "ls-files", "describe", "shortlog", "blame", "version":
		return false
	case "branch":
		return !gitLists(rest[1:], gitBranchDisplay)
	case "tag":
		return !gitLists(rest[1:], gitTagDisplay)
	}
	return true
}

func (a *analyzer) gitFolder(args []string) dirState {
	folder := a.here()
	opts, _, _ := scanOptions(gitGlobalOptions, args)
	for _, o := range opts {
		if o.name == "C" && o.value != "" {
			folder = folder.join(o.value)
		}
	}
	return folder
}

func gitLists(args, display []string) bool {
	opts, operands := scanPermuted(gitListOptions, args)
	filtered := hasOption(opts, gitListFilters...)
	for _, o := range opts {
		if !slices.Contains(gitListFilters, o.name) && !slices.Contains(gitListDisplay, o.name) && !slices.Contains(display, o.name) {
			return false
		}
	}
	return filtered || len(operands) == 0
}

var sedOptions = optGrammar{value: "efl", optional: "iI", long: map[string]optKind{
	"expression": optValue, "file": optValue, "line-length": optValue, "in-place": optOptional}}

func (a *analyzer) sedEffects(args, files []string, remote bool) {
	const detail = "sed in-place edit"
	opts, _ := scanPermuted(sedOptions, args)
	script := -1
	if !hasOption(opts, "e", "f", "--expression", "--file") {
		script = slices.IndexFunc(files, func(s string) bool { return s != "" })
	}
	if script < 0 {
		a.pathEffects(sp.SettingFileOverwrite, detail, files, remote)
		return
	}
	for i, file := range files {
		edit := func() { a.pathEffect(sp.SettingFileOverwrite, detail, file, remote) }
		if i == script {
			a.guess(edit)
		} else {
			edit()
		}
	}
}

var messageOptions = map[string]optGrammar{
	"mail":     valueOptions("abcrsSqAT", "subject", "attach", "append", "return-address"),
	"mailx":    valueOptions("abcrsSqAT", "subject", "attach", "append", "return-address"),
	"sendmail": valueOptions("BCDdFfhLNOopQqRrVX"),
}

func (a *analyzer) messageEffects(key string, args []string) {
	_, recipients := scanPermuted(messageOptions[key], args)
	a.add(sp.SettingNetworkAccess, key+" sends mail", "")
	a.operationEffects(sp.SettingRemoteMutation, key+" may send a message", recipients)
}

func returnsCredential(key string, args []string) bool {
	switch key {
	case "gh", "glab":
		opts, operands := scanPermuted(valueOptions("R", "repo"), args)
		if len(operands) < 2 || operands[0] != "auth" {
			return false
		}
		return operands[1] == "token" || operands[1] == "status" && hasOption(opts, "t", "--show-token")
	case "security":
		opts, operands := scanPermuted(valueOptions("p"), args)
		if len(operands) == 0 {
			return hasOption(opts, "i")
		}
		return strings.Contains(operands[0], dynMark) || slices.Contains([]string{
			"find-generic-password", "find-internet-password", "dump-keychain", "export"}, operands[0])
	}
	return false
}
