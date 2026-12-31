// Maps parsed commands, flags, paths, and redirections to security-policy effects.

package shell

import (
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/glebenator/cvkeharness/internal/osroot"
	"github.com/glebenator/cvkeharness/internal/proc"
	"github.com/glebenator/cvkeharness/internal/secrets"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

func cleanTarget(dir, value string, remote bool) string {
	if value == "" || value == "-" {
		return ""
	}
	if remote {
		return path.Clean(value)
	}
	if !filepath.IsAbs(value) {
		value = filepath.Join(dir, value)
	}
	return filepath.Clean(value)
}

func under(name, root string) bool {
	return name == root || strings.HasPrefix(name, strings.TrimSuffix(root, "/")+"/")
}

func pathKey(name string) string { return secrets.PathKey(filepath.ToSlash(name)) }

func keyUnder(name, root string) bool { return under(pathKey(name), pathKey(root)) }

func rawPath(name string) bool {
	k := pathKey(name)
	return under(k, "/dev") || under(k, "/private/dev")
}

var startupEntries = []string{
	".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".profile",
	".bashrc.d", ".bash_aliases", ".bash_completion", ".local/share/bash-completion",
	".zshenv", ".zprofile", ".zshrc", ".zlogin", ".zlogout",
	".kshrc", ".cshrc", ".tcshrc", ".login", ".pam_environment", ".inputrc",
	".xprofile", ".xsessionrc", ".xsession", ".xinitrc",
	".gitconfig", ".git-credentials", ".config/git", ".curlrc", ".wgetrc",
	".config/fish", ".config/systemd", ".local/share/systemd", ".config/environment.d",
	".config/autostart", ".config/autostart-scripts", ".config/plasma-workspace",
	".local/bin", "Library/LaunchAgents",
}

var startupSecretEntries = []string{
	".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".profile",
	".bashrc.d", ".bash_aliases",
	".zshenv", ".zprofile", ".zshrc", ".zlogin", ".zlogout",
	".kshrc", ".cshrc", ".tcshrc", ".login", ".pam_environment",
	".xprofile", ".xsessionrc", ".xsession", ".xinitrc",
	".gitconfig", ".git-credentials", ".config/git", ".curlrc", ".wgetrc",
	".config/fish", ".config/environment.d", ".config/plasma-workspace/env",
}

func StartupEntries() []string { return slices.Clone(startupEntries) }

func StartupPath(name string) bool { return startupPath(name) }

func StartupSecretPath(name string) bool { return startupSecretPath(name) }

func startupKey(name string) string {
	return "/" + strings.Trim(secrets.FoldName(filepath.ToSlash(name)), "/") + "/"
}

func startupPath(name string) bool {
	s := startupKey(name)
	return strings.Contains(s, "/.git/") || hasEntry(s, startupEntries)
}

func startupSecretPath(name string) bool {
	s := startupKey(name)
	if i := strings.LastIndex(s, "/.git/"); i >= 0 {
		base := path.Base(strings.TrimSuffix(s[i:], "/"))
		if base == "config" || strings.HasPrefix(base, "config.") {
			return true
		}
	}
	return hasEntry(s, startupSecretEntries)
}

func hasEntry(s string, entries []string) bool {
	for _, entry := range entries {
		if strings.Contains(s, "/"+secrets.FoldName(entry)+"/") {
			return true
		}
	}
	return false
}

func CriticalMutation(name, home string) bool {
	return criticalMutation(name, home, true)
}

const criticalMutationEffect = "mutation targets a critical path"
const unstableMutationEffect = "mutation targets an unstable path"

func CriticalMutationEffect(e sp.Effect) bool {
	switch e.Detail {
	case criticalMutationEffect, criticalResolutionEffect, unstableMutationEffect:
		return true
	}
	return false
}

const startupWriteEffect = "write to a shell, session or tool startup file"
const startupResolutionEffect = "write resolves to a shell, session or tool startup file"
const moveSourceEffect = "move removes source path"
const criticalResolutionEffect = "mutation resolves to a critical path"

func criticalMutation(name, home string, local bool) bool {
	s := pathKey(name)
	if s == "/" || (home != "" && s == pathKey(home)) || strings.ContainsAny(s, "*?[{}") {
		return true
	}
	for _, root := range []string{"/etc", "/system", "/library", "/applications", "/bin", "/sbin", "/usr", "/var", "/boot",
		"/volumes", "/proc", "/sys", "/opt", "/srv", "/root", "/run", "/lib", "/lib32", "/lib64", "/libx32"} {
		if under(s, root) {
			if local {
				lexical, real := privateTempRoot()
				if inTempRoot(name, lexical) || inTempRoot(name, real) {
					return false
				}
			}
			return true
		}
	}
	return false
}

func privateTempRoot() (lexical, real string) {
	lexical = osroot.TempDir()
	if !filepath.IsAbs(lexical) {
		return "", ""
	}
	info, err := os.Lstat(lexical)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 || !ownedByUser(info) {
		return "", ""
	}
	real, err = filepath.EvalSymlinks(lexical)
	if err != nil {
		return "", ""
	}
	for p := filepath.Dir(real); ; p = filepath.Dir(p) {
		info, err := os.Lstat(p)
		if err != nil || !info.IsDir() {
			return "", ""
		}
		foreign, known := foreignOwner(info)
		if !known || foreign || (info.Mode().Perm()&0o022 != 0 && info.Mode()&os.ModeSticky == 0) {
			return "", ""
		}
		if p == filepath.Dir(p) {
			return lexical, real
		}
	}
}

func inTempRoot(name, root string) bool {
	return root != "" && (name == root || strings.HasPrefix(name, root+string(filepath.Separator)))
}

const dashFile = "./-"

func (a *analyzer) floating(value string, remote bool) bool {
	absolute := filepath.IsAbs(value) || remote && strings.HasPrefix(value, "/")
	return a.dirUnknown && value != "" && value != "-" && !absolute
}

func fileOperand(value string) string {
	if value == "-" {
		return dashFile
	}
	return value
}

func streamOperand(value string) string {
	if value == "-" {
		return ""
	}
	return value
}

func (a *analyzer) displayTarget(value string, remote bool) string {
	if a.floating(value, remote) {
		if value == dashFile {
			return "-"
		}
		return value
	}
	return cleanTarget(a.opts.Dir, value, remote)
}

func (a *analyzer) pathEffect(setting, detail, value string, remote bool) {
	if setting != sp.SettingReadCommands {
		value = fileOperand(value)
	}
	target := cleanTarget(a.opts.Dir, shown(value), remote)
	a.add(setting, detail, a.displayTarget(shown(value), remote))
	if setting == sp.SettingFileDelete && detail != moveSourceEffect && !remote && !a.guessing {
		a.noteDelete(value)
	}
	if folder, ok := a.globbed[value]; ok && setting == sp.SettingFileDelete {
		a.possible(setting, detail, cleanTarget(a.opts.Dir, folder, remote))
	}
	if setting != sp.SettingReadCommands && a.floating(shown(value), remote) {
		a.unknown(unstableMutationEffect)
		a.possibleTargets(setting, detail, shown(value), remote)
	}
	a.writing = filesystemChange(setting)
	if a.writing && !remote && leavesThroughLink(a.opts.Dir, shown(value)) {
		a.result.facts.unclear = "a link in the path may lead outside the project"
	}
	a.inspectPath(value, remote)
	a.writing = false
	if target != "" && setting != sp.SettingReadCommands && a.policy.Bool(sp.SettingProtectCritical) &&
		startupPath(target) && !startupSecretPath(target) {
		a.add(sp.SettingCredentialAccess, startupWriteEffect, a.displayTarget(shown(value), remote))
	}
	if target != "" && setting != sp.SettingReadCommands && a.policy.Bool(sp.SettingProtectCritical) && criticalMutation(target, a.opts.Home, !remote) {
		detail := criticalMutationEffect
		if strings.ContainsAny(pathKey(target), "*?[{}") {
			detail = unstableMutationEffect
		}
		a.unknown(detail)
	}
}

func (a *analyzer) inspectPath(value string, remote bool) {
	dynamic := strings.Contains(value, dynMark)
	a.result.facts.unresolved = a.result.facts.unresolved || dynamic
	value = shown(value)
	target := cleanTarget(a.opts.Dir, value, remote)
	if target == "" || value == "/dev/null" {
		return
	}
	if !remote && !dynamic {
		operand := value
		if !filepath.IsAbs(value) && a.opts.Dir != a.startDir {
			operand = a.opts.Dir + string(filepath.Separator) + value
		}
		a.result.paths = append(a.result.paths, operand)
		use := pathRead
		if a.writing || a.writeOnlyCall {
			use = pathWrite
		} else if a.namingCommand {
			use = pathCommand
		}
		if a.writing && a.floating(value, false) {
			use |= pathFloating
		}
		if a.result.pathUse == nil {
			a.result.pathUse = make(map[string]pathUse)
		}
		a.result.pathUse[operand] |= use
	}
	a.possibleTargets(sp.SettingReadCommands, "possible path", value, remote)
	display := a.displayTarget(value, remote)
	if secrets.Confusable(value) {
		a.add(sp.SettingUnknownCommands, "path contains characters that a case-insensitive filesystem may fold to a different name", display)
	}
	if rawPath(target) {
		a.add(sp.SettingRawDeviceAccess, "raw-device target", display)
		if strings.ContainsAny(target, "*?[") {
			a.result.Blocked = true
		}
	}
	if deniedPath(target, a.opts, a.policy.Bool(sp.SettingProtectCritical)) {
		a.add(sp.SettingCredentialAccess, "protected or credential-bearing path", display)
	}
}

func (a *analyzer) inspectArg(arg string, remote bool) {
	if !strings.HasPrefix(arg, "-") {
		a.inspectPath(arg, remote)
	}
	a.inspectAssignedPath(arg, remote)
}

func (a *analyzer) inspectAssignedPath(arg string, remote bool) {
	if k, v, ok := strings.Cut(arg, "="); ok && k != "" && pathLike(v) {
		if strings.HasPrefix(v, "~/") && a.opts.Home != "" && !remote {
			v = a.opts.Home + v[1:]
		}
		a.inspectPath(v, remote)
	}
}

func (a *analyzer) inspectArgs(args []string, remote bool) {
	for _, arg := range args {
		a.inspectArg(arg, remote)
	}
}

func deniedPath(target string, opts Options, protectCritical bool) bool {
	k := pathKey(target)
	if under(k, "/proc") || under(k, "/sys") {
		return true
	}
	if protectCritical && startupSecretPath(target) {
		return true
	}
	_, denied := opts.Protected.Denied(target)
	return denied
}

func commandKey(base string) string {
	k := secrets.FoldName(base)
	for _, ext := range []string{".exe", ".com"} {
		k = strings.TrimSuffix(k, ext)
	}
	return k
}

func (a *analyzer) command(argv []string, expanded []bool, remote bool, depth int) (bool, bool) {
	if a.work++; a.work > maxWork {
		a.block("command is too complex to classify")
		return false, false
	}
	if len(argv) == 0 || argv[0] == "" || depth > maxDepth {
		a.unknown("unresolved command or wrapper target")
		return false, false
	}
	if remote || baseName(argv[0], false) != "ssh" {
		if pathLike(argv[0]) || (len(expanded) != 0 && expanded[0]) {
			a.namingCommand = true
			a.inspectArg(argv[0], remote)
			a.namingCommand = false
			a.noteScript(argv[0])
		}
	}
	if baseName(argv[0], false) == "ps" && psShowsEnvironment(argv[1:]) {
		a.add(sp.SettingCredentialAccess, "ps environment listing", "")
	}
	if strings.Contains(argv[0], dynMark) {
		a.unknown("command name is only known at run time")
		a.inspectArgs(argv[1:], remote)
		a.nested(argv[1:], remote, depth)
		return false, false
	}
	base := baseName(argv[0], remote)
	key := commandKey(base)
	args := argv[1:]
	a.routeFacts(key, args)
	if returnsCredential(key, args) {
		a.add(sp.SettingCredentialAccess, key+" returns stored credentials", "")
	}
	if !remote {
		executable := argv[0]
		if pathLike(executable) && !filepath.IsAbs(executable) && a.opts.Dir != a.startDir {
			executable = filepath.Join(a.opts.Dir, executable)
		}
		a.result.executables = append(a.result.executables, executable)
	}

	if !filepath.IsAbs(base) && proc.IsPrivilegeLauncher(base) {
		if !remote {
			a.result.localPrivilege = true
		}
		a.add(sp.SettingPrivilegeEscalation, key+" privilege launcher", "")
		a.launcherEffects(key, args, remote, depth)
		a.inspectArgs(args, remote)
		return false, false
	}
	if base == "ssh" && !remote {
		return a.ssh(args, depth), true
	}
	attached := make(map[int]string)
	if operands, ok := readOperands(base, args, attached); ok {
		for i, arg := range args {
			if value, ok := attached[i]; ok {
				arg = value
			}
			wasExpanded := i+1 < len(expanded) && expanded[i+1]
			if wasExpanded || strings.ContainsRune(arg, '/') {
				a.inspectPath(arg, remote)
				if _, value, ok := strings.Cut(arg, "="); ok && (wasExpanded || strings.ContainsRune(value, '/')) {
					a.inspectAssignedPath(arg, remote)
				}
			}
		}
		targets, roots := operands, operands
		switch base {
		case "ls", "du":
			if len(targets) == 0 {
				targets, roots = []string{"."}, []string{"."}
			}
		case "git":
			targets, roots = append(slices.Clone(operands), "."), []string{"."}
		}
		if !remote {
			if len(targets) == 0 {
				a.add(sp.SettingReadCommands, base+" read", "")
			}
			for _, target := range targets {
				if base == "ls" || base == "du" || base == "git" {
					target = fileOperand(target)
				}
				a.pathEffect(sp.SettingReadCommands, base+" read", target, false)
			}
			a.enumerationRules(base, args, roots)
			if base == "ps" && a.opts.GOOS == "darwin" {
				a.unknown("ps cannot run in the macOS sandbox; approve to run it unconfined")
				return false, false
			}
		} else {
			for _, operand := range operands {
				a.inspectPath(operand, true)
			}
		}
		if remote && (base == "git" || strings.Contains(argv[0], "/")) {
			return false, false
		}
		return true, false
	}
	a.writeOnlyCall = !remote && slices.Contains(pureWriteCommands, key)
	defer func() { a.writeOnlyCall = false }()
	for i, arg := range args {
		if i+1 < len(expanded) && expanded[i+1] || pathLike(arg) {
			a.inspectArg(arg, remote)
		}
	}
	a.otherCommand(key, args, remote, depth)
	return false, false
}

func (a *analyzer) enumerationRules(base string, args, roots []string) {
	recursive := false
	switch base {
	case "find", "git":
		recursive = true
	case "du":
		recursive = !shortFlag(args, 's') && !slices.Contains(args, "--summarize") ||
			shortFlag(args, 'a') || slices.Contains(args, "--all")
	case "ls":
		if shortFlag(args, 'd') || slices.Contains(args, "--directory") {
			return
		}
		dot := shortFlag(args, 'a') || shortFlag(args, 'A') || slices.Contains(args, "--all") || slices.Contains(args, "--almost-all")
		for _, root := range roots {
			if dir := cleanTarget(a.opts.Dir, root, false); a.listsProtected(dir, dot) {
				a.add(sp.SettingUnknownCommands, "listing would show protected entry names; name a narrower directory", dir)
			}
		}
		return
	}
	if !recursive {
		return
	}
	for _, root := range roots {
		if dir := cleanTarget(a.opts.Dir, root, false); a.walksProtected(dir) {
			a.add(sp.SettingUnknownCommands, base+" rooted at or above $HOME or a protected path can list protected names; use the file_search tool or a narrower directory", dir)
		}
	}
}

func (a *analyzer) walksProtected(dir string) bool {
	return a.opts.Protected.Overlaps(dir) || (a.opts.Home != "" && keyUnder(a.opts.Home, dir))
}

func (a *analyzer) listsProtected(dir string, dot bool) bool {
	home := a.opts.Home
	if home == "" || !keyUnder(dir, home) {
		return false
	}
	if dot && pathKey(dir) == pathKey(home) {
		return true
	}
	for _, name := range a.opts.Protected.ChildNames(dir) {
		if dot || !strings.HasPrefix(name, ".") {
			return true
		}
	}
	return false
}

func shortFlag(args []string, c byte) bool {
	for _, arg := range args {
		if arg == "--" {
			return false
		}
		if len(arg) > 1 && arg[0] == '-' && arg[1] != '-' && strings.IndexByte(arg[1:], c) >= 0 {
			return true
		}
	}
	return false
}

func (a *analyzer) otherCommand(key string, args []string, remote bool, depth int) {
	targets, files := looseOperands(args), fileOperands(args)
	first := ""
	if len(targets) > 0 {
		first = targets[0]
	}
	switch key {
	case "find":
		a.findEffects(args, remote, depth)
	case "sort":
		a.sortEffects(args, remote)
	case "uniq":
		a.uniqEffects(args, remote)
	case "rg":
		a.unknown("rg searches directories recursively and honours ignore files; use the file_search tool for recursive search")
		roots := targets
		if len(roots) == 0 {
			roots = []string{"."}
		}
		a.pathEffects(sp.SettingReadCommands, "rg searches paths", roots, remote)
	case "git":
		a.gitEffects(args, remote)
	case "rm", "unlink", "rmdir", "shred":
		a.pathEffects(sp.SettingFileDelete, key+" deletion", files, remote)
	case "cp", "mv", "install", "ln", "tee", "touch", "mkdir", "truncate":
		targets = append(files, optionTargets(args, "-t", "--target-directory")...)
		if key == "mv" || key == "cp" {
			opts, sources := scanPermuted(moveOptions, args)
			if folder := optionValue(opts, "t", "--target-directory"); folder != "" {
				targets = append(sources, folder)
			}
		}
		for i, value := range targets {
			if key == "mv" && i < len(targets)-1 {
				a.pathEffect(sp.SettingFileDelete, moveSourceEffect, value, remote)
				a.noteMove(value, targets[len(targets)-1], remote)
			}
			a.inspectPath(value, remote)
			if key == "cp" && len(targets) > 1 && i < len(targets)-1 {
				a.pathEffect(sp.SettingReadCommands, "copy source", fileOperand(value), remote)
			}
		}
		setting := sp.SettingFileOverwrite
		if key == "tee" && slices.ContainsFunc(args, func(s string) bool { return s == "-a" || s == "--append" }) {
			setting = sp.SettingFileAppend
		}
		if key == "mkdir" {
			setting = sp.SettingFileCreate
		}
		if key == "cp" && len(targets) > 1 {
			targets = targets[len(targets)-1:]
		}
		a.pathEffects(setting, key+" filesystem change", targets, remote)
		if setting != sp.SettingFileCreate {
			a.pathEffects(sp.SettingFileCreate, key+" may create a file", targets, remote)
		}
	case "dd":
		for _, arg := range args {
			k, value, ok := strings.Cut(arg, "=")
			if ok && k == "of" {
				a.writeEffect("dd output", value, remote)
			}
			if ok && k == "if" {
				a.pathEffect(sp.SettingReadCommands, "dd input", fileOperand(value), remote)
			}
		}
		a.unknown("dd requires operator review")
	case "mount", "umount", "mkfs", "wipefs", "fdisk", "parted":
		a.add(sp.SettingRawDeviceAccess, key+" device operation", first)
	case "diskutil":
		a.diskutilEffects(args)
	case "mail", "mailx", "sendmail":
		a.messageEffects(key, args)
	case "gh", "glab":
		a.add(sp.SettingNetworkAccess, key+" contacts a code host", "")
		a.add(sp.SettingRemoteMutation, key+" may change or publish remote data", "")
	case "osascript", "automator", "shortcuts":
		if key == "shortcuts" && first == "list" {
			a.unknown("unclassified command or options for " + key)
			break
		}
		a.add(sp.SettingScriptExecution, key+" interpreter", "")
		a.add(sp.SettingRemoteMutation, key+" can control other applications", "")
	case "open":
		a.add(sp.SettingRemoteMutation, "open hands work to another application", first)
	case "chmod", "chown", "chgrp", "setfacl", "dscl", "useradd", "userdel", "usermod":
		a.pathEffects(sp.SettingPrivilegeEscalation, key+" permission or identity change", files, remote)
	case "systemctl", "journalctl", "service", "launchctl":
		if serviceReadOnly(key, args) {
			a.add(sp.SettingReadCommands, key+" read", "")
			break
		}
		a.operationEffects(sp.SettingServiceChanges, "service or journal operation", serviceTargets(key, args))
		if slices.ContainsFunc(args, func(s string) bool { return strings.HasPrefix(s, "--vacuum") }) {
			a.add(sp.SettingFileDelete, "journal retention deletion", "")
		}
	case "apt", "apt-get", "dnf", "yum", "apk", "brew", "pip", "pip3", "npm", "pnpm", "yarn", "gem", "cargo":
		if readOnly, net := packageReadOnly(key, args); readOnly {
			a.add(sp.SettingReadCommands, key+" read", "")
			if net {
				a.add(sp.SettingNetworkAccess, "package registry read", "")
			}
			if _, known := packageOptions[key]; !known {
				if verb, certain := packageVerb(key, args); !certain || verb != "" && verb != first {
					a.result.facts.unclear = "it is not clear what " + key + " would do"
				}
			}
			break
		}
		change := func() {
			a.operationEffects(sp.SettingPackageChanges, key+" package operation", packageTargets(key, args))
			a.add(sp.SettingNetworkAccess, "package registry access", "")
		}
		if a.developerVerb(key, args) {
			a.guess(change)
		} else {
			change()
		}
	case "curl", "wget", "ping", "traceroute", "dig", "nslookup", "nc", "ncat", "telnet":
		dests := networkDestinations(key, args)
		if len(dests) == 0 {
			dests = []string{""}
		}
		transfers := func() {
			for _, dest := range dests {
				a.add(sp.SettingNetworkAccess, key+" outbound access", dest)
				if key == "curl" || key == "wget" {
					a.add(sp.SettingRemoteMutation, key+transferMutation, dest)
				}
			}
		}
		if !remote && a.policy.AutoReview() && loopbackTransfer(key, args) {
			a.guess(transfers)
		} else {
			transfers()
		}
		if key == "curl" || key == "wget" {
			outputs := optionTargets(args, "-o", "--output")
			if a.policy.AutoReview() {
				outputs = transferOutputs(key, args)
			}
			for _, v := range outputs {
				a.writeEffect("download output", streamOperand(v), remote)
			}
			for _, file := range uploadedFiles(key, args) {
				a.pathEffect(sp.SettingReadCommands, "uploaded file", file, remote)
			}
		}
	case "ssh", "scp", "sftp", "rsync":
		a.add(sp.SettingRemoteMutation, key+" remote transport", first)
		if key == "rsync" {
			a.rsyncEffects(args, remote)
		}
	case "kubectl":
		if readOnly, localOnly := clusterReadOnly(args); readOnly {
			a.add(sp.SettingReadCommands, "kubectl read", "")
			if !localOnly {
				a.add(sp.SettingNetworkAccess, "remote control-plane read", "")
			}
			break
		}
		names := clusterTargets(args)
		a.add(sp.SettingNetworkAccess, "remote control-plane operation", "")
		a.operationEffects(sp.SettingCloudChanges, key+" may change cloud state", names)
		a.operationEffects(sp.SettingContainerChanges, "cluster workload operation", names)
	case "aws", "az", "gcloud", "terraform", "tofu", "helm":
		a.add(sp.SettingNetworkAccess, "remote control-plane operation", "")
		a.add(sp.SettingCloudChanges, key+" may change cloud state", first)
		if key == "helm" {
			a.add(sp.SettingContainerChanges, "cluster workload operation", first)
		}
	case "docker", "podman", "nerdctl":
		if readOnly, remoteDaemon := containerReadOnly(args); readOnly {
			if remoteDaemon {
				a.add(sp.SettingRemoteRead, key+" remote read", "")
			} else {
				a.add(sp.SettingReadCommands, key+" read", "")
			}
			break
		}
		names := containerTargets(args)
		a.operationEffects(sp.SettingContainerChanges, key+" container operation", names)
		if slices.ContainsFunc(args, func(s string) bool { return s == "rm" || s == "rmi" || s == "prune" }) {
			a.operationEffects(sp.SettingFileDelete, ContainerStorageDeletion, names)
		}
	case "psql", "mysql", "sqlite3":
		a.add(sp.SettingScriptExecution, key+" database interpreter", "")
		q := strings.ToLower(strings.Join(args, " "))
		for _, verb := range []string{"drop ", "delete ", "truncate ", "alter "} {
			if strings.Contains(q, verb) {
				a.add(sp.SettingDatabaseDestructive, "destructive database statement", "")
				break
			}
		}
	case "crontab", "at", "atq", "atrm", "systemd-run":
		a.add(sp.SettingScheduledChanges, "scheduled-work operation", "")
	case "sh", "bash", "dash", "ksh", "mksh", "zsh", "fish", "ash", "yash", "posh", "csh", "tcsh":
		a.shellEffects(args, remote, depth)
	case "eval":
		a.add(sp.SettingScriptExecution, "eval runs its arguments as shell code", "")
		a.sourceDynamic(strings.Join(args, " "), remote, depth)
	case "source", ".":
		if len(args) > 0 {
			a.pathEffect(sp.SettingReadCommands, "sourced script", args[0], remote)
			a.noteScript(args[0])
		}
		a.opaqueCode("a sourced script runs in the shell")
	default:
		if a.wrapperEffects(key, args, remote, depth) {
			break
		}
		a.unknown("unclassified command or options for " + key)
		a.interpretedScript(key, args)
		if key == "sed" || key == "awk" || key == "perl" || key == "ruby" || key == "node" || strings.HasPrefix(key, "python") {
			a.add(sp.SettingScriptExecution, key+" interpreter", "")
			for _, marker := range []string{"os.remove", "os.unlink", "shutil.rmtree", "fs.unlink", "fs.rmSync", "unlink("} {
				if strings.Contains(strings.Join(args, " "), marker) {
					a.add(sp.SettingFileDelete, "script includes deletion primitive", "")
				}
			}
			if key == "sed" && slices.ContainsFunc(args, func(s string) bool {
				return strings.HasPrefix(s, "-i") || strings.HasPrefix(s, "--in-place")
			}) {
				a.sedEffects(args, files, remote)
			}
		}
	}
	for _, arg := range args {
		if strings.HasPrefix(arg, "-") {
			if _, value, ok := strings.Cut(arg, "="); ok {
				a.inspectPath(value, remote)
			}
		} else {
			a.inspectArg(arg, remote)
		}
	}
}

func (a *analyzer) pathEffects(setting, detail string, targets []string, remote bool) {
	if len(targets) == 0 {
		a.add(setting, detail, "")
	}
	for _, target := range targets {
		a.pathEffect(setting, detail, target, remote)
	}
}

func (a *analyzer) writeEffect(detail, target string, remote bool) {
	a.pathEffect(sp.SettingFileOverwrite, detail, target, remote)
	a.pathEffect(sp.SettingFileCreate, detail+" may create a file", target, remote)
}

var moveOptions = valueOptions("tS", "target-directory", "suffix")

func looseOperands(args []string) []string {
	return operandsOf(args, false)
}

func fileOperands(args []string) []string {
	return operandsOf(args, true)
}

func operandsOf(args []string, dash bool) []string {
	var out []string
	literal := false
	for _, arg := range args {
		if !literal && arg == "--" {
			literal = true
			continue
		}
		if literal || dash && arg == "-" || !strings.HasPrefix(arg, "-") {
			out = append(out, arg)
		}
	}
	return out
}

func optionTargets(args []string, short, long string) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--":
			return out
		case arg == short || arg == long:
			if i+1 < len(args) {
				out = append(out, args[i+1])
				i++
			}
		case strings.HasPrefix(arg, long+"="):
			out = append(out, arg[len(long)+1:])
		case strings.HasPrefix(arg, short) && len(arg) > len(short):
			out = append(out, arg[len(short):])
		}
	}
	return out
}

func (a *analyzer) findEffects(args []string, remote bool, depth int) {
	var roots []string
	for len(args) > 0 {
		arg := args[0]
		switch {
		case arg == "--":
			args = args[1:]
		case arg == "-f" && len(args) > 1:
			roots = append(roots, args[1])
			args = args[2:]
			continue
		case arg == "-D" && len(args) > 1:
			args = args[2:]
			continue
		case strings.HasPrefix(arg, "-O") || len(arg) > 1 && arg[0] == '-' && strings.Trim(arg[1:], "HLPEXdsx") == "":
			args = args[1:]
			continue
		}
		break
	}
	for len(args) > 0 && !strings.HasPrefix(args[0], "-") && args[0] != "(" && args[0] != "!" {
		roots = append(roots, args[0])
		args = args[1:]
	}
	if len(roots) == 0 {
		roots = []string{"."}
	}
	a.pathEffects(sp.SettingReadCommands, "find traverses paths", roots, remote)
	a.unknown("find predicates are outside the read subset")
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-delete":
			detail := "find deletes matching paths"
			if findFilters(roots, args) {
				detail = filteredDeleteEffect
			}
			a.pathEffects(sp.SettingFileDelete, detail, roots, remote)
		case "-fprint", "-fprint0", "-fprintf", "-fls":
			if i+1 < len(args) {
				a.writeEffect("find writes a result file", args[i+1], remote)
				i++
				if args[i-1] == "-fprintf" && i+1 < len(args) {
					i++
				}
			}
		case "-exec", "-execdir", "-ok", "-okdir":
			a.add(sp.SettingScriptExecution, "find launches a nested command", "")
			j := i + 1
			for j < len(args) && args[j] != ";" && args[j] != "+" {
				j++
			}
			inner := make([]string, 0, j-i-1)
			for _, arg := range args[i+1 : j] {
				inner = append(inner, strings.ReplaceAll(arg, "{}", dynMark))
			}
			a.command(inner, nil, remote, depth+1)
			i = j
		case "-name", "-iname", "-path", "-ipath", "-regex", "-iregex", "-type", "-maxdepth", "-mindepth":
			i++
		}
	}
}

var sortGrammar = optGrammar{value: "koTtS", long: map[string]optKind{
	"key": optValue, "output": optValue, "field-separator": optValue, "temporary-directory": optValue,
	"buffer-size": optValue, "compress-program": optValue, "files0-from": optValue, "random-source": optValue,
	"parallel": optValue, "batch-size": optValue, "sort": optValue,
}}

func (a *analyzer) sortEffects(args []string, remote bool) {
	opts, operands := scanPermuted(sortGrammar, args)
	readRule := readRules["sort"]
	for _, o := range opts {
		switch o.name {
		case "o", "--output":
			a.writeEffect("sort output file", o.value, remote)
		case "T", "--temporary-directory":
			a.pathEffect(sp.SettingFileCreate, "sort temporary files", o.value, remote)
		case "--compress-program":
			a.add(sp.SettingScriptExecution, "sort runs a compression program", o.value)
			a.unknown("sort --compress-program runs a helper program")
			a.inspectPath(o.value, remote)
		case "--files0-from", "--random-source":
			a.pathEffect(sp.SettingReadCommands, "sort reads a named file", o.value, remote)
		default:
			_, long := readRule.long[strings.TrimPrefix(o.name, "--")]
			if strings.HasPrefix(o.name, "--") && !long || !strings.HasPrefix(o.name, "--") && !strings.Contains(readRule.short, o.name) {
				a.unknown("unrecognized sort options")
			}
		}
	}
	a.pathEffects(sp.SettingReadCommands, "sort input", operands, remote)
}

var uniqGrammar = optGrammar{value: "fsw", long: map[string]optKind{
	"skip-fields": optValue, "skip-chars": optValue, "check-chars": optValue,
	"group": optOptional, "all-repeated": optOptional,
}}

func (a *analyzer) uniqEffects(args []string, remote bool) {
	opts, operands := scanPermuted(uniqGrammar, args)
	for _, o := range opts {
		if !strings.Contains("cdiufsw", o.name) || strings.HasPrefix(o.name, "--") {
			a.unknown("unrecognized uniq options")
		}
	}
	if len(operands) > 0 {
		a.pathEffect(sp.SettingReadCommands, "uniq input", operands[0], remote)
	}
	if len(operands) > 1 {
		a.writeEffect("uniq output file", operands[1], remote)
	}
	if len(operands) > 2 {
		a.unknown("uniq takes at most two operands")
	}
}

func (a *analyzer) gitEffects(args []string, remote bool) {
	a.unknown("Git verb or options are outside the hermetic read subset")
	for _, v := range optionTargets(args, "-C", "--directory") {
		a.inspectPath(v, remote)
	}
	outputs := optionTargets(args, "-o", "--output")
	a.inDir(a.gitFolder(args), func() {
		for _, v := range outputs {
			a.writeEffect("Git output file", v, remote)
		}
	})
	mutates := len(outputs) != 0
	readVerb := false
	for _, arg := range args {
		switch arg {
		case "clean", "-D", "--delete", "-d", "-m", "-M", "-c":
			if arg == "clean" || arg == "-D" || arg == "--delete" {
				a.add(sp.SettingFileDelete, "Git deletion", "")
			}
			mutates = true
		case "add", "commit", "checkout", "switch", "restore", "reset", "config", "init", "merge", "rebase":
			a.add(sp.SettingFileOverwrite, "Git repository change", "")
			mutates = true
		case "fetch", "pull", "clone", "push":
			a.add(sp.SettingNetworkAccess, "Git network operation", "")
			a.add(sp.SettingRemoteMutation, "Git may update refs or the working tree", "")
			mutates = true
		case "status", "diff", "log", "show", "branch", "tag", "rev-parse", "ls-files", "describe", "shortlog", "blame", "version", "--version":
			readVerb = true
		}
	}
	if readVerb && !mutates {
		a.add(sp.SettingReadCommands, "git read", "")
	}
}

func psShowsEnvironment(args []string) bool {
	skip := false
	for _, arg := range args {
		if skip {
			skip = false
			continue
		}
		if len(arg) == 2 && arg[0] == '-' && strings.ContainsRune("ogGOptUu", rune(arg[1])) {
			skip = true
			continue
		}
		switch {
		case arg == "" || arg == "-" || arg == "--":
			continue
		case strings.HasPrefix(arg, "--"):
			if strings.HasPrefix(arg, "--env") {
				return true
			}
		case strings.HasPrefix(arg, "-"):
			if strings.ContainsRune(arg, 'E') {
				return true
			}
		default:
			if strings.ContainsAny(arg, "eE") {
				return true
			}
		}
	}
	return false
}

var networkValueOptions = map[string]map[string]bool{
	"curl": setOf("-o", "--output", "-d", "--data", "--data-raw", "--data-binary", "--data-urlencode", "-H", "--header",
		"-X", "--request", "-u", "--user", "-A", "--user-agent", "-e", "--referer", "-T", "--upload-file", "-w",
		"--write-out", "-b", "--cookie", "-c", "--cookie-jar", "-K", "--config", "-m", "--max-time", "-r", "--range",
		"-E", "--cert", "--key", "--cacert", "-F", "--form", "--connect-timeout", "--retry", "-U", "--proxy-user",
		"--resolve", "--connect-to", "-z", "--time-cond", "-C", "--continue-at", "-Y", "--speed-limit", "-y",
		"--speed-time", "--limit-rate", "--interface", "--local-port", "-Q", "--quote", "--max-filesize"),
	"wget": setOf("-O", "--output-document", "-o", "--output-file", "-a", "--append-output", "-P",
		"--directory-prefix", "-U", "--user-agent", "--header", "--post-data", "--post-file", "--body-data",
		"--body-file", "--method", "-t", "--tries", "-T", "--timeout", "-w", "--wait", "-Q", "--quota",
		"--user", "--password", "--http-user", "--http-password", "-i", "--input-file", "-B", "--base",
		"--load-cookies", "--save-cookies", "--limit-rate", "--bind-address", "-e", "--execute"),
	"ping":       setOf("-c", "-i", "-I", "-s", "-t", "-W", "-w", "-l", "-p", "-Q", "-S", "-M"),
	"traceroute": setOf("-f", "-m", "-p", "-q", "-s", "-w", "-z", "-i", "-g", "-N", "-t"),
	"dig":        setOf("-b", "-c", "-f", "-k", "-p", "-q", "-t", "-x", "-y"),
	"nslookup":   setOf("-port", "-type", "-querytype", "-timeout"),
	"nc":         setOf("-p", "-s", "-w", "-i", "-X", "-x", "-I", "-O", "-T", "-q"),
	"ncat":       setOf("-p", "-s", "-w", "-i", "-x", "--proxy", "-e", "--exec", "-c", "--sh-exec"),
	"telnet":     setOf("-l", "-b", "-e", "-n"),
}

func setOf(items ...string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, item := range items {
		m[item] = true
	}
	return m
}

var uploadGrammars = map[string]optGrammar{
	"curl": valueOptions("AbcCdDeEFHKmoPQrtTuUwxXyYz", "data", "data-ascii", "data-binary", "data-raw", "data-urlencode",
		"json", "form", "form-string", "upload-file", "output", "header", "request", "user", "user-agent", "referer",
		"write-out", "cookie", "cookie-jar", "config", "url", "proxy"),
	"wget": valueOptions("OoaPUtTwQiBeADRIXl", "post-file", "body-file", "post-data", "body-data", "header", "method",
		"output-document", "user-agent"),
}

func uploadedFiles(key string, args []string) []string {
	var files []string
	add := func(name string) {
		if name != "" && name != "-" && name != "/dev/stdin" {
			files = append(files, name)
		}
	}
	opts, _ := scanPermuted(uploadGrammars[key], args)
	for _, o := range opts {
		switch o.name {
		case "T", "--upload-file":
			if key == "curl" {
				add(o.value)
			}
		case "--post-file", "--body-file":
			add(o.value)
		case "d", "--data", "--data-ascii", "--data-binary", "--json":
			if name, ok := strings.CutPrefix(o.value, "@"); ok && key == "curl" {
				add(name)
			}
		case "--data-urlencode":
			if before, name, ok := strings.Cut(o.value, "@"); ok && !strings.Contains(before, "=") {
				add(name)
			}
		case "F", "--form":
			if _, value, ok := strings.Cut(o.value, "="); ok && value != "" && (value[0] == '@' || value[0] == '<') {
				for _, name := range formFiles(value[1:]) {
					add(name)
				}
			}
		}
	}
	return files
}

func formFiles(value string) []string {
	var files []string
	var b strings.Builder
	quoted, options := false, false
	for i := 0; i < len(value); i++ {
		c := value[i]
		switch {
		case quoted && c == '\\' && i+1 < len(value):
			i++
			b.WriteByte(value[i])
		case c == '"' && !options && (quoted || b.Len() == 0):
			quoted = !quoted
		case !quoted && c == ',':
			files = append(files, b.String())
			b.Reset()
			options = false
		case !quoted && c == ';':
			options = true
		case !options:
			b.WriteByte(c)
		}
	}
	return append(files, b.String())
}

var rsyncOptions = valueOptions("efBTM", "rsh", "filter", "exclude", "include", "exclude-from", "include-from", "files-from",
	"compare-dest", "copy-dest", "link-dest", "max-size", "min-size", "max-delete", "max-alloc", "port", "log-file",
	"log-file-format", "out-format", "password-file", "temp-dir", "partial-dir", "backup-dir", "suffix", "bwlimit",
	"timeout", "contimeout", "modify-window", "block-size", "chmod", "chown", "usermap", "groupmap", "info", "debug",
	"rsync-path", "remote-option", "skip-compress", "compress-level", "compress-choice", "checksum-choice",
	"checksum-seed", "iconv", "protocol", "address", "sockopts", "stop-after", "stop-at", "write-batch",
	"only-write-batch", "read-batch", "outbuf", "early-input")

func (a *analyzer) rsyncEffects(args []string, remote bool) {
	const detail = "rsync deletes destination entries"
	opts, operands := scanPermuted(rsyncOptions, args)
	if !slices.ContainsFunc(opts, func(o option) bool { return o.name == "--del" || strings.HasPrefix(o.name, "--delete") }) {
		return
	}
	if len(operands) < 2 {
		a.add(sp.SettingFileDelete, detail, "")
		return
	}
	dest := operands[len(operands)-1]
	host, folder, ok := strings.Cut(dest, ":")
	if !ok || strings.Contains(host, "/") {
		a.pathEffect(sp.SettingFileDelete, detail, dest, remote)
		return
	}
	a.add(sp.SettingFileDelete, detail, dest)
	if strings.HasPrefix(folder, "/") && !strings.HasPrefix(folder, "//") && a.policy.Bool(sp.SettingProtectCritical) &&
		criticalMutation(path.Clean(folder), "", false) {
		a.unknown(criticalMutationEffect)
	}
}

func networkDestinations(key string, args []string) []string {
	valueOpts := networkValueOptions[key]
	var out []string
	seen := map[string]bool{}
	add := func(host string) {
		host = strings.ToLower(strings.TrimSuffix(host, "."))
		if host != "" && !seen[host] {
			seen[host] = true
			out = append(out, host)
		}
	}
	literal := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case !literal && arg == "--":
			literal = true
			continue
		case !literal && (arg == "--url" || arg == "-x" || arg == "--proxy" || arg == "--preproxy"):
			if i+1 < len(args) {
				add(destinationHost(args[i+1]))
				i++
			}
			continue
		case !literal && strings.HasPrefix(arg, "--url="), !literal && strings.HasPrefix(arg, "--proxy="):
			_, v, _ := strings.Cut(arg, "=")
			add(destinationHost(v))
			continue
		case !literal && valueOpts[arg]:
			i++
			continue
		case !literal && strings.HasPrefix(arg, "-"):
			continue
		case strings.HasPrefix(arg, "@"):
			add(destinationHost(arg[1:]))
			continue
		}
		if host := destinationHost(arg); host != "" && (strings.Contains(arg, "://") || hostLike(host)) {
			add(host)
		}
	}
	return out
}

func destinationHost(word string) string {
	if strings.Contains(word, dynMark) {
		return "*"
	}
	if i := strings.Index(word, "://"); i >= 0 {
		word = word[i+3:]
	}
	if i := strings.IndexAny(word, "/?#"); i >= 0 {
		word = word[:i]
	}
	if i := strings.LastIndexByte(word, '@'); i >= 0 {
		word = word[i+1:]
	}
	if strings.HasPrefix(word, "[") {
		if i := strings.IndexByte(word, ']'); i > 0 {
			return word[1:i]
		}
		return ""
	}
	if host, port, ok := strings.Cut(word, ":"); ok && port != "" && strings.Trim(port, "0123456789") == "" {
		word = host
	}
	return word
}

func hostLike(word string) bool {
	if word == "localhost" || strings.Count(word, ":") >= 2 {
		return true
	}
	labels := strings.Split(strings.TrimSuffix(word, "."), ".")
	if len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if l == "" || strings.Trim(strings.ToLower(l), "abcdefghijklmnopqrstuvwxyz0123456789-_") != "" {
			return false
		}
	}
	return true
}
