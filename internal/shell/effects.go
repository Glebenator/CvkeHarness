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

// pathKey is the comparison form of a cleaned path: secrets.PathKey with
// slash separators, so case and Unicode variants and the macOS
// /System/Volumes/Data and /private aliases compare equal.
func pathKey(name string) string { return secrets.PathKey(filepath.ToSlash(name)) }

func keyUnder(name, root string) bool { return under(pathKey(name), pathKey(root)) }

func rawPath(name string) bool {
	k := pathKey(name)
	return under(k, "/dev") || under(k, "/private/dev")
}

// startupEntries is the one list of shell, session and tool startup files
// and trees, relative to a home directory: a login or interactive shell,
// PAM, systemd's user manager, the X or desktop session, readline, git or
// launchd reads or runs them, and OpenSSH runs a forced command through the
// account's login shell, so a written one runs code (or rewrites what the
// operator types or commits) on the operator's next shell, login, commit or
// connection. Writing any of them is refused; reading is refused only for
// the token-bearing ones (startupSecretEntries). Entries are
// slash-separated and compared case-folded. Checked against the default
// dotfiles of Fedora (/etc/skel .bashrc sources ~/.bashrc.d), Debian
// (.bashrc sources ~/.bash_aliases; Xsession reads ~/.xsessionrc and
// ~/.xsession; bash-completion reads ~/.bash_completion), macOS (zsh, bash,
// LaunchAgents) and the systemd user manager (~/.config/systemd/user,
// ~/.local/share/systemd/user, ~/.config/environment.d). Zsh reads no
// .zshrc.d or ~/.zsh directory by default, so neither is listed.
var startupEntries = []string{
	".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".profile",
	".bashrc.d", ".bash_aliases", ".bash_completion", ".local/share/bash-completion",
	".zshenv", ".zprofile", ".zshrc", ".zlogin", ".zlogout",
	".kshrc", ".cshrc", ".tcshrc", ".login", ".pam_environment", ".inputrc",
	".xprofile", ".xsessionrc", ".xsession", ".xinitrc",
	".gitconfig", ".git-credentials", ".config/git",
	".config/fish", ".config/systemd", ".local/share/systemd", ".config/environment.d",
	".config/autostart", ".config/autostart-scripts", ".config/plasma-workspace",
	".local/bin", "Library/LaunchAgents",
}

// startupSecretEntries are the startup entries that commonly hold tokens
// (exported in rc and environment files, embedded in git remote URLs and
// credential helpers): reading them is refused too. The rest (unit files,
// LaunchAgent plists, hooks, scripts in ~/.local/bin, readline and
// completion files) stay readable for diagnosis. Every entry is in
// startupEntries.
var startupSecretEntries = []string{
	".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".profile",
	".bashrc.d", ".bash_aliases",
	".zshenv", ".zprofile", ".zshrc", ".zlogin", ".zlogout",
	".kshrc", ".cshrc", ".tcshrc", ".login", ".pam_environment",
	".xprofile", ".xsessionrc", ".xsession", ".xinitrc",
	".gitconfig", ".git-credentials", ".config/git",
	".config/fish", ".config/environment.d", ".config/plasma-workspace/env",
}

// StartupEntries returns a copy of the startup list (see startupEntries),
// for callers that also refuse a path above an entry in a given home
// (compose_manage refuses a bind mount of the home itself).
func StartupEntries() []string { return slices.Clone(startupEntries) }

// StartupPath reports a path at or beneath a startup entry anywhere on the
// path (~/.bashrc, ~/.zshrc, ~/.gitconfig, ~/.config/systemd, ~/.local/bin,
// ~/Library/LaunchAgents, ...; see startupEntries) or anything under a .git
// directory (config, hooks). While filesystem.protect_critical_paths is on
// the classifier treats writing one as credential access, and recovery,
// fleet apply and compose_manage bind mounts refuse them, from this list.
// Reads are refused only for StartupSecretPath.
func StartupPath(name string) bool { return startupPath(name) }

// StartupSecretPath reports a startup path that commonly holds tokens (rc
// and environment files, git configuration and credentials, a .git
// directory's config): the classifier and the typed read tools refuse to
// read it as well as to write it.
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
		// .git/config, .git/config.worktree, .git/modules/<m>/config,
		// .git/worktrees/<w>/config.worktree: remote URLs and helpers.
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

// CriticalMutation reports a write or delete target that is a critical or
// system path: the root, $HOME itself, any glob, or a path under the OS
// roots (/etc, /usr, /bin, /sbin, /lib*, /boot, /var, /run, /proc, /sys,
// /root, macOS /System, /Library, /Applications, /Volumes) or the
// application and service data roots /opt and /srv. A subdirectory of
// $HOME outside the working directory is not critical (it is the
// operator's own data): such a mutation still needs approval, and the card
// lists it as a target outside the working directory, which outranks any
// ./ path for the Tier 2 re-type rule. Startup files and VCS internals are
// protected separately (startupPath). Callers apply it to the lexical path
// and, through checkPaths, to the resolved real path.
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

// startupWriteEffect is the credential-access detail of a write to a
// startup file that may be read (StartupPath but not StartupSecretPath).
const startupWriteEffect = "write to a shell, session or tool startup file"
const startupResolutionEffect = "write resolves to a shell, session or tool startup file"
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

// privateTempRoot checks the actual per-user temp root, including its
// directory chain. A sticky ancestor protects the next owned entry.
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

func (a *analyzer) pathEffect(setting, detail, value string, remote bool) {
	target := cleanTarget(a.opts.Dir, shown(value), remote)
	a.add(setting, detail, target)
	a.writing = filesystemChange(setting)
	a.inspectPath(value, remote)
	a.writing = false
	if target != "" && setting != sp.SettingReadCommands && a.policy.Bool(sp.SettingProtectCritical) &&
		startupPath(target) && !startupSecretPath(target) {
		a.add(sp.SettingCredentialAccess, startupWriteEffect, target)
	}
	if target != "" && setting != sp.SettingReadCommands && a.policy.Bool(sp.SettingProtectCritical) && criticalMutation(target, a.opts.Home, !remote) {
		detail := criticalMutationEffect
		if strings.ContainsAny(pathKey(target), "*?[{}") {
			detail = unstableMutationEffect
		}
		a.unknown(detail)
	}
}

// inspectPath applies the path checks to one possible path. A dynamic part
// is read as "*", so a static protected or /dev prefix still decides.
func (a *analyzer) inspectPath(value string, remote bool) {
	dynamic := strings.Contains(value, dynMark)
	value = shown(value)
	target := cleanTarget(a.opts.Dir, value, remote)
	if target == "" || value == "/dev/null" {
		return
	}
	if !remote && !dynamic {
		a.result.paths = append(a.result.paths, value)
		use := pathRead
		if a.writing {
			use = pathWrite
		}
		if a.result.pathUse == nil {
			a.result.pathUse = make(map[string]pathUse)
		}
		a.result.pathUse[value] |= use
	}
	if secrets.Confusable(value) {
		a.add(sp.SettingUnknownCommands, "path contains characters that a case-insensitive filesystem may fold to a different name", target)
	}
	if rawPath(target) {
		a.add(sp.SettingRawDeviceAccess, "raw-device target", target)
		if strings.ContainsAny(target, "*?[") {
			a.result.Blocked = true
		}
	}
	if deniedPath(target, a.opts, a.policy.Bool(sp.SettingProtectCritical)) {
		a.add(sp.SettingCredentialAccess, "protected or credential-bearing path", target)
	}
}

// inspectArg inspects an argv word that may be a path, and the value of an
// option or name=value word that does (dd of=/dev/disk0, --file=~/x).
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
	// procfs includes environment, memory and inherited descriptor aliases.
	k := pathKey(target)
	if under(k, "/proc") || under(k, "/sys") {
		return true
	}
	if protectCritical && startupSecretPath(target) {
		return true
	}
	// Protected matching is lexical here, including for remote paths.
	_, denied := opts.Protected.Denied(target)
	return denied
}

// commandKey is the name a command is dispatched on: case-insensitive
// volumes run /bin/SH as sh, and Windows adds .exe.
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
			a.inspectArg(argv[0], remote)
		}
	}
	if baseName(argv[0], false) == "ps" && psShowsEnvironment(argv[1:]) {
		// ps can print the environment of every process the user owns,
		// which is where tokens and passwords usually live.
		a.add(sp.SettingCredentialAccess, "ps environment listing", "")
	}
	if strings.Contains(argv[0], dynMark) {
		a.unknown("command name is only known at run time")
		a.inspectArgs(argv[1:], remote)
		// An unquoted expansion may be empty, making the next word the
		// command.
		a.nested(argv[1:], remote, depth)
		return false, false
	}
	base := baseName(argv[0], remote)
	key := commandKey(base)
	args := argv[1:]
	if !remote {
		a.result.executables = append(a.result.executables, argv[0])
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
	// The read grammar identifies strict path operands. The remaining
	// words are possible paths only when expanded or slash-bearing.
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
		// Commands that default to the working directory read it.
		targets, roots := operands, operands
		switch base {
		case "ls", "du":
			if len(targets) == 0 {
				targets, roots = []string{"."}, []string{"."}
			}
		case "git":
			// Git reads the repository around the working directory.
			targets, roots = append(slices.Clone(operands), "."), []string{"."}
		}
		if !remote {
			if len(targets) == 0 {
				a.add(sp.SettingReadCommands, base+" read", "")
			}
			for _, target := range targets {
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
			// Remote Git cannot inherit the locally controlled git environment.
			return false, false
		}
		return true, false
	}
	for i, arg := range args {
		if i+1 < len(expanded) && expanded[i+1] || pathLike(arg) {
			a.inspectArg(arg, remote)
		}
	}
	a.otherCommand(key, args, remote, depth)
	return false, false
}

// enumerationRules escalates admitted reads that would print protected
// names even though they read no protected file:
//
//   - find, du without -s (and du -a), and git (which reads the repository
//     around the working directory) walk their roots recursively. A root
//     that is $HOME, an ancestor of it, or an ancestor of any protected
//     entry (/, /etc, /run...) asks; recursive search belongs in file_search.
//   - ls lists the children of each operand (the working directory when
//     there is none) unless -d is given. At or beneath $HOME it asks when a
//     protected entry would be among the names shown: any of them for a
//     non-dot entry (ls ~/Library shows Keychains), the dot entries only
//     with -a or -A (ls -a ~ shows .ssh, plain ls ~ does not). System
//     directories are not covered: their protected names are fixed public
//     knowledge and ls /etc is a routine diagnostic.
//
// Reads inside a protected path are already denied by inspectPath.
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

// shortFlag reports whether a short option cluster before "--" contains c.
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
	targets := looseOperands(args)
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
		a.pathEffects(sp.SettingFileDelete, key+" deletion", targets, remote)
	case "cp", "mv", "install", "ln", "tee", "touch", "mkdir", "truncate":
		targets = append(targets, optionTargets(args, "-t", "--target-directory")...)
		for i, value := range targets {
			if key == "mv" && i < len(targets)-1 {
				a.pathEffect(sp.SettingFileDelete, "move removes source path", value, remote)
			}
			a.inspectPath(value, remote)
			if key == "cp" && len(targets) > 1 && i < len(targets)-1 {
				a.pathEffect(sp.SettingReadCommands, "copy source", value, remote)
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
				a.pathEffect(sp.SettingReadCommands, "dd input", value, remote)
			}
		}
		a.unknown("dd requires operator review")
	case "mount", "umount", "mkfs", "wipefs", "fdisk", "parted":
		a.add(sp.SettingRawDeviceAccess, key+" device operation", first)
	case "chmod", "chown", "chgrp", "setfacl", "dscl", "useradd", "userdel", "usermod":
		a.pathEffects(sp.SettingPrivilegeEscalation, key+" permission or identity change", targets, remote)
	case "systemctl", "journalctl", "service", "launchctl":
		a.operationEffects(sp.SettingServiceChanges, "service or journal operation", serviceTargets(key, args))
		if slices.ContainsFunc(args, func(s string) bool { return strings.HasPrefix(s, "--vacuum") }) {
			a.add(sp.SettingFileDelete, "journal retention deletion", "")
		}
	case "apt", "apt-get", "dnf", "yum", "apk", "brew", "pip", "pip3", "npm", "pnpm", "yarn", "gem", "cargo":
		a.operationEffects(sp.SettingPackageChanges, key+" package operation", packageTargets(key, args))
		a.add(sp.SettingNetworkAccess, "package registry access", "")
	case "curl", "wget", "ping", "traceroute", "dig", "nslookup", "nc", "ncat", "telnet":
		// Every destination is the effect target, so the card names the
		// host contacted and the Tier 2 re-type rule can rank it.
		dests := networkDestinations(key, args)
		if len(dests) == 0 {
			dests = []string{""}
		}
		for _, dest := range dests {
			a.add(sp.SettingNetworkAccess, key+" outbound access", dest)
			if key == "curl" || key == "wget" {
				a.add(sp.SettingRemoteMutation, key+" may issue a mutating request", dest)
			}
		}
		if key == "curl" || key == "wget" {
			for _, v := range optionTargets(args, "-o", "--output") {
				a.writeEffect("download output", v, remote)
			}
		}
	case "ssh", "scp", "sftp", "rsync":
		a.add(sp.SettingRemoteMutation, key+" remote transport", first)
		if key == "rsync" && slices.ContainsFunc(args, func(s string) bool { return strings.HasPrefix(s, "--delete") }) {
			a.add(sp.SettingFileDelete, "rsync deletes destination entries", "")
		}
	case "kubectl":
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
		}
		a.opaqueCode("a sourced script runs in the shell")
	default:
		if a.wrapperEffects(key, args, remote, depth) {
			break
		}
		a.unknown("unclassified command or options for " + key)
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
				a.pathEffects(sp.SettingFileOverwrite, "sed in-place edit", targets, remote)
			}
		}
	}
	// For non-subset arguments, identify any otherwise unmodeled paths,
	// including attached option values.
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

func looseOperands(args []string) []string {
	var out []string
	literal := false
	for _, arg := range args {
		if !literal && arg == "--" {
			literal = true
			continue
		}
		if literal || !strings.HasPrefix(arg, "-") {
			out = append(out, arg)
		}
	}
	return out
}

// optionTargets returns the value of every occurrence of an option, so a
// later -o cannot hide behind an earlier benign one.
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

// findEffects accumulates every predicate's effects (no else-if shadowing).
func (a *analyzer) findEffects(args []string, remote bool, depth int) {
	var roots []string
	// BSD (-H -L -P -E -X -d -s -x, -f path) and GNU (-D opts, -Olevel)
	// options precede the starting points.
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
			a.pathEffects(sp.SettingFileDelete, "find deletes matching paths", roots, remote)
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
			// {} is a path find supplies at run time.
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

// sortEffects covers sort forms outside the read rule: every -o output, a
// temporary directory, input lists and the --compress-program helper.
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

// uniqEffects: uniq's second operand is its output file.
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
	for _, v := range optionTargets(args, "-o", "--output") {
		a.writeEffect("Git output file", v, remote)
	}
	for _, arg := range args {
		switch arg {
		case "clean", "-D", "--delete":
			a.add(sp.SettingFileDelete, "Git deletion", "")
		case "add", "commit", "checkout", "switch", "restore", "reset", "config", "init", "merge", "rebase":
			a.add(sp.SettingFileOverwrite, "Git repository change", "")
		case "fetch", "pull", "clone", "push":
			a.add(sp.SettingNetworkAccess, "Git network operation", "")
			a.add(sp.SettingRemoteMutation, "Git may update refs or the working tree", "")
		}
	}
}

// psShowsEnvironment reports whether ps arguments ask for process
// environments: the BSD "e" keyword in an undashed group (ps e, ps eww,
// ps auxe), macOS -E, or the Linux --env spelling. A dashed -e only selects
// every process and is not an environment request, and the value that
// follows an option such as -u or -o is not a keyword group.
func psShowsEnvironment(args []string) bool {
	skip := false
	for _, arg := range args {
		if skip {
			// The value of an option such as -u alice is not a keyword group.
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

// networkValueOptions are the options of the network commands whose next
// word is a value rather than a destination.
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

// networkDestinations returns the hosts a network command contacts, as far
// as its words show them: the host of every URL, the value of --url and
// --proxy/-x (a proxy is contacted too), and every other operand that looks
// like a host name or address. Values of options that take one are
// skipped. A destination only known at run time is reported as "*".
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
		case strings.HasPrefix(arg, "@"): // dig @server
			add(destinationHost(arg[1:]))
			continue
		}
		if host := destinationHost(arg); host != "" && (strings.Contains(arg, "://") || hostLike(host)) {
			add(host)
		}
	}
	return out
}

// destinationHost extracts the host of a URL or host[:port][/path] word.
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

// hostLike reports a word that names a host: a dotted name with a letter
// in its last label, an IPv4 address, an IPv6 literal, or localhost.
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
