package shell

import (
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/glebenator/cvkeharness/internal/proc"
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

func rawPath(name string) bool {
	return under(filepath.ToSlash(name), "/dev") || under(filepath.ToSlash(name), "/private/dev")
}

func startupPath(name string) bool {
	s := "/" + strings.Trim(strings.ToLower(filepath.ToSlash(name)), "/") + "/"
	for _, special := range []string{
		"/.git/", "/.bashrc/", "/.bash_profile/", "/.bash_login/", "/.zshrc/", "/.zshenv/",
		"/.zprofile/", "/.zlogin/", "/.profile/", "/.config/systemd/user/", "/.local/bin/",
	} {
		if strings.Contains(s, special) {
			return true
		}
	}
	return false
}

func criticalMutation(name, home string) bool {
	s := filepath.ToSlash(name)
	if s == "/" || name == home || strings.ContainsAny(s, "*?[{}") {
		return true
	}
	for _, root := range []string{"/etc", "/private/etc", "/System", "/Library", "/Applications", "/bin", "/sbin", "/usr", "/var", "/private/var", "/boot", "/Volumes", "/proc", "/sys"} {
		if under(s, root) {
			return true
		}
	}
	return false
}

func (a *analyzer) pathEffect(setting, detail, value string, remote bool) {
	target := cleanTarget(a.opts.Dir, value, remote)
	a.add(setting, detail, target)
	a.inspectPath(value, remote)
	if target != "" && setting != sp.SettingReadCommands && a.policy.Bool(sp.SettingProtectCritical) && criticalMutation(target, a.opts.Home) {
		a.unknown("mutation targets a critical or unstable path")
	}
}

func (a *analyzer) inspectPath(value string, remote bool) {
	target := cleanTarget(a.opts.Dir, value, remote)
	if target == "" {
		return
	}
	if !remote {
		a.result.paths = append(a.result.paths, value)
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

func deniedPath(target string, opts Options, protectCritical bool) bool {
	// procfs includes environment, memory and inherited descriptor aliases.
	if under(filepath.ToSlash(target), "/proc") || under(filepath.ToSlash(target), "/sys") {
		return true
	}
	if protectCritical && startupPath(target) {
		return true
	}
	// Protected matching is lexical here, including for remote paths.
	_, denied := opts.Protected.Denied(target)
	return denied
}

func (a *analyzer) command(argv []string, remote bool, depth int) (bool, bool) {
	if len(argv) == 0 || argv[0] == "" || depth > 6 {
		a.unknown("unresolved command or wrapper target")
		return false, false
	}
	base := baseName(argv[0], remote)
	args := argv[1:]
	if !remote {
		a.result.executables = append(a.result.executables, argv[0])
	}

	if !filepath.IsAbs(base) && proc.IsPrivilegeLauncher(base) {
		if !remote {
			a.result.localPrivilege = true
		}
		a.add(sp.SettingPrivilegeEscalation, base+" privilege launcher", "")
		a.wrapper(base, args, remote, depth)
		return false, false
	}
	if base == "ssh" && !remote {
		return a.ssh(args, depth), true
	}
	if operands, ok := readOperands(base, args); ok {
		if !remote {
			if len(operands) == 0 {
				a.add(sp.SettingReadCommands, base+" read", "")
			}
			for _, operand := range operands {
				a.pathEffect(sp.SettingReadCommands, base+" read", operand, false)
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
	a.otherCommand(base, args, remote, depth)
	return false, false
}

func (a *analyzer) otherCommand(base string, args []string, remote bool, depth int) {
	targets := looseOperands(args)
	first := ""
	if len(targets) > 0 {
		first = targets[0]
	}
	switch base {
	case "find":
		a.findEffects(args, remote, depth)
	case "sort":
		if value, ok := optionTarget(args, "-o", "--output"); ok {
			a.writeEffect("sort output file", value, remote)
		} else {
			a.unknown("unrecognized sort options")
		}
	case "git":
		a.gitEffects(args, remote)
	case "rm", "unlink", "rmdir", "shred":
		a.pathEffects(sp.SettingFileDelete, base+" deletion", targets, remote)
	case "cp", "mv", "install", "ln", "tee", "touch", "mkdir", "truncate":
		if value, ok := optionTarget(args, "-t", "--target-directory"); ok {
			targets = append(targets, value)
		}
		for i, value := range targets {
			if base == "mv" && i < len(targets)-1 {
				a.pathEffect(sp.SettingFileDelete, "move removes source path", value, remote)
			}
			a.inspectPath(value, remote)
			if base == "cp" && len(targets) > 1 && i < len(targets)-1 {
				a.pathEffect(sp.SettingReadCommands, "copy source", value, remote)
			}
		}
		setting := sp.SettingFileOverwrite
		if base == "tee" && slices.ContainsFunc(args, func(s string) bool { return s == "-a" || s == "--append" }) {
			setting = sp.SettingFileAppend
		}
		if base == "mkdir" {
			setting = sp.SettingFileCreate
		}
		if base == "cp" && len(targets) > 1 {
			targets = targets[len(targets)-1:]
		}
		a.pathEffects(setting, base+" filesystem change", targets, remote)
		if setting != sp.SettingFileCreate {
			a.pathEffects(sp.SettingFileCreate, base+" may create a file", targets, remote)
		}
	case "dd":
		for _, arg := range args {
			key, value, ok := strings.Cut(arg, "=")
			if ok && key == "of" {
				a.writeEffect("dd output", value, remote)
			}
			if ok && key == "if" {
				a.pathEffect(sp.SettingReadCommands, "dd input", value, remote)
			}
		}
		a.unknown("dd requires operator review")
	case "mount", "umount", "mkfs", "wipefs", "fdisk", "parted":
		a.add(sp.SettingRawDeviceAccess, base+" device operation", first)
	case "chmod", "chown", "chgrp", "setfacl", "dscl", "useradd", "userdel", "usermod":
		a.pathEffects(sp.SettingPrivilegeEscalation, base+" permission or identity change", targets, remote)
	case "systemctl", "journalctl", "service", "launchctl":
		a.add(sp.SettingServiceChanges, "service or journal operation", first)
		if slices.ContainsFunc(args, func(s string) bool { return strings.HasPrefix(s, "--vacuum") }) {
			a.add(sp.SettingFileDelete, "journal retention deletion", "")
		}
	case "apt", "apt-get", "dnf", "yum", "apk", "brew", "pip", "pip3", "npm", "pnpm", "yarn", "gem", "cargo":
		a.add(sp.SettingPackageChanges, base+" package operation", first)
		a.add(sp.SettingNetworkAccess, "package registry access", "")
	case "curl", "wget", "ping", "traceroute", "dig", "nslookup", "nc", "ncat", "telnet":
		a.add(sp.SettingNetworkAccess, base+" outbound access", "")
		if base == "curl" || base == "wget" {
			a.add(sp.SettingRemoteMutation, base+" may issue a mutating request", "")
			if v, ok := optionTarget(args, "-o", "--output"); ok {
				a.writeEffect("download output", v, remote)
			}
		}
	case "ssh", "scp", "sftp", "rsync":
		a.add(sp.SettingRemoteMutation, base+" remote transport", first)
		if base == "rsync" && slices.ContainsFunc(args, func(s string) bool { return strings.HasPrefix(s, "--delete") }) {
			a.add(sp.SettingFileDelete, "rsync deletes destination entries", "")
		}
	case "aws", "az", "gcloud", "terraform", "tofu", "kubectl", "helm":
		a.add(sp.SettingNetworkAccess, "remote control-plane operation", "")
		a.add(sp.SettingCloudChanges, base+" may change cloud state", first)
		if base == "kubectl" || base == "helm" {
			a.add(sp.SettingContainerChanges, "cluster workload operation", first)
		}
	case "docker", "podman", "nerdctl":
		a.add(sp.SettingContainerChanges, base+" container operation", first)
		if slices.ContainsFunc(args, func(s string) bool { return s == "rm" || s == "rmi" || s == "prune" }) {
			a.add(sp.SettingFileDelete, "container storage deletion", "")
		}
	case "psql", "mysql", "sqlite3":
		a.add(sp.SettingScriptExecution, base+" database interpreter", "")
		q := strings.ToLower(strings.Join(args, " "))
		for _, verb := range []string{"drop ", "delete ", "truncate ", "alter "} {
			if strings.Contains(q, verb) {
				a.add(sp.SettingDatabaseDestructive, "destructive database statement", "")
				break
			}
		}
	case "crontab", "at", "atq", "atrm", "systemd-run":
		a.add(sp.SettingScheduledChanges, "scheduled-work operation", "")
	case "env", "command", "exec", "nohup", "xargs", "busybox", "toybox", "time", "nice":
		a.wrapper(base, args, remote, depth)
	case "sh", "bash", "dash", "ksh", "zsh", "fish":
		a.add(sp.SettingScriptExecution, "shell interpreter", "")
		if body, ok := optionTarget(args, "-c", "--command"); ok {
			a.source(body, remote, depth+1)
		} else {
			a.unknown("opaque shell code")
		}
	default:
		a.unknown("unclassified command or options for " + base)
		if base == "sed" || base == "awk" || base == "perl" || base == "ruby" || base == "node" || strings.HasPrefix(base, "python") {
			a.add(sp.SettingScriptExecution, base+" interpreter", "")
			for _, marker := range []string{"os.remove", "os.unlink", "shutil.rmtree", "fs.unlink", "fs.rmSync", "unlink("} {
				if strings.Contains(strings.Join(args, " "), marker) {
					a.add(sp.SettingFileDelete, "script includes deletion primitive", "")
				}
			}
			if base == "sed" && slices.ContainsFunc(args, func(s string) bool {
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
			a.inspectPath(arg, remote)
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

func optionTarget(args []string, short, long string) (string, bool) {
	for i, arg := range args {
		switch {
		case arg == "--":
			return "", false
		case arg == short || arg == long:
			if i+1 < len(args) {
				return args[i+1], true
			}
		case strings.HasPrefix(arg, long+"="):
			return arg[len(long)+1:], true
		case strings.HasPrefix(arg, short) && len(arg) > len(short):
			return arg[len(short):], true
		}
	}
	return "", false
}

func (a *analyzer) findEffects(args []string, remote bool, depth int) {
	var roots []string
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
			a.command(args[i+1:j], remote, depth+1)
			i = j
		case "-name", "-iname", "-path", "-ipath", "-regex", "-iregex", "-type", "-maxdepth", "-mindepth":
			i++
		}
	}
}

func (a *analyzer) wrapper(base string, args []string, remote bool, depth int) {
	a.unknown(base + " wraps a command")
	if depth > 6 {
		return
	}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			a.command(args[i+1:], remote, depth+1)
			return
		}
		if (base == "su" || base == "runuser") && (arg == "-c" || arg == "--command") && i+1 < len(args) {
			a.source(args[i+1], remote, depth+1)
			return
		}
		if strings.HasPrefix(arg, "-") {
			if wrapperValue(base, arg) && i+1 < len(args) {
				i++
			}
			continue
		}
		if (base == "env" || base == "sudo") && strings.Contains(arg, "=") {
			continue
		}
		if base == "su" || base == "runuser" {
			// su may take a username before the command option.
			continue
		}
		if base == "xargs" {
			a.add(sp.SettingScriptExecution, "xargs launches a nested command", "")
		}
		a.command(args[i:], remote, depth+1)
		return
	}
}

func wrapperValue(base, arg string) bool {
	switch base {
	case "sudo", "doas":
		return slices.Contains([]string{"-u", "-g", "-C", "-D", "-R", "-T", "-U", "-p", "-h", "--user", "--group", "--chdir", "--chroot", "--host", "--prompt"}, arg)
	case "env":
		return slices.Contains([]string{"-u", "-C", "-S", "--unset", "--chdir", "--split-string"}, arg)
	case "xargs":
		return slices.Contains([]string{"-a", "-d", "-E", "-I", "-L", "-n", "-P", "-s", "--arg-file", "--delimiter", "--eof", "--replace", "--max-lines", "--max-args", "--max-procs", "--max-chars"}, arg)
	case "nice":
		return arg == "-n" || arg == "--adjustment"
	case "exec":
		return arg == "-a"
	default:
		return false
	}
}

func (a *analyzer) gitEffects(args []string, remote bool) {
	a.unknown("Git verb or options are outside the hermetic read subset")
	if v, ok := optionTarget(args, "-C", "--directory"); ok {
		a.inspectPath(v, remote)
	}
	if v, ok := optionTarget(args, "-o", "--output"); ok {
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
