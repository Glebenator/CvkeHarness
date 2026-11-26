package proc

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// ErrSudoPassword is returned when sudo needed a password or a terminal.
// Children run without a TTY (Setsid), so sudo can only use NOPASSWD rules.
var ErrSudoPassword = errors.New("sudo needs a password, but commands run non-interactively " +
	"(sudo -n): add a NOPASSWD sudoers rule for this command or run it yourself")

// ErrPrivilegeDenied is returned when a stage would run a privilege
// launcher that proc never starts itself: any launcher outside Tier B, and
// every launcher other than sudo always (callers escalate those to the
// operator as a typed decision instead).
var ErrPrivilegeDenied = errors.New("proc: privilege launcher refused")

// ErrSudoDenied is returned for a sudo invocation outside the accepted
// grammar (see SudoArgv). It wraps ErrPrivilegeDenied.
var ErrSudoDenied = fmt.Errorf("%w: sudo invocation denied", ErrPrivilegeDenied)

// privilegeLaunchers are matched against launcherName of the base name:
// programs that run a command or shell as another user or group. runuser
// (util-linux su for root), sg and newgrp (setgid group switch), ksu
// (Kerberos su) and pfexec (Solaris/illumos profiles) were missing in the
// S1-09 review.
var privilegeLaunchers = []string{"sudo", "sudoedit", "doas", "su", "runuser", "pkexec", "run0", "runas",
	"sg", "newgrp", "ksu", "pfexec"}

// IsPrivilegeLauncher reports whether path names a privilege launcher
// (see privilegeLaunchers): by base name, ignoring
// case and a Windows .exe/.com suffix, by the base name of its symlink
// target, and, for a setuid file under another name, by identity with a
// launcher in TrustedPath (a hard link). It is the check the shell
// classifier (S1-09) and launch enforcement share.
func IsPrivilegeLauncher(path string) bool {
	if isLauncherName(filepath.Base(path)) {
		return true
	}
	if !filepath.IsAbs(path) {
		return false
	}
	if real, err := filepath.EvalSymlinks(path); err == nil && isLauncherName(filepath.Base(real)) {
		return true
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode()&(fs.ModeSetuid|fs.ModeSetgid) == 0 {
		return false
	}
	for _, dir := range trustedPath() {
		for _, name := range privilegeLaunchers {
			for _, c := range candidates(filepath.Join(dir, name)) {
				if li, err := os.Stat(c); err == nil && os.SameFile(fi, li) {
					return true
				}
			}
		}
	}
	return false
}

func isLauncherName(base string) bool {
	n := launcherName(base)
	for _, l := range privilegeLaunchers {
		if n == l {
			return true
		}
	}
	return false
}

// pinnedSudo returns the one sudo binary proc will run: the first
// TrustedPath entry named sudo that Resolve judges SystemOwned. Tests
// replace it.
var pinnedSudo = func() (string, error) {
	for _, dir := range trustedPath() {
		r, err := Resolve(filepath.Join(dir, "sudo"))
		if err == nil && r.SystemOwned {
			return r.Path, nil
		}
	}
	return "", fmt.Errorf("%w: no root-owned sudo in the trusted PATH", ErrSudoDenied)
}

// checkPrivilege is the launch-time rule applied by Start and Run.
func checkPrivilege(tier Tier, cmd *exec.Cmd) error {
	if !IsPrivilegeLauncher(cmd.Path) {
		return nil
	}
	if !isSudo(cmd.Path) {
		return fmt.Errorf("%w: %s (escalate to the operator)", ErrPrivilegeDenied, cmd.Path)
	}
	if tier != TierB {
		return fmt.Errorf("%w: sudo is only allowed in Tier B", ErrSudoDenied)
	}
	argv := []string{cmd.Path}
	if len(cmd.Args) > 1 {
		argv = append(argv, cmd.Args[1:]...)
	}
	_, hasN, err := parseSudo(argv)
	if err != nil {
		return err
	}
	if !hasN {
		return fmt.Errorf("%w: -n is required (use SudoArgv)", ErrSudoDenied)
	}
	return nil
}

// sudoDenied explains common rejected options; anything not explicitly
// allowed is rejected, these just get a better message.
var sudoDenied = map[string]string{
	"S": "reads a password from stdin", "stdin": "reads a password from stdin",
	"A": "uses an askpass helper", "askpass": "uses an askpass helper",
	"E": "preserves the caller's environment", "preserve-env": "preserves the caller's environment",
	"s": "runs a shell", "shell": "runs a shell",
	"i": "runs a login shell", "login": "runs a login shell",
	"e": "starts an interactive editor", "edit": "starts an interactive editor",
	"l": "lists privileges", "list": "lists privileges",
	"v": "validates credentials", "validate": "validates credentials",
	"k": "edits the credential cache", "reset-timestamp": "edits the credential cache",
	"K": "edits the credential cache", "remove-timestamp": "edits the credential cache",
	"b": "detaches from the process group", "background": "detaches from the process group",
	"C": "changes the descriptors the command inherits", "close-from": "changes the descriptors the command inherits",
	"h": "selects a host or prints help", "host": "selects a host", "help": "prints help",
	"p": "sets a password prompt", "prompt": "sets a password prompt",
	"T": "sets a command timeout", "command-timeout": "sets a command timeout",
}

// parseSudo checks argv against the one accepted sudo grammar and returns
// the index of the command and whether -n was given:
//
//	PINNED_SUDO [-n | -u USER | -g GROUP | --non-interactive | --user[=]USER | --group[=]GROUP]... [--] /ABS/COMMAND [ARG...]
//
// Short flags may be combined only from n, u and g, with u or g last (its
// value is the next argument). VAR=value assignments, a missing command (an
// implied shell) and a command that is itself a privilege launcher or env
// are rejected.
func parseSudo(argv []string) (cmdIdx int, hasN bool, err error) {
	deny := func(format string, a ...any) (int, bool, error) {
		return 0, false, fmt.Errorf("%w: "+format, append([]any{ErrSudoDenied}, a...)...)
	}
	pinned, err := pinnedSudo()
	if err != nil {
		return 0, false, err
	}
	if len(argv) == 0 || argv[0] != pinned {
		return deny("only %s may be run (got %q)", pinned, argv[0])
	}
	why := func(opt string) string {
		if r := sudoDenied[opt]; r != "" {
			return r
		}
		return "is not allowed"
	}
	i := 1
	value := func(opt string) (bool, error) {
		if i+1 >= len(argv) {
			return false, fmt.Errorf("%w: %s needs a value", ErrSudoDenied, opt)
		}
		i++
		if !validSudoName(argv[i]) {
			return false, fmt.Errorf("%w: %s %q is not a plain user/group name", ErrSudoDenied, opt, argv[i])
		}
		return true, nil
	}
parse:
	for ; i < len(argv); i++ {
		a := argv[i]
		switch {
		case a == "--":
			i++
			break parse
		case strings.HasPrefix(a, "--"):
			name, val, hasVal := strings.Cut(a[2:], "=")
			switch name {
			case "non-interactive":
				if hasVal {
					return deny("%s takes no value", a)
				}
				hasN = true
			case "user", "group":
				if hasVal {
					if !validSudoName(val) {
						return deny("%s is not a plain user/group name", a)
					}
				} else if _, err := value(a); err != nil {
					return 0, false, err
				}
			default:
				if strings.HasPrefix(name, "preserve-env") {
					return deny("%s %s", a, sudoDenied["preserve-env"])
				}
				return deny("%s %s", a, why(name))
			}
		case strings.HasPrefix(a, "-") && len(a) > 1:
			cluster := a[1:]
			for j := 0; j < len(cluster); j++ {
				c := cluster[j : j+1]
				switch {
				case c == "n":
					hasN = true
				case (c == "u" || c == "g") && j == len(cluster)-1:
					if _, err := value("-" + c); err != nil {
						return 0, false, err
					}
				case c == "u" || c == "g":
					return deny("-%s must be followed by a separate value (got %s)", c, a)
				default:
					return deny("-%s %s", c, why(c))
				}
			}
		case a == "-":
			return deny("bare - is not allowed")
		default:
			break parse
		}
	}
	if i >= len(argv) {
		return deny("a command is required (sudo without one runs a shell)")
	}
	cmd := argv[i]
	switch {
	case strings.Contains(cmd, "="):
		return deny("%s: VAR=value assignments are not allowed", cmd)
	case !filepath.IsAbs(cmd) || filepath.Clean(cmd) != cmd:
		return deny("command %q must be a clean absolute path (use SudoArgv to resolve it)", cmd)
	case IsPrivilegeLauncher(cmd) || launcherName(filepath.Base(cmd)) == "env":
		return deny("nested launcher %s", cmd)
	}
	return i, hasN, nil
}

func validSudoName(s string) bool {
	if s == "" || s[0] == '-' {
		return false
	}
	for _, c := range s {
		ok := c == '_' || c == '.' || c == '-' || c == '#' || c == '$' ||
			(c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if !ok {
			return false
		}
	}
	return true
}

// SudoArgv normalizes and validates an invocation before it is built into
// an exec.Cmd. If argv[0] is not a privilege launcher argv is returned
// unchanged. Otherwise only Tier B sudo is accepted: a bare "sudo" becomes
// the pinned system sudo (a sudo at any other path is refused), -n is
// inserted after it unless present, a bare command name is resolved
// through LookPath, and the result must match the grammar enforced at
// launch (see parseSudo): optional -u USER / -g GROUP, optional --, then
// an absolute command that is not itself a launcher.
func SudoArgv(tier Tier, argv []string) ([]string, error) {
	if len(argv) == 0 || !IsPrivilegeLauncher(argv[0]) {
		return argv, nil
	}
	if !isSudo(argv[0]) {
		return nil, fmt.Errorf("%w: %s (escalate to the operator)", ErrPrivilegeDenied, argv[0])
	}
	if tier != TierB {
		return nil, fmt.Errorf("%w: sudo is only allowed in Tier B", ErrSudoDenied)
	}
	pinned, err := pinnedSudo()
	if err != nil {
		return nil, err
	}
	out := append([]string(nil), argv...)
	if out[0] == "sudo" {
		out[0] = pinned
	}
	if !hasSudoN(out) {
		out = append([]string{out[0], "-n"}, out[1:]...)
	}
	if i := sudoCommandIndex(out); i > 0 && !strings.ContainsAny(out[i], "/\\=") {
		abs, err := LookPath(out[i])
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrSudoDenied, err)
		}
		out[i] = abs
	}
	if _, _, err := parseSudo(out); err != nil {
		return nil, err
	}
	return out, nil
}

// hasSudoN reports whether the option section contains -n.
func hasSudoN(argv []string) bool {
	for i := 1; i < len(argv); i++ {
		a := argv[i]
		switch {
		case a == "--" || !strings.HasPrefix(a, "-") || a == "-":
			return false
		case a == "--non-interactive":
			return true
		case a == "--user" || a == "--group":
			i++
		case !strings.HasPrefix(a, "--"):
			if strings.Contains(a[1:], "n") && strings.Trim(a[1:], "nug") == "" {
				return true
			}
			if strings.HasSuffix(a, "u") || strings.HasSuffix(a, "g") {
				i++
			}
		}
	}
	return false
}

// sudoCommandIndex finds the command word with the grammar's option rules,
// or -1. It does not validate.
func sudoCommandIndex(argv []string) int {
	for i := 1; i < len(argv); i++ {
		a := argv[i]
		switch {
		case a == "--":
			if i+1 < len(argv) {
				return i + 1
			}
			return -1
		case a == "--user" || a == "--group":
			i++
		case strings.HasPrefix(a, "--"):
		case strings.HasPrefix(a, "-") && len(a) > 1:
			if strings.HasSuffix(a, "u") || strings.HasSuffix(a, "g") {
				i++
			}
		default:
			return i
		}
	}
	return -1
}

// SudoFailure maps sudo's stderr to ErrSudoPassword when sudo refused to
// prompt, and returns nil for any other failure.
func SudoFailure(stderr []byte) error {
	s := bytes.ToLower(stderr)
	for _, m := range []string{"a password is required", "a terminal is required", "no tty present"} {
		if bytes.Contains(s, []byte(m)) {
			return ErrSudoPassword
		}
	}
	return nil
}
