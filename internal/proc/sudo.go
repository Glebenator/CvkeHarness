package proc

import (
	"bytes"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

// ErrSudoPassword is returned when sudo needed a password or a terminal.
// Children run without a TTY (Setsid), so sudo can only use NOPASSWD rules.
var ErrSudoPassword = errors.New("sudo needs a password, but commands run non-interactively " +
	"(sudo -n): add a NOPASSWD sudoers rule for this command or run it yourself")

// ErrSudoDenied is returned by SudoArgv for a sudo form that is never run.
var ErrSudoDenied = errors.New("proc: sudo invocation denied")

// sudo options that take a value, short and long.
var (
	sudoShortArg = "CDghprRtTUu"
	sudoLongArg  = map[string]bool{
		"close-from": true, "chdir": true, "group": true, "host": true,
		"prompt": true, "chroot": true, "role": true, "type": true,
		"command-timeout": true, "other-user": true, "user": true,
	}
	sudoShortFlag = "EHKPklnv"
	sudoLongFlag  = map[string]bool{
		"preserve-env": true, "set-home": true, "remove-timestamp": true,
		"preserve-groups": true, "reset-timestamp": true, "list": true,
		"non-interactive": true, "validate": true,
	}
	// Denied: -S/-A read a password, -e edits via an interactive editor,
	// -s/-i turn argv into a shell command line, -b detaches from the
	// process group.
	sudoDenied = map[string]string{
		"S": "reads a password from stdin", "stdin": "reads a password from stdin",
		"A": "uses an askpass helper", "askpass": "uses an askpass helper",
		"e": "starts an interactive editor", "edit": "starts an interactive editor",
		"s": "runs a shell", "shell": "runs a shell",
		"i": "runs a login shell", "login": "runs a login shell",
		"b": "detaches from the process group", "background": "detaches from the process group",
	}
)

// SudoArgv validates a sudo invocation and makes it non-interactive. If
// argv[0] is not sudo it is returned unchanged. Tier A never runs sudo.
// Otherwise -n is inserted after argv[0] unless already present, and forms
// that prompt, spawn a shell or detach are rejected.
func SudoArgv(tier Tier, argv []string) ([]string, error) {
	if len(argv) == 0 {
		return argv, nil
	}
	base := filepath.Base(argv[0])
	if base == "sudoedit" {
		return nil, fmt.Errorf("%w: sudoedit starts an interactive editor", ErrSudoDenied)
	}
	if !isSudo(argv[0]) {
		return argv, nil
	}
	if tier != TierB {
		return nil, fmt.Errorf("%w: sudo is only allowed in Tier B", ErrSudoDenied)
	}
	deny := func(opt, why string) error {
		return fmt.Errorf("%w: %s %s", ErrSudoDenied, opt, why)
	}
	hasN := false
	for i := 1; i < len(argv); i++ {
		a := argv[i]
		if a == "--" || !strings.HasPrefix(a, "-") || a == "-" {
			break
		}
		if long, ok := strings.CutPrefix(a, "--"); ok {
			name, _, hasVal := strings.Cut(long, "=")
			switch {
			case sudoDenied[name] != "":
				return nil, deny(a, sudoDenied[name])
			case name == "non-interactive":
				hasN = true
			case sudoLongArg[name]:
				if !hasVal {
					i++
				}
			case sudoLongFlag[name]:
			default:
				return nil, deny(a, "is not a recognised option")
			}
			continue
		}
		cluster := a[1:]
		for j := 0; j < len(cluster); j++ {
			c := cluster[j : j+1]
			switch {
			case sudoDenied[c] != "":
				return nil, deny("-"+c, sudoDenied[c])
			case c == "n":
				hasN = true
			case strings.Contains(sudoShortArg, c):
				if j == len(cluster)-1 {
					i++ // value is the next argument
				}
				j = len(cluster) // rest of cluster is the value
			case strings.Contains(sudoShortFlag, c):
			default:
				return nil, deny("-"+c, "is not a recognised option")
			}
		}
	}
	if hasN {
		return argv, nil
	}
	out := make([]string, 0, len(argv)+1)
	out = append(out, argv[0], "-n")
	return append(out, argv[1:]...), nil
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
