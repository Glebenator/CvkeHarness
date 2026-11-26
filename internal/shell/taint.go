package shell

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/glebenator/cvkeharness/internal/secrets"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

// The taint rule. A tool result is tainted (Result.Taint is set, the
// session's later approvals become Tier 2) exactly when its output carries
// content a third party can write. It is the one rule for every read path:
// file_read, file_search, log_inspect, service_inspect and the shell all
// apply it, through PathTaint for files.
//
//	source                                         tainted   label kind
//	web_search / web_fetch results                 yes       web
//	the systemd journal or service status          yes       journal
//	a file under a log directory (/var/log,         yes       log
//	  /private/var/log, /Library/Logs, the
//	  configured log_inspect root)
//	a file named *.log or *.log.* anywhere          yes       log
//	a path in /tmp, /var/tmp, /dev/shm or their      yes       temp
//	  /private aliases, in a world-writable or
//	  sticky directory, or in a group-writable
//	  OS temp directory
//	a path in a private per-user temp directory   no        (unless another
//	                                                          row applies)
//	remote output (ssh)                            yes       ssh
//	an approved shell command with a network,      yes       approved
//	  remote, unknown-command, or script effect
//	an approved, classified local command whose    no
//	  path operands match none of the rows above
//	local system-state commands that read no        no
//	  files (uname, uptime, df, pwd, id, whoami,
//	  free, date, hostname, ps)
//	reads and listings (cat, ls, stat, find, du,    no        (unless a
//	  ...) of ordinary paths outside the rows                   path operand
//	  above                                                     matches a row)
//
// For a shell pipeline the rule is applied to every path operand of every
// stage, after symlinks are resolved: a listing of /tmp is tainted (the
// names in it are third-party content), cat ./notes.txt is not.

// Taint kinds returned by PathTaint.
const (
	TaintLog  = "log"
	TaintTemp = "temp"
)

// logRoots and tempRoots are the fixed rows of the taint rule.
var (
	logRoots  = []string{"/var/log", "/private/var/log", "/Library/Logs"}
	tempRoots = []string{"/tmp", "/var/tmp", "/dev/shm", "/private/tmp", "/private/var/tmp", "/private/dev/shm"}
)

// PathTaint applies the taint rule to one resolved (symlink-free) path and
// returns its kind (TaintLog, TaintTemp) or "" for an ordinary file.
// extraLogDirs are further log directories (log_inspect's configured root).
func PathTaint(real string, extraLogDirs ...string) string {
	return pathTaint(real, make(map[string]bool), extraLogDirs...)
}

// pathTaint shares a directory cache across operands of one result. A new
// result checks current permissions again, including chmods or replacements.
func pathTaint(real string, sharedDirs map[string]bool, extraLogDirs ...string) string {
	if real == "" || !filepath.IsAbs(real) {
		return ""
	}
	clean := filepath.Clean(real)
	for _, root := range append(append([]string(nil), logRoots...), extraLogDirs...) {
		if root != "" && keyUnder(clean, filepath.Clean(root)) {
			return TaintLog
		}
	}
	base := strings.ToLower(filepath.Base(clean))
	if strings.HasSuffix(base, ".log") || strings.Contains(base, ".log.") {
		return TaintLog
	}
	for _, root := range tempRoots {
		if keyUnder(clean, root) {
			return TaintTemp
		}
	}
	// Windows file mode bits do not describe ACLs.
	if runtime.GOOS != "windows" && sharedDirectoryTree(clean, sharedDirs) {
		return TaintTemp
	}
	return ""
}

func sharedDirectoryTree(path string, cache map[string]bool) bool {
	if shared, ok := cache[path]; ok {
		return shared
	}
	info, err := os.Stat(path)
	shared := err == nil && info.IsDir() && sharedDirectory(path, info)
	if parent := filepath.Dir(path); !shared && parent != path {
		shared = sharedDirectoryTree(parent, cache)
	}
	cache[path] = shared
	return shared
}

func sharedDirectory(path string, info os.FileInfo) bool {
	mode := info.Mode()
	if mode&(os.ModeSticky|0o002) != 0 {
		return true
	}
	if ownedByCurrentUser(info) && mode.Perm()&0o022 == 0 {
		return false
	}
	if mode.Perm()&0o020 == 0 {
		return false
	}
	temp := os.TempDir()
	if real, err := filepath.EvalSymlinks(temp); err == nil {
		temp = real
	}
	return pathKey(path) == pathKey(temp)
}

// outputTaint labels shell output using the shared rule above.
func (x *Execution) outputTaint() string {
	if x.mode == remoteRead || slices.ContainsFunc(x.assessment.executables, func(executable string) bool {
		return filepath.Base(executable) == "ssh"
	}) {
		return "shell:ssh:" + secrets.Mask(x.assessment.Host)
	}

	sharedDirs := make(map[string]bool)
	for _, operand := range x.assessment.paths {
		target := cleanTarget(x.engine.Options.Dir, operand, false)
		real := x.reals[secrets.Mask(target)]
		if kind := pathTaint(real, sharedDirs); kind != "" {
			return "shell:" + kind + ":" + secrets.Mask(real)
		}
	}

	if x.mode == approvedShell || x.mode == approvedSudo {
		for _, effect := range x.assessment.Effects {
			switch effect.Setting {
			case sp.SettingUnknownCommands:
				if !x.assessment.localMutationFloor || effect.Detail != nonDirectEffect {
					return "shell:approved"
				}
			case sp.SettingNetworkAccess, sp.SettingScriptExecution:
				return "shell:approved"
			}
			if strings.HasPrefix(effect.Setting, "remote.") {
				return "shell:approved"
			}
		}
	}
	return ""
}
