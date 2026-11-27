package shell

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/glebenator/cvkeharness/internal/osroot"
	"github.com/glebenator/cvkeharness/internal/secrets"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

// The taint rule. A tool result is tainted (Result.Taint is set, the
// session's later approvals become Tier 2) when its output carries
// content a third party can write or the operator has marked untrusted. It is the one rule for every read path:
// file_read, file_search, log_inspect, service_inspect and the shell all
// apply it, through PathTaint for files.
//
//	source                                         tainted   label kind
//	web_search / web_fetch results                 yes       web
//	the systemd journal or service status          yes       journal
//	a file under a log directory (/var/log,         yes       log
//	  /private/var/log, /Library/Logs, the
//	  ~/Library/Logs, the configured log_inspect root)
//	a file named *.log or *.log.* anywhere          yes       log
//	a path in /tmp, /var/tmp, /dev/shm or their      yes       temp
//	  /private aliases, in a world-writable or
//	  sticky directory, or in a group-writable
//	  OS temp directory
//	a path in a private per-user temp directory   no        (unless another
//	                                                          row applies)
//	other-owned or group/other-writable files     yes       shared
//	  and their directory trees
//	operator-configured untrusted roots           yes       untrusted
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
	TaintLog       = "log"
	TaintTemp      = "temp"
	TaintShared    = "shared"
	TaintUntrusted = "untrusted"
)

var (
	logRoots  = []string{"/var/log", "/private/var/log", "/Library/Logs"}
	tempRoots = []string{"/tmp", "/var/tmp", "/dev/shm", "/private/tmp", "/private/var/tmp", "/private/dev/shm"}
)

// PathTaint applies the taint rule to a resolved (symlink-free) path.
func PathTaint(real string, extraLogDirs ...string) string {
	home, _ := osroot.Home()
	return NewPathTainter(runtime.GOOS, home, nil, extraLogDirs...).Kind(real)
}

// PathTainter caches ancestor checks for a single read result. Use a fresh
// instance for each result so chmods and replacements are observed.
type PathTainter struct {
	logs, untrusted []string
	temp            string
	privateTemp     string
	checked         map[string]string
	lstat           func(string) (os.FileInfo, error)
}

func NewPathTainter(goos, home string, untrusted []string, extraLogDirs ...string) *PathTainter {
	logs := append(slices.Clone(logRoots), extraLogDirs...)
	if goos == "darwin" && filepath.IsAbs(home) {
		logs = append(logs, filepath.Join(home, "Library", "Logs"))
	}
	_, privateTemp := privateTempRoot()
	return &PathTainter{
		logs: rootKeys(logs), untrusted: rootKeys(untrusted), temp: resolvedKey(osroot.TempDir()), privateTemp: privateTemp,
		checked: make(map[string]string), lstat: os.Lstat,
	}
}

func resolvedKey(path string) string {
	if real, err := filepath.EvalSymlinks(path); err == nil {
		path = real
	}
	return pathKey(filepath.Clean(path))
}

func rootKeys(paths []string) []string {
	keys := make([]string, 0, len(paths))
	for _, path := range paths {
		if !filepath.IsAbs(path) {
			continue
		}
		key := pathKey(filepath.Clean(path))
		keys = append(keys, key)
		if resolved := resolvedKey(path); resolved != key {
			keys = append(keys, resolved)
		}
	}
	return keys
}

// Kind returns the taint classification for the resolved path, or "".
// Original spellings can also match the configured untrusted roots.
func (t *PathTainter) Kind(real string, original ...string) string {
	if !filepath.IsAbs(real) {
		return ""
	}
	clean := filepath.Clean(real)
	key := pathKey(clean)
	for _, root := range t.logs {
		if under(key, root) {
			return TaintLog
		}
	}
	base := strings.ToLower(filepath.Base(clean))
	if strings.HasSuffix(base, ".log") || strings.Contains(base, ".log.") {
		return TaintLog
	}
	for _, root := range tempRoots {
		if under(key, root) && !inTempRoot(clean, t.privateTemp) {
			return TaintTemp
		}
	}
	for _, root := range t.untrusted {
		if under(key, root) {
			return TaintUntrusted
		}
		for _, path := range original {
			if filepath.IsAbs(path) && under(pathKey(filepath.Clean(path)), root) {
				return TaintUntrusted
			}
		}
	}
	// Windows file mode bits do not describe ACLs.
	if runtime.GOOS == "windows" {
		return ""
	}
	return t.writableTree(clean)
}

func (t *PathTainter) writableTree(path string) string {
	if kind, ok := t.checked[path]; ok {
		return kind
	}
	var kind string
	if info, err := t.lstat(path); err == nil {
		mode := info.Mode()
		foreign, known := foreignOwner(info)
		switch {
		case info.IsDir() && mode&(os.ModeSticky|0o002) != 0:
			kind = TaintTemp
		case known && info.IsDir() && mode.Perm()&0o020 != 0 && pathKey(path) == t.temp:
			kind = TaintTemp
		// Directory service membership can include other users' primary
		// groups. Without proving exclusivity, treat group write as shared.
		case known && (foreign || (mode&os.ModeSymlink == 0 && mode.Perm()&0o022 != 0)):
			kind = TaintShared
		}
	}
	if parent := filepath.Dir(path); kind == "" && parent != path && path != t.privateTemp {
		kind = t.writableTree(parent)
	}
	t.checked[path] = kind
	return kind
}

// OutputTaint is the taint label the execution's output will carry, as
// prepared ("" for none): callers warn before approving an action that
// would taint the session.
func (x *Execution) OutputTaint() string { return x.outputTaint() }

// outputTaint labels shell output using the shared rule above.
func (x *Execution) outputTaint() string {
	if x.mode == remoteRead || slices.ContainsFunc(x.assessment.executables, func(executable string) bool {
		return filepath.Base(executable) == "ssh"
	}) {
		return "shell:ssh:" + secrets.Mask(x.assessment.Host)
	}

	if len(x.assessment.paths) > 0 {
		goos, home := x.engine.Options.GOOS, x.engine.Options.Home
		if goos == "" {
			goos = runtime.GOOS
		}
		taint := NewPathTainter(goos, home, x.engine.Policy.UntrustedRoots())
		for _, operand := range x.assessment.paths {
			// A path the command only writes returns no content (I7c).
			if x.assessment.writeOnly(operand) {
				continue
			}
			target := cleanTarget(x.engine.Options.Dir, operand, false)
			real := x.reals[secrets.Mask(target)]
			if kind := taint.Kind(real, target); kind != "" {
				return "shell:" + kind + ":" + secrets.Mask(real)
			}
		}
	}

	if x.mode == approvedShell || x.mode == approvedSudo {
		for _, effect := range x.assessment.Effects {
			switch effect.Setting {
			case sp.SettingUnknownCommands:
				if effect.Detail == criticalMutationEffect || effect.Detail == criticalResolutionEffect ||
					(x.assessment.localMutationFloor && effect.Detail == nonDirectEffect) {
					continue
				}
				return "shell:approved"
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
