// Classifies log, temp, shared, untrusted, and remote paths to compute command output taint.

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

const (
	TaintLog       = "log"
	TaintTemp      = "temp"
	TaintShared    = "shared"
	TaintUntrusted = "untrusted"

	networkTaint = "shell:network"
)

var (
	logRoots  = []string{"/var/log", "/private/var/log", "/Library/Logs"}
	tempRoots = []string{"/tmp", "/var/tmp", "/dev/shm", "/private/tmp", "/private/var/tmp", "/private/dev/shm"}
)

func PathTaint(real string, extraLogDirs ...string) string {
	home, _ := osroot.Home()
	return NewPathTainter(runtime.GOOS, home, nil, extraLogDirs...).Kind(real)
}

type PathTainter struct {
	logs, untrusted []string
	temp            string
	privateTemp     string
	project         string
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
	inProject := t.project != "" && under(key, t.project)
	if !inProject && (strings.HasSuffix(base, ".log") || strings.Contains(base, ".log.")) {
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

func (x *Execution) OutputTaint() string { return x.outputTaint() }

var networkCommands = []string{"curl", "wget", "nc", "ncat", "telnet", "gh", "glab", "ssh", "scp", "sftp"}

func (x *Execution) readsNetwork() bool {
	return x.access == AccessNetwork || x.mode != projectSandbox && slices.ContainsFunc(x.assessment.executables, func(executable string) bool {
		return slices.Contains(networkCommands, commandKey(filepath.Base(executable)))
	})
}

func (x *Execution) outputTaint() string {
	if x.auto() {
		if x.readsNetwork() {
			return networkTaint
		}
	} else if x.mode == remoteRead || slices.ContainsFunc(x.assessment.executables, func(executable string) bool {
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
		if x.auto() {
			taint.project = resolvedKey(x.engine.Options.Dir)
		}
		for _, operand := range x.assessment.paths {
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

	if !x.auto() && (x.mode == approvedShell || x.mode == approvedSudo) {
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
