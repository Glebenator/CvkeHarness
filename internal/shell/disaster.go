// Recognises disk erasure and changes that would wipe the home, project or system folders.

package shell

import (
	"path"
	"path/filepath"
	"slices"
	"strings"

	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

const (
	diskEraseEffect    = "diskutil erases a disk or volume"
	outputWriteEffect  = "output redirection may overwrite"
	harnessFolder      = ".cvkeharness"
	harnessResolved    = "path resolves into ~/" + harnessFolder
	diskErasureReason  = "it would erase a disk or volume"
	harnessReason      = "it touches the harness's own files in ~/" + harnessFolder
	wipesFolderMessage = "it would delete, move or overwrite "
)

var (
	homeFolders   = []string{"Documents", "Desktop", "Downloads", "Pictures", "Music", "Movies", "Library"}
	systemFolders = []string{"/etc", "/private", "/system", "/library", "/applications", "/bin", "/sbin", "/usr", "/var", "/boot",
		"/dev", "/volumes", "/proc", "/sys", "/opt", "/srv", "/root", "/home", "/users", "/run", "/lib", "/lib32", "/lib64", "/libx32"}
	deviceStreams  = []string{"/dev/null", "/dev/zero", "/dev/random", "/dev/urandom", "/dev/tty", "/dev/stdin", "/dev/stdout", "/dev/stderr"}
	eraseEffects   = []string{diskEraseEffect, "mkfs device operation", "wipefs device operation"}
	placesInFolder = []string{"cp filesystem change", "mv filesystem change", "install filesystem change", "ln filesystem change", "touch filesystem change"}
)

func Disaster(effects []sp.Effect, home, dir string) string {
	harness := ""
	if home != "" {
		harness = filepath.Join(home, harnessFolder)
	}
	for _, e := range effects {
		if e.Setting == sp.SettingRawDeviceAccess && slices.Contains(eraseEffects, e.Detail) {
			return diskErasureReason
		}
		if e.Detail == harnessResolved || strings.HasPrefix(e.Detail, harnessResolved+"/") {
			return harnessReason
		}
		target := e.Target
		if home != "" && (target == "~" || strings.HasPrefix(target, "~/")) {
			target = home + target[1:]
		}
		if !filepath.IsAbs(target) {
			continue
		}
		target = filepath.Clean(target)
		if harness != "" && keyUnder(target, harness) {
			return harnessReason
		}
		if !filesystemChange(e.Setting) {
			continue
		}
		if rawPath(target) && !deviceStream(target) {
			return diskErasureReason
		}
		if name := wipedFolder(e, target, home, dir); name != "" {
			return wipesFolderMessage + name
		}
	}
	return ""
}

func deviceStream(target string) bool {
	key := strings.TrimPrefix(pathKey(target), "/private")
	return slices.Contains(deviceStreams, key) || under(key, "/dev/fd") || under(key, "/dev/shm")
}

func wipedFolder(e sp.Effect, target, home, dir string) string {
	deletes := e.Setting == sp.SettingFileDelete
	if !deletes && (e.Setting != sp.SettingFileOverwrite || slices.Contains(placesInFolder, e.Detail)) {
		return ""
	}
	if name := vitalFolder(target, home); name != "" {
		return name
	}
	if filepath.IsAbs(dir) && (pathKey(target) == pathKey(dir) || deletes && keyUnder(dir, target)) {
		return "the project folder"
	}
	parent, base := path.Split(pathKey(target))
	if strings.ContainsAny(base, "*?[") && (deletes || e.Detail != outputWriteEffect) {
		if name := vitalFolder(path.Clean(parent), home); name != "" {
			return "everything in " + name
		}
	}
	return ""
}

func vitalFolder(name, home string) string {
	key := pathKey(filepath.Clean(name))
	if key == "/" || filepath.Dir(name) == name {
		return "the root folder"
	}
	if home != "" {
		if key == pathKey(home) {
			return "the home folder"
		}
		if keyUnder(home, name) {
			return "a folder that contains the home folder"
		}
		for _, folder := range homeFolders {
			if key == pathKey(filepath.Join(home, folder)) {
				return "~/" + folder
			}
		}
	}
	if slices.Contains(systemFolders, key) {
		return "the system folder " + key
	}
	return ""
}

func (a *analyzer) diskutilEffects(args []string) {
	words := strings.Fields(strings.ToLower(strings.Join(args, " ")))
	if len(words) > 0 && words[0] == "quiet" {
		words = words[1:]
	}
	apfs := len(words) > 0 && words[0] == "apfs"
	if apfs {
		words = words[1:]
	}
	verb := ""
	if len(words) > 0 {
		verb = words[0]
	}
	switch {
	case !apfs && (verb == "list" || verb == "info"):
		a.add(sp.SettingReadCommands, "diskutil read", "")
	case strings.HasPrefix(verb, "erase"), verb == "partitiondisk", verb == "zerodisk", verb == "secureerase", apfs && verb == "deletecontainer":
		a.add(sp.SettingRawDeviceAccess, diskEraseEffect, "")
	default:
		a.add(sp.SettingRawDeviceAccess, "diskutil device operation", "")
	}
}
