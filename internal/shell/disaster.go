// Recognises disk erasure and changes that would wipe the home, project or system folders.

package shell

import (
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

const (
	diskEraseEffect      = "diskutil erases a disk or volume"
	outputWriteEffect    = "output redirection may overwrite"
	filteredDeleteEffect = "find deletes only paths that match a filter"
	harnessFolder        = ".cvkeharness"
	harnessResolved      = "path resolves into ~/" + harnessFolder
	diskErasureReason    = "it would erase a disk or volume"
	harnessReason        = "it touches the harness's own files in ~/" + harnessFolder
	wipesFolderMessage   = "it would delete, move or overwrite "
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
		for _, target := range spellings(filepath.Clean(target)) {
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
	}
	return ""
}

func spellings(target string) []string {
	parent, ok := realPath(filepath.Dir(target))
	if !ok {
		return []string{target}
	}
	return []string{target, filepath.Join(parent, filepath.Base(target))}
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
	if e.Detail != filteredDeleteEffect && filepath.IsAbs(dir) && (pathKey(target) == pathKey(dir) || deletes && keyUnder(dir, target)) {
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

type findReach int

const (
	findNone findReach = iota
	findSome
	findAll
)

type findExpr struct {
	args, roots []string
	unsafe      bool
	deletes     bool
}

var findArity = map[string]int{
	"-name": 1, "-iname": 1, "-path": 1, "-ipath": 1, "-regex": 1, "-iregex": 1, "-newer": 1, "-empty": 0,
	"-type": 1, "-maxdepth": 1, "-mindepth": 1, "-mtime": 1, "-mmin": 1, "-atime": 1, "-ctime": 1, "-size": 1,
	"-user": 1, "-group": 1, "-perm": 1, "-depth": 0, "-xdev": 0, "-mount": 0,
	"-print": 0, "-print0": 0, "-ls": 0, "-printf": 1, "-prune": 0, "-delete": 0,
}

func findFilters(roots, args []string) bool {
	p := findExpr{args: args, roots: roots}
	p.list(findAll)
	return p.deletes && !p.unsafe && len(p.args) == 0
}

func (p *findExpr) next(words ...string) bool {
	if len(p.args) == 0 || !slices.Contains(words, p.args[0]) {
		return false
	}
	p.args = p.args[1:]
	return true
}

func (p *findExpr) list(in findReach) (yes, no findReach) {
	yes, no = p.or(in)
	for p.next(",") {
		yes, no = p.or(in)
	}
	return yes, no
}

func (p *findExpr) or(in findReach) (yes, no findReach) {
	yes, no = p.and(in)
	for p.next("-o", "-or") {
		var more findReach
		more, no = p.and(no)
		yes = max(yes, more)
	}
	return yes, no
}

func (p *findExpr) and(in findReach) (yes, no findReach) {
	yes, no = p.term(in)
	for !p.unsafe && len(p.args) > 0 && !slices.Contains([]string{"-o", "-or", ",", ")"}, p.args[0]) {
		p.next("-a", "-and")
		var less findReach
		yes, less = p.term(yes)
		no = max(no, less)
	}
	return yes, no
}

func (p *findExpr) term(in findReach) (yes, no findReach) {
	switch {
	case p.next("!", "-not"):
		yes, no = p.term(in)
		return no, yes
	case p.next("("):
		yes, no = p.list(in)
		p.unsafe = p.unsafe || !p.next(")")
		return yes, no
	case p.next("-exec", "-execdir", "-ok", "-okdir"):
		end := slices.IndexFunc(p.args, func(s string) bool { return s == ";" || s == "+" })
		p.unsafe = p.unsafe || end < 0
		p.args = p.args[end+1:]
		return in, in
	}
	if len(p.args) == 0 {
		p.unsafe = true
		return in, in
	}
	test := p.args[0]
	count, known := findArity[test]
	if !known || len(p.args) <= count {
		p.unsafe = true
		return in, in
	}
	value := ""
	if count == 1 {
		value = p.args[1]
	}
	p.args = p.args[1+count:]
	if test == "-delete" {
		p.deletes = true
		p.unsafe = p.unsafe || in == findAll
	}
	if p.restricts(test, value) {
		return min(in, findSome), in
	}
	return in, in
}

func (p *findExpr) restricts(test, value string) bool {
	switch test {
	case "-empty":
		return true
	case "-name", "-iname", "-newer":
		return narrows(globPattern(value), value, test == "-iname", []string{""})
	case "-path", "-ipath":
		return narrows(globPattern(value), value, test == "-ipath", pathPrefixes(p.roots))
	case "-regex", "-iregex":
		plain := strings.ReplaceAll(value, `\.`, "")
		return !strings.ContainsAny(plain, `\|(){}`) && narrows(value, value, test == "-iregex", pathPrefixes(p.roots))
	}
	return false
}

func pathPrefixes(roots []string) []string {
	var out []string
	for _, root := range roots {
		out = append(out, root+"/", strings.TrimRight(root, "/")+"/", root+"/zqxj/")
	}
	return out
}

func narrows(pattern, value string, fold bool, prefixes []string) bool {
	if value == "" || strings.Contains(value, dynMark) {
		return false
	}
	flags := "(?s)"
	if fold {
		flags = "(?si)"
	}
	re, err := regexp.Compile(flags + "^(?:" + pattern + ")$")
	if err != nil {
		return false
	}
	for _, prefix := range prefixes {
		for _, name := range []string{"zqxj", ".zqxj", "zqxj.kqvz"} {
			if re.MatchString(prefix + name) {
				return false
			}
		}
	}
	return true
}

func globPattern(glob string) string {
	var b strings.Builder
	for i := 0; i < len(glob); i++ {
		switch c := glob[i]; c {
		case '*':
			b.WriteString(".*")
		case '?':
			b.WriteByte('.')
		case '[':
			end := strings.IndexByte(glob[min(i+2, len(glob)):], ']')
			if end < 0 {
				b.WriteString(`\[`)
				continue
			}
			class := glob[i+1 : i+2+end]
			if class[0] == '!' {
				class = "^" + class[1:]
			}
			b.WriteString("[" + class + "]")
			i += 2 + end
		case '\\':
			if i+1 < len(glob) {
				i++
			}
			b.WriteString(regexp.QuoteMeta(glob[i : i+1]))
		default:
			b.WriteString(regexp.QuoteMeta(glob[i : i+1]))
		}
	}
	return b.String()
}
