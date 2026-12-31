// Recognises commands that start the harness itself, by name or through go run of its main package.

package shell

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const (
	harnessModule = "github.com/glebenator/cvkeharness"
	harnessName   = "cvkeharness"
	nestedReason  = "it starts cvkeharness itself, which would treat the command's text as typed by the user"
	maxModuleFile = 1 << 20
)

var goValueFlags = setOf("C", "p", "o", "asmflags", "buildmode", "compiler", "covermode", "coverpkg", "exec", "gccgoflags", "gcflags",
	"installsuffix", "ldflags", "mod", "modfile", "overlay", "pgo", "pkgdir", "tags", "toolexec")

func (a *analyzer) startsHarness(key string, args []string) bool {
	if strings.HasPrefix(key, harnessName) {
		return true
	}
	if a.remoteShell || key != "go" && !strings.HasPrefix(key, "go1.") {
		return false
	}
	folder, run := a.here(), false
	for i := 0; i < len(args); i++ {
		if arg := args[i]; strings.HasPrefix(arg, "-") {
			name, value, attached := strings.Cut(strings.TrimLeft(arg, "-"), "=")
			if goValueFlags[name] && !attached && i+1 < len(args) {
				i++
				value = args[i]
			}
			if name == "C" {
				folder = folder.join(value)
			}
			continue
		}
		if run {
			return a.harnessPackage(folder, args[i])
		}
		if args[i] != "run" {
			return false
		}
		run = true
	}
	return false
}

func (a *analyzer) harnessPackage(folder dirState, target string) bool {
	if strings.Contains(target, dynMark) {
		var candidates []string
		for _, place := range append(slices.Clone(folder.places()), a.startDir) {
			for ; filepath.Dir(place) != place; place = filepath.Dir(place) {
				candidates = append(candidates, place)
			}
		}
		return slices.ContainsFunc(candidates, harnessSource)
	}
	name, _, _ := strings.Cut(target, "@")
	if strings.TrimSuffix(name, "/...") == harnessModule {
		return true
	}
	target = strings.TrimSuffix(target, "...")
	if strings.HasSuffix(target, ".go") {
		target = filepath.Dir(target)
	} else if !filepath.IsAbs(target) && !strings.HasPrefix(target, ".") && target != "" {
		return false
	}
	folder = folder.join(target)
	candidates := slices.Clone(folder.places())
	if !folder.known {
		candidates = append(candidates, a.startDir)
	}
	return slices.ContainsFunc(candidates, harnessSource)
}

func harnessSource(dir string) bool {
	name := filepath.Join(dir, "go.mod")
	if info, err := os.Stat(name); err != nil || !info.Mode().IsRegular() || info.Size() > maxModuleFile {
		return false
	}
	data, err := os.ReadFile(name)
	if err != nil {
		return false
	}
	for line := range strings.Lines(string(data)) {
		if words := strings.Fields(line); len(words) > 1 && words[0] == "module" {
			return strings.Trim(words[1], "\"`") == harnessModule
		}
	}
	return false
}
