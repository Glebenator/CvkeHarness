// Tests which typed file changes count as plain edits inside the project.

package shell

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/glebenator/cvkeharness/internal/protected"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

func TestPlainProjectEdit(t *testing.T) {
	skipWindowsPaths(t)
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir, outside := filepath.Join(home, "proj"), filepath.Join(home, "outside")
	for _, folder := range []string{dir, outside} {
		if err := os.Mkdir(folder, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(outside, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	opts := Options{Dir: dir, Home: home, Protected: protected.New(home)}
	edit := func(setting, target string) sp.Effect { return sp.Effect{Setting: setting, Target: target} }
	in := func(name string) sp.Effect { return edit(sp.SettingFileOverwrite, filepath.Join(dir, name)) }
	for name, tc := range map[string]struct {
		effects []sp.Effect
		want    bool
	}{
		"write":              {[]sp.Effect{in("a.go")}, true},
		"new folder":         {[]sp.Effect{edit(sp.SettingFileCreate, dir+"/new/a.go"), edit(sp.SettingFileDelete, dir+"/b")}, true},
		"nothing":            {nil, false},
		"no target":          {[]sp.Effect{edit(sp.SettingFileCreate, "")}, false},
		"relative":           {[]sp.Effect{edit(sp.SettingFileCreate, "a.go")}, false},
		"the folder itself":  {[]sp.Effect{in("")}, false},
		"outside":            {[]sp.Effect{in("a.go"), edit(sp.SettingFileCreate, outside+"/a")}, false},
		"through a link":     {[]sp.Effect{in("link/a")}, false},
		"git":                {[]sp.Effect{in(".git/config")}, false},
		"nested git":         {[]sp.Effect{in("vendor/x/.GIT/hooks/pre-commit")}, false},
		"credential":         {[]sp.Effect{in(".env")}, false},
		"with a service":     {[]sp.Effect{in("a.go"), edit(sp.SettingServiceChanges, "")}, false},
		"with unknown parts": {[]sp.Effect{in("a.go"), edit(sp.SettingUnknownCommands, dir+"/a.go")}, false},
	} {
		if got := PlainProjectEdit(tc.effects, opts); got != tc.want {
			t.Errorf("%s: %t, want %t", name, got, tc.want)
		}
	}
	opts.Dir = home
	if PlainProjectEdit([]sp.Effect{in("a.go")}, opts) {
		t.Error("the home folder counts as a project")
	}
}
