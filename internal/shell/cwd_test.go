// Tests that a change of folder inside a command moves the targets of the commands after it.

package shell

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/glebenator/cvkeharness/internal/protected"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

func folderOptions() Options {
	entries := map[string][]string{
		"/Users/u":          {"Documents", "Music", "proj"},
		"/Users/u/proj":     {"main.go", "sub"},
		"/Users/u/proj/sub": {"a", "b"},
	}
	return Options{Dir: "/Users/u/proj", Home: "/Users/u", Protected: protected.New("/Users/u"), GOOS: "linux",
		Glob: func(dir, pattern string) ([]string, error) {
			if pattern != "*" {
				return nil, nil
			}
			return entries[dir], nil
		}}
}

func targetsOf(a Assessment, setting string) []string {
	var out []string
	for _, e := range a.Effects {
		if e.Setting == setting && !slices.Contains(out, e.Target) {
			out = append(out, e.Target)
		}
	}
	return out
}

func unstable(a Assessment) bool {
	return slices.ContainsFunc(a.Effects, func(e sp.Effect) bool { return e.Detail == unstableMutationEffect })
}

func skipWindowsPaths(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX paths")
	}
}

func TestChangedDirectory(t *testing.T) {
	skipWindowsPaths(t)
	p := policyFor(t, sp.ProfileReasonable)
	for _, tc := range []struct {
		command string
		setting string
		targets []string
	}{
		{"cd .. && rm -rf *", sp.SettingFileDelete, []string{"/Users/u/Documents", "/Users/u/Music", "/Users/u/proj"}},
		{"cd sub && rm a", sp.SettingFileDelete, []string{"/Users/u/proj/sub/a"}},
		{"cd && rm a", sp.SettingFileDelete, []string{"/Users/u/a"}},
		{"cd ~ && rm a", sp.SettingFileDelete, []string{"/Users/u/a"}},
		{"cd ~/x && rm a", sp.SettingFileDelete, []string{"/Users/u/x/a"}},
		{"(cd sub && rm a); rm b", sp.SettingFileDelete, []string{"/Users/u/proj/sub/a", "/Users/u/proj/b"}},
		{"cd sub && echo x > a", sp.SettingFileOverwrite, []string{"/Users/u/proj/sub/a"}},
		{"cd sub > log && rm a", sp.SettingFileOverwrite, []string{"/Users/u/proj/log"}},
		{"cd sub && cd deep && rm a", sp.SettingFileDelete, []string{"/Users/u/proj/sub/deep/a"}},
		{"cd sub && ls && rm a", sp.SettingFileDelete, []string{"/Users/u/proj/sub/a"}},
		{"cd sub && rm a | cat", sp.SettingFileDelete, []string{"/Users/u/proj/sub/a"}},
		{"cd sub | rm a", sp.SettingFileDelete, []string{"/Users/u/proj/a"}},
		{"cd sub & rm a", sp.SettingFileDelete, []string{"/Users/u/proj/a"}},
		{"cd -- sub && rm a", sp.SettingFileDelete, []string{"/Users/u/proj/sub/a"}},
		{"cd -L sub && rm a", sp.SettingFileDelete, []string{"/Users/u/proj/sub/a"}},
		{"cd -P sub && rm a", sp.SettingFileDelete, []string{"/Users/u/proj/sub/a"}},
		{"'cd' sub && rm a", sp.SettingFileDelete, []string{"/Users/u/proj/sub/a"}},
		{"command cd sub && rm a", sp.SettingFileDelete, []string{"/Users/u/proj/sub/a"}},
		{"builtin cd -- sub && rm a", sp.SettingFileDelete, []string{"/Users/u/proj/sub/a"}},
		{"command -v cd && rm a", sp.SettingFileDelete, []string{"/Users/u/proj/a"}},
		{"env cd sub && rm a", sp.SettingFileDelete, []string{"/Users/u/proj/a"}},
		{"sh -c 'cd sub && rm a'; rm b", sp.SettingFileDelete, []string{"/Users/u/proj/sub/a", "/Users/u/proj/b"}},
		{"cd sub && sh -c 'rm a'", sp.SettingFileDelete, []string{"/Users/u/proj/sub/a"}},
		{"echo $(cd sub && rm a) && rm b", sp.SettingFileDelete, []string{"/Users/u/proj/sub/a", "/Users/u/proj/b"}},
		{"cd /Users/u/proj; rm a", sp.SettingFileDelete, []string{"/Users/u/proj/a"}},
		{"cd sub; cd /tmp/x && rm a", sp.SettingFileDelete, []string{"/tmp/x/a"}},
		{"cd sub && rm \"$PWD/a\"", sp.SettingFileDelete, []string{"/Users/u/proj/sub/a"}},
		{"cd sub && env -C deep rm a", sp.SettingFileDelete, []string{"/Users/u/proj/sub/deep/a"}},
		{"eval 'echo x' && rm a", sp.SettingFileDelete, []string{"/Users/u/proj/a"}},
		{"f() { rm a; }; f; rm b", sp.SettingFileDelete, []string{"/Users/u/proj/a", "/Users/u/proj/b"}},
		{"for i in 1 2; do rm a; done", sp.SettingFileDelete, []string{"/Users/u/proj/a"}},
		{"for i in 1 2; do (cd sub && ls); rm a; done; rm b", sp.SettingFileDelete, []string{"/Users/u/proj/a", "/Users/u/proj/b"}},
		{"cd sub; rm /tmp/x/a", sp.SettingFileDelete, []string{"/tmp/x/a"}},
	} {
		a := AssessShellCommand(tc.command, p, folderOptions())
		if got := targetsOf(a, tc.setting); !slices.Equal(got, tc.targets) || unstable(a) {
			t.Errorf("%q: targets %q, want %q; effects %+v", tc.command, got, tc.targets, a.Effects)
		}
	}
}

func TestUnknownDirectory(t *testing.T) {
	skipWindowsPaths(t)
	p := policyFor(t, sp.ProfileReasonable)
	for _, command := range []string{
		"cd sub; rm a", "cd sub\nrm a", "cd sub || rm a", "cd \"$X\" && rm a", "cd $(pwd) && rm a", "cd s* && rm a",
		"cd {sub,x} && rm a", "cd ~other && rm a", "cd - && rm a", "cd '' && rm a", "cd a b && rm a",
		"cd -e sub && rm a", "pushd sub && rm a", "popd && rm a", "chdir \"$X\" && rm a",
		"false && cd sub; rm a", "! cd sub && rm a", "{ cd sub; }; rm a", "time cd sub; rm a",
		"if cd sub; then rm a; fi", "if true; then cd sub; fi; rm a", "if true; then cd sub && rm a; fi",
		"while cd sub; do rm a; done", "for i in 1 2; do rm a; cd sub; done", "for i in 1 2; do cd sub && rm a; done",
		"case x in x) cd sub;; esac; rm a", "f() { cd sub; }; f; rm a", "f() { cd sub && rm a; }; f",
		"f() { rm a; }; cd sub && f", "f() { cd sub; }; eval 'f && rm a'",
		"CDPATH=/x; cd sub && rm a", "CDPATH=/x cd sub && rm a", "export CDPATH=/x; cd sub && rm a",
		"CDPATH=/x sh -c 'cd sub && rm a'", "HOME=/x; cd && rm a", "HOME=/x; cd ~/y && rm a",
		"read HOME && cd && rm a", "shopt -s cdable_vars; cd sub && rm a",
		"eval 'cd sub'; rm a", "eval -- 'cd sub'; rm a", "eval \"$X\"; rm a", ". ./env.sh; rm a", "source ./env.sh && rm a", "$X sub; rm a",
		"command $X sub; rm a", "command eval 'cd sub'; rm a", "{cd,sub}; rm a",
		"cd sub; sh -c 'rm a'", "cd sub; cd deep && rm a", "cd l/../x && cd \"$X\"; rm a",
		"env -C \"$X\" rm a", "cd \"$X\" && rm -rf *", "cd sub; mv a /tmp/x/b", "cd sub; chmod 777 a",
	} {
		a := AssessShellCommand(command, p, folderOptions())
		if !unstable(a) {
			t.Errorf("%q: no unstable-path effect: %+v", command, a.Effects)
		}
	}
	a := AssessShellCommand("cd sub; rm a", p, folderOptions())
	if got := targetsOf(a, sp.SettingFileDelete); !slices.Equal(got, []string{"a"}) {
		t.Errorf("target text %q, want a", got)
	}
	for _, remote := range []string{"ssh h 'cd /etc && rm a'", "ssh h 'cd; rm a'", "ssh h 'cd /Users/u/proj && rm a'"} {
		if a := AssessShellCommand(remote, p, folderOptions()); !unstable(a) {
			t.Errorf("%q: no unstable-path effect: %+v", remote, a.Effects)
		}
	}
	if a := AssessShellCommand("cd sub; ssh h 'rm a'", p, folderOptions()); unstable(a) {
		t.Errorf("a local cd changed a remote folder: %+v", a.Effects)
	}
}

func TestReadsAfterDirectoryChange(t *testing.T) {
	skipWindowsPaths(t)
	p := policyFor(t, sp.ProfileReasonable)
	for _, command := range []string{"cd sub && ls", "cd sub; ls", "cd sub; cat a | wc -l", "cd \"$X\"; git status", "cd sub; cat < a"} {
		a := AssessShellCommand(command, p, folderOptions())
		if a.Decision != sp.DecisionAsk || unstable(a) || effectsHave(a, sp.SettingCredentialAccess) {
			t.Errorf("%q: %s %+v", command, a.Decision, a.Effects)
		}
	}
	for _, command := range []string{"cd ~/.ssh && cat config", "cd && cat .netrc", "cd sub; cat .env"} {
		assertEscalated(t, folderOptions(), command, sp.DecisionDeny, sp.SettingCredentialAccess)
	}
}

func TestDirectoryThroughLink(t *testing.T) {
	skipWindowsPaths(t)
	e, _ := executionEngine(t, "cat")
	dir := e.Options.Dir
	away := filepath.Join(e.Options.Home, "away", "deep")
	for _, name := range []string{away, filepath.Join(dir, "sub")} {
		if err := os.MkdirAll(name, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(away, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{"cd link/.. && rm a", "cd link && cd .. && rm a"} {
		if a := AssessShellCommand(command, e.Policy, e.Options); !unstable(a) {
			t.Errorf("%q: no unstable-path effect: %+v", command, a.Effects)
		}
	}
	for command, want := range map[string]string{
		"cd .. && rm a":           filepath.Join(filepath.Dir(dir), "a"),
		"cd sub && cd .. && rm a": filepath.Join(dir, "a"),
		"cd link && rm a":         filepath.Join(dir, "link", "a"),
	} {
		a := AssessShellCommand(command, e.Policy, e.Options)
		if !targetHas(a, sp.SettingFileDelete, want) || unstable(a) {
			t.Errorf("%q: want %s: %+v", command, want, a.Effects)
		}
	}
	unit := filepath.Join(e.Options.Home, ".config", "systemd", "user", "app.service")
	if err := os.MkdirAll(filepath.Dir(unit), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(unit, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"unit", "sub/inner"} {
		if err := os.Symlink(unit, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	for _, command := range []string{"cd sub && touch inner", "cd nowhere; touch unit"} {
		x, err := e.Preflight(command)
		if !errors.Is(err, ErrDenied) || !effectsHave(x.Assessment(), sp.SettingCredentialAccess) {
			t.Errorf("%q: a write through a link was not refused: %+v %v", command, x.Assessment(), err)
		}
	}
	a := AssessShellCommand("cd sub && ./tool", e.Policy, e.Options)
	if want := filepath.Join(dir, "sub", "tool"); !slices.Contains(a.Executables(), want) {
		t.Errorf("executables %q, want %s", a.Executables(), want)
	}
}

func TestDirectoryWorkIsBounded(t *testing.T) {
	p := policyFor(t, sp.ProfileMinimal)
	command := strings.Repeat("while :; do ", 300) + "eval 'eval \"eval cd x\"'; cd a; " + strings.Repeat("done; ", 299) + "done"
	if a := AssessShellCommand(command, p, folderOptions()); a.Plan != nil {
		t.Errorf("nested loops qualified: %+v", a)
	}
}

func TestFunctionsAndDirectoryChanges(t *testing.T) {
	skipWindowsPaths(t)
	p := policyFor(t, sp.ProfileReasonable)
	for _, command := range []string{
		`cd() { builtin cd "$@" && pwd; }; cd sub && rm a`,
		`cd() { command cd "$@" && pwd; }; cd sub && rm a`,
		`cd() { builtin cd sub; }; cd x; rm a`,
		`f() { rm a; }; eval '(cd sub && f)'`,
		`f() { rm a; }; (cd sub && f)`,
		`f() { rm a; }; export -f f; bash -c 'cd sub && f'`,
		`f() { rm a; }; export -f f; env -C sub bash -c f`,
		`eval 'f() { rm a; }'; cd sub && f`,
		`eval 'f() { cd sub; }'; f; rm a`,
		`f() { sh -c 'rm a'; }; cd sub && f`,
		`f() { g; }; g() { cd sub; }; f; rm a`,
	} {
		if a := AssessShellCommand(command, p, folderOptions()); !unstable(a) {
			t.Errorf("%q: no unstable-path effect: %+v", command, a.Effects)
		}
	}
	for command, want := range map[string]string{
		"cd() { :; }; cd sub && rm a":        "/Users/u/proj/a",
		"builtin cd sub && rm a":             "/Users/u/proj/sub/a",
		"f() { rm a; }; f && sh -c 'echo x'": "/Users/u/proj/a",
		"f() { rm a; }; cd /Users/u/proj; f": "/Users/u/proj/a",
		"f() { ls; }; f; cd /tmp/x && rm a":  "/tmp/x/a",
	} {
		a := AssessShellCommand(command, p, folderOptions())
		if got := targetsOf(a, sp.SettingFileDelete); !slices.Equal(got, []string{want}) || unstable(a) {
			t.Errorf("%q: targets %q, want %s; effects %+v", command, got, want, a.Effects)
		}
	}
}

func TestDashFileName(t *testing.T) {
	skipWindowsPaths(t)
	p := policyFor(t, sp.ProfileReasonable)
	for _, tc := range []struct{ command, setting string }{
		{"echo x > -", sp.SettingFileOverwrite}, {"echo x >> -", sp.SettingFileAppend},
		{"rm -- -", sp.SettingFileDelete}, {"rm -", sp.SettingFileDelete}, {"mv - /tmp/x/b", sp.SettingFileDelete},
		{"tee -", sp.SettingFileOverwrite}, {"chmod 777 -", sp.SettingPrivilegeEscalation},
		{"rsync -a --delete src/ -", sp.SettingFileDelete}, {"dd of=-", sp.SettingFileOverwrite},
	} {
		a := AssessShellCommand("cd sub; "+tc.command, p, folderOptions())
		if !slices.Contains(targetsOf(a, tc.setting), "-") || !unstable(a) {
			t.Errorf("after cd, %q: %+v", tc.command, a.Effects)
		}
		a = AssessShellCommand("cd sub && "+tc.command, p, folderOptions())
		if !slices.Contains(targetsOf(a, tc.setting), "/Users/u/proj/sub/-") || unstable(a) {
			t.Errorf("in sub, %q: %+v", tc.command, a.Effects)
		}
	}
	if a := AssessShellCommand("curl -o -x https://example.com", p, folderOptions()); !slices.Contains(targetsOf(a, sp.SettingFileOverwrite), "/Users/u/proj/-x") {
		t.Errorf("a file name that starts with - was changed: %+v", a.Effects)
	}
	for _, command := range []string{"cat < -", "cp - /tmp/x/b", "ls -"} {
		if a := AssessShellCommand(command, p, folderOptions()); !slices.Contains(targetsOf(a, sp.SettingReadCommands), "/Users/u/proj/-") {
			t.Errorf("%q does not read a file named -: %+v", command, a.Effects)
		}
	}
	for _, command := range []string{"cat -", "sort -", "head -n 1 -", "curl -o - https://example.com", "curl -d @- https://example.com", "echo x 2>&-", "cat <&-"} {
		a := AssessShellCommand("cd sub; "+command, p, folderOptions())
		if unstable(a) || slices.ContainsFunc(a.Effects, func(e sp.Effect) bool { return strings.HasSuffix(e.Target, "-") }) {
			t.Errorf("%q uses a stream, not a file: %+v", command, a.Effects)
		}
	}
}
