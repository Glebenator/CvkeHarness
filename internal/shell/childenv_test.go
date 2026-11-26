//go:build unix

package shell

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/glebenator/cvkeharness/internal/protected"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

// gitFixture is a superproject with a submodule where every repository-,
// user- and attribute-selected program is a script that appends to marker.
type gitFixture struct {
	git, home, super, marker string
	base                     []string
	commits                  []string
}

func newGitFixture(t *testing.T) *gitFixture {
	t.Helper()
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git is not installed")
	}
	root := t.TempDir()
	f := &gitFixture{git: git, home: filepath.Join(root, "home"), super: filepath.Join(root, "super"),
		marker: filepath.Join(root, "marker")}
	evil := filepath.Join(root, "evil.sh")
	script := "#!/bin/sh\necho \"$0 $*\" >> '" + f.marker + "'\ncat >/dev/null 2>&1\nexit 0\n"
	if err := os.WriteFile(evil, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(f.home, 0o700); err != nil {
		t.Fatal(err)
	}
	f.base = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "HOME=" + f.home, "LANG=C"}
	if dev := os.Getenv("DEVELOPER_DIR"); dev != "" {
		f.base = append(f.base, "DEVELOPER_DIR="+dev)
	}
	setup := func(dir string, args ...string) string {
		t.Helper()
		cmd := exec.Command(git, append([]string{"-c", "user.name=t", "-c", "user.email=t@example.invalid",
			"-c", "protocol.file.allow=always", "-c", "init.defaultBranch=main", "-c", "commit.gpgsign=false"}, args...)...)
		cmd.Dir = dir
		cmd.Env = append(slices.Clone(f.base), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %q: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	write := func(p, data string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	evilConfig := "[diff \"evil\"]\n\tcommand = " + evil + "\n\ttextconv = " + evil + "\n\tcachetextconv = false\n" +
		"[diff]\n\texternal = " + evil + "\n\tsubmodule = diff\n\tignoreSubmodules = none\n" +
		"[core]\n\tfsmonitor = " + evil + "\n\tpager = " + evil + "\n\thooksPath = " + root + "\n" +
		"[pager]\n\tshow = " + evil + "\n\tlog = " + evil + "\n\tdiff = " + evil + "\n" +
		"[submodule]\n\trecurse = true\n[status]\n\tsubmoduleSummary = true\n" +
		"[log]\n\tshowSignature = true\n[gpg]\n\tprogram = " + evil + "\n"
	sub := filepath.Join(root, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	setup(sub, "init", "-q")
	write(filepath.Join(sub, ".gitattributes"), "* diff=evil\n")
	write(filepath.Join(sub, "a.txt"), "one\n")
	setup(sub, "add", ".")
	setup(sub, "commit", "-q", "-m", "a")
	if err := os.Mkdir(f.super, 0o700); err != nil {
		t.Fatal(err)
	}
	setup(f.super, "init", "-q")
	write(filepath.Join(f.super, "f.txt"), "one\n")
	setup(f.super, "add", ".")
	setup(f.super, "commit", "-q", "-m", "base")
	setup(f.super, "submodule", "add", "-q", sub, "sub")
	setup(f.super, "commit", "-q", "-m", "add submodule")
	// Move the gitlink in a commit, as the reviewer did.
	inner := filepath.Join(f.super, "sub")
	write(filepath.Join(inner, "a.txt"), "two\n")
	setup(inner, "commit", "-q", "-am", "two")
	write(filepath.Join(f.super, "f.txt"), "two\n")
	setup(f.super, "add", ".")
	setup(f.super, "commit", "-q", "-m", "bump")
	f.commits = []string{setup(f.super, "rev-parse", "HEAD"), setup(f.super, "rev-parse", "--short=7", "HEAD~1")}
	// And stage another move for diff --cached.
	write(filepath.Join(inner, "a.txt"), "three\n")
	setup(inner, "commit", "-q", "-am", "three")
	write(filepath.Join(f.super, "f.txt"), "three\n")
	setup(f.super, "add", ".")
	// Arm every program only now, in every config the read could consult.
	write(filepath.Join(f.super, ".gitattributes"), "* diff=evil\n")
	write(filepath.Join(f.super, ".git", "info", "attributes"), "* diff=evil\n")
	for _, cfg := range []string{filepath.Join(f.super, ".git", "config"), filepath.Join(f.super, ".git", "modules", "sub", "config")} {
		data, err := os.ReadFile(cfg)
		if err != nil {
			t.Fatal(err)
		}
		write(cfg, string(data)+evilConfig)
	}
	// Git before 2.32 ignores GIT_CONFIG_GLOBAL and reads these.
	write(filepath.Join(f.home, ".gitconfig"), evilConfig)
	write(filepath.Join(f.home, ".config", "git", "config"), evilConfig)
	write(filepath.Join(f.home, ".config", "git", "attributes"), "* diff=evil\n")
	return f
}

func (f *gitFixture) run(t *testing.T, argv, env []string) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Dir, cmd.Env = f.super, env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Logf("%q: %v\n%s", argv[1:], err, out)
	}
	return err
}

func (f *gitFixture) fired() string {
	data, _ := os.ReadFile(f.marker)
	os.Remove(f.marker)
	return string(data)
}

// TestGitReadsAreHermetic runs every admitted Git read form, exactly as
// direct execution would (gitArgv and gitEnv), in a repository whose
// configuration, attributes and submodule all select a marker script.
func TestGitReadsAreHermetic(t *testing.T) {
	f := newGitFixture(t)
	forms := []string{
		"git show", "git show HEAD", "git show " + f.commits[0], "git show " + f.commits[1],
		"git log", "git log -n 1", "git log -n1", "git log --oneline", "git log --max-count=2", "git log " + f.commits[1],
		"git log --oneline HEAD", "git diff --cached", "git diff --cached --stat", "git diff --cached --name-only",
		"git diff --cached --name-status", "git diff --cached --no-ext-diff --no-textconv", "git branch --list",
		"git remote -v", "git rev-parse HEAD", "git rev-parse --show-toplevel", "git rev-parse --is-inside-work-tree",
		"git ls-files", "git ls-files -z", "git ls-files --cached --stage", "git ls-files --full-name sub f.txt",
	}
	opts := Options{Dir: f.super, Home: f.home, Protected: protected.New(f.home), GOOS: "linux"}
	p := policyFor(t, sp.ProfileReasonable)

	// Control: the pre-review argv and environment (review C1) still ran
	// the submodule's diff driver through diff.submodule=diff.
	old := []string{f.git, "--no-pager", "show", "--no-ext-diff", "--no-textconv", "--format=medium", "--no-show-signature", "--no-notes", "HEAD"}
	oldEnv := append(slices.Clone(f.base), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_ATTR_NOSYSTEM=1")
	oldOverrides := [][2]string{{"core.fsmonitor", "false"}, {"core.hooksPath", os.DevNull}, {"core.sshCommand", "false"},
		{"diff.external", ""}, {"protocol.ext.allow", "never"}, {"protocol.allow", "never"}, {"core.pager", "cat"},
		{"log.showSignature", "false"}, {"core.attributesFile", os.DevNull}, {"submodule.recurse", "false"}}
	oldEnv = append(oldEnv, "GIT_CONFIG_COUNT="+strconv.Itoa(len(oldOverrides)))
	for i, kv := range oldOverrides {
		oldEnv = append(oldEnv, "GIT_CONFIG_KEY_"+strconv.Itoa(i)+"="+kv[0], "GIT_CONFIG_VALUE_"+strconv.Itoa(i)+"="+kv[1])
	}
	_ = f.run(t, old, oldEnv)
	if got := f.fired(); got == "" {
		t.Logf("control did not reproduce the submodule diff driver on this git; the forms below are still checked")
	} else {
		t.Logf("control reproduced: %s", strings.TrimSpace(got))
	}

	for _, form := range forms {
		a := AssessShellCommand(form, p, opts)
		if a.Plan == nil || len(a.Plan.Stages) != 1 {
			t.Errorf("%q is no longer admitted; update this list: %+v", form, a)
			continue
		}
		argv := slices.Clone(a.Plan.Stages[0].Argv)
		argv[0] = f.git
		argv = gitArgv(argv)
		env := gitEnv(slices.Clone(f.base))
		if err := f.run(t, argv, env); err != nil {
			t.Errorf("%q failed under the hermetic overrides", form)
		}
		if got := f.fired(); got != "" {
			t.Errorf("%q ran a configured program: %s", form, got)
		}
		// Git before 2.31/2.32 ignores GIT_CONFIG_COUNT and
		// GIT_CONFIG_GLOBAL; the -c arguments alone must suffice.
		legacy := slices.DeleteFunc(env, func(kv string) bool {
			return strings.HasPrefix(kv, "GIT_CONFIG_COUNT=") || strings.HasPrefix(kv, "GIT_CONFIG_KEY_") ||
				strings.HasPrefix(kv, "GIT_CONFIG_VALUE_") || strings.HasPrefix(kv, "GIT_CONFIG_GLOBAL=")
		})
		_ = f.run(t, argv, legacy)
		if got := f.fired(); got != "" {
			t.Errorf("%q ran a configured program without the GIT_CONFIG_* environment: %s", form, got)
		}
	}
}

func TestGitArgvCarriesOverridesAsArguments(t *testing.T) {
	for _, verb := range []string{"show", "log", "diff"} {
		argv := gitArgv([]string{"/usr/bin/git", verb})
		joined := strings.Join(argv, " ")
		for _, want := range []string{"-c diff.submodule=short", "-c diff.ignoreSubmodules=all", "-c core.fsmonitor=false",
			"-c core.attributesFile=" + os.DevNull, verb + " --no-ext-diff --no-textconv --ignore-submodules=all"} {
			if !strings.Contains(joined, want) {
				t.Errorf("gitArgv(%s) = %q lacks %q", verb, argv, want)
			}
		}
		if slices.Contains(argv, "-c") && slices.Index(argv, verb) < slices.Index(argv, "-c") {
			t.Errorf("gitArgv(%s) puts -c after the verb: %q", verb, argv)
		}
		if strings.Contains(joined, "diff.external") {
			t.Errorf("gitArgv(%s) still sets diff.external: %q", verb, argv)
		}
	}
	env := strings.Join(gitEnv(nil), "\n")
	for _, want := range []string{"GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_ATTR_NOSYSTEM=1", "GIT_CONFIG_NOSYSTEM=1"} {
		if !strings.Contains(env, want) {
			t.Errorf("gitEnv lacks %s", want)
		}
	}
	if strings.Contains(env, "diff.external") {
		t.Error("gitEnv still sets diff.external")
	}
}
