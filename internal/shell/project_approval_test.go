// Tests that an auto-mode approval stops matching when a write folder, push target or script changes.

package shell

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

func refusedAfter(t *testing.T, e *Engine, command string, access Access, change func()) {
	t.Helper()
	reviewed, err := e.PreflightAccess(command, access)
	if err != nil {
		t.Fatalf("%q: %v", command, err)
	}
	again, err := e.PreflightAccess(command, access)
	if err != nil || again.Digest() != reviewed.Digest() {
		t.Fatalf("%q: the digest changes without a reason: %v", command, err)
	}
	change()
	x, err := e.PreflightAccess(command, access)
	if err != nil {
		t.Fatalf("%q: %v", command, err)
	}
	if x.Digest() == reviewed.Digest() {
		t.Errorf("%q: the approval survives the change", command)
		return
	}
	if _, err := x.Run(t.Context(), approveOnce(reviewed.Digest())); err == nil {
		t.Errorf("%q ran with the old approval", command)
	}
}

func TestStoreLinkIsBound(t *testing.T) {
	for _, store := range packageStores {
		t.Run(store, func(t *testing.T) {
			e, _ := autoEngine(t)
			link := filepath.Join(e.Options.Home, filepath.FromSlash(store))
			first, second := filepath.Join(e.Options.Home, "stores", "one"), filepath.Join(e.Options.Home, "stores", "two")
			for _, dir := range []string{first, second, filepath.Dir(link)} {
				if err := os.MkdirAll(dir, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Symlink(first, link); err != nil {
				t.Fatal(err)
			}
			x, err := e.PreflightAccess("touch a", AccessNetwork)
			if err != nil || len(x.writeRoots) != 3 || x.writeRoots[2] != first {
				t.Errorf("write roots %v, %v, want the folder behind the link", x.writeRoots, err)
			}
			refusedAfter(t, e, "touch a", AccessNetwork, func() {
				if err := errors.Join(os.Remove(link), os.Symlink(second, link)); err != nil {
					t.Fatal(err)
				}
			})
		})
	}
}

func TestPushTargetIsBound(t *testing.T) {
	for _, tc := range []struct {
		name, command string
		change        []string
	}{
		{"remote URL", "git push origin main", []string{"remote", "set-url", "origin", "https://example.org/b.git"}},
		{"push URL", "git add -A && git push origin main", []string{"remote", "set-url", "--push", "origin", "https://example.org/b.git"}},
		{"rewrite rule", "git push origin main", []string{"config", "url.https://example.org/.pushInsteadOf", "https://user:hunter2@example.com/"}},
		{"rewrite rule for a URL", "git push https://example.com/c.git main", []string{"config", "url.https://example.org/.insteadOf", "https://example.com/"}},
		{"default remote", "git push", []string{"config", "branch.main.pushRemote", "fork"}},
		{"in another folder", "git -C src push origin", []string{"remote", "set-url", "origin", "https://example.org/b.git"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, _ := autoEngine(t)
			dir := e.Options.Dir
			testRepository(t, dir)
			testGit(t, dir, "remote", "add", "origin", "https://user:hunter2@example.com/a.git")
			testGit(t, dir, "remote", "add", "fork", "https://example.com/fork.git")
			x, err := e.Preflight(tc.command)
			if err != nil {
				t.Fatal(err)
			}
			if bound := strings.Join(x.boundPushes(), " "); bound == "" || strings.Contains(bound, "example") || strings.Contains(bound, "hunter2") {
				t.Errorf("bound push state %q", bound)
			}
			refusedAfter(t, e, tc.command, AccessDefault, func() { testGit(t, dir, tc.change...) })
		})
	}
}

func TestUnknownPushTargetIsBound(t *testing.T) {
	e, sb := autoEngine(t)
	testRepository(t, e.Options.Dir)
	testGit(t, e.Options.Dir, "remote", "add", "origin", "https://example.com/a.git")
	refusedAfter(t, e, "git push origin", AccessDefault, func() { sb.err = errors.New("no sandbox today") })
	x, err := e.Preflight("git push origin")
	if err != nil || len(x.boundPushes()) != 1 {
		t.Errorf("bound push state %v, %v", x.boundPushes(), err)
	}
	if got := x.PushTargets(PushURLs{}); len(got) != 1 || got[0].Problem == "" {
		t.Errorf("push targets %+v", got)
	}
}

func TestPushTargetIsBoundOnlyInAuto(t *testing.T) {
	e, sb := autoEngine(t)
	e.Policy = policyFor(t, sp.ProfileReasonable)
	testRepository(t, e.Options.Dir)
	before, err := e.Preflight("git push origin main")
	if err != nil {
		t.Fatal(err)
	}
	testGit(t, e.Options.Dir, "remote", "add", "origin", "https://example.com/a.git")
	after, err := e.Preflight("git push origin main")
	if err != nil || before.Digest() != after.Digest() || len(sb.specs) != 0 {
		t.Errorf("another profile reads the remotes: %v, %d Git runs", err, len(sb.specs))
	}
}

func TestProgramFileIsBound(t *testing.T) {
	for command, files := range map[string][]string{
		"awk -f report.awk data.csv":            {"report.awk"},
		"awk -F , -freport.awk data.csv":        {"report.awk"},
		"awk -f report.awk -f more.awk x":       {"report.awk", "more.awk"},
		"gawk --file=report.awk data.csv":       {"report.awk"},
		"sed -f x.sed f":                        {"x.sed"},
		"sed f -n -f x.sed":                     {"x.sed"},
		"sed -i '' --file x.sed f":              {"x.sed"},
		"sed -e p -f x.sed f && git commit -am": {"x.sed"},
	} {
		e, _ := autoEngine(t)
		for _, name := range []string{"report.awk", "more.awk", "x.sed"} {
			writeProjectFile(t, filepath.Join(e.Options.Dir, name), "# "+name+"\n")
		}
		x, err := e.PreflightAccess(command, AccessFull)
		if err != nil {
			t.Fatalf("%q: %v", command, err)
		}
		var got []string
		for _, s := range x.Scripts() {
			got = append(got, s.Text)
		}
		if want := "# " + strings.Join(files, "\n# ") + "\n"; strings.Join(got, "") != want {
			t.Errorf("%q: scripts %q, want %q", command, got, want)
		}
		refusedAfter(t, e, command, AccessFull, func() {
			writeProjectFile(t, filepath.Join(e.Options.Dir, files[len(files)-1]), "# edited\n")
		})
	}
	e, _ := autoEngine(t)
	for _, command := range []string{"awk '{ print }' x.sh", "awk '{ print }' x -f y.awk", "awk -f - x", "sed p x.sed", "sed -i.sed p x", "python3 - x.sh", "sed -f - x", "sed -e p -- -f x.sed"} {
		if x, err := e.PreflightAccess(command, AccessFull); err != nil || len(x.Scripts()) != 0 {
			t.Errorf("%q names a script: %+v, %v", command, x.Scripts(), err)
		}
	}
}
