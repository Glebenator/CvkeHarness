// Tests routes for uncertain folders, credentials, links, find filters, globs and option values.

package shell

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/glebenator/cvkeharness/internal/protected"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

func linkedProject(t *testing.T) Options {
	t.Helper()
	skipWindowsPaths(t)
	home := t.TempDir()
	proj := filepath.Join(home, "proj")
	for _, dir := range []string{"proj/sub", "sibling/deep", "Documents"} {
		if err := os.MkdirAll(filepath.Join(home, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for link, target := range map[string]string{"out": "../sibling", "in": "sub", "gone": "../missing", "up": ".."} {
		if err := os.Symlink(target, filepath.Join(proj, link)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(proj, filepath.Join(home, "alias")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", filepath.Join(home, "sibling", "deep"))
	return Options{Dir: proj, Home: home, Protected: protected.New(home), GOOS: "linux"}
}

func TestRouteFollowsLinks(t *testing.T) {
	opts := linkedProject(t)
	for want, commands := range map[Route][]string{
		RouteReview: {
			"echo hello > out/file.txt", "rm out/file.txt", "mkdir -p out/new/dir", "echo x > gone", "echo x > gone/a", "echo x > sub/../out/a",
			"echo x > out/../a", "cd out && touch a", "npm install && touch out/a",
		},
		RouteSandbox: {"echo hello > file.txt", "rm in/a", "mkdir -p new/dir", "echo x > sub/../a", "echo x > ../alias/a"},
		RouteBlocked: {"rm -rf up/Documents", "find up/Documents -delete"},
	} {
		for _, command := range commands {
			a := AssessShellCommand(command, policyFor(t, sp.ProfileAuto), opts)
			got, reason := a.Route(opts.Home, opts.Dir)
			if got != want {
				t.Errorf("%q: route %s (%s), want %s", command, got, reason, want)
			}
			if want == RouteReview && a.NetworkConfinable() {
				t.Errorf("%q is network confinable", command)
			}
		}
	}
	opts.Dir = filepath.Join(opts.Home, "alias")
	if got, reason := routeOf(t, "echo x > file.txt", opts); got != RouteSandbox {
		t.Errorf("project opened through a link: %s (%s)", got, reason)
	}
}

func TestRouteCredentialRetrieval(t *testing.T) {
	checkRoutes(t, map[Route][]string{
		RoutePerson: {
			"gh auth token", "glab auth token", "gh auth token --hostname github.com", "gh auth status --show-token", "gh auth status -t",
			"security find-generic-password -s myapp -w", "security find-internet-password -s x", "security -q dump-keychain", "security export -k x",
			"security -i", "security $X", "npm test && gh auth token", "gh auth token | wc -c", "echo $(gh auth token)",
			"sh -c 'security find-generic-password -s myapp -w'", "git push && glab auth token",
		},
		RouteReview:  {"gh auth status", "gh pr list", "gh issue create -t 'auth token'", "gh search code auth token"},
		RouteSandbox: {"security find-identity -v"},
	})
}

func TestRouteGlobBelongsToItsOperand(t *testing.T) {
	skipWindowsPaths(t)
	opts := routeOptions()
	opts.Glob = func(string, string) ([]string, error) {
		return []string{"/Users/u/Downloads/new.zip", "/Users/u/Downloads/old.zip"}, nil
	}
	for command, want := range map[string]Route{
		"ls ~/Downloads/* && rm ~/Downloads/old.zip": RouteReview,
		"rm ~/Downloads/old.zip; cat ~/Downloads/*":  RouteReview,
		"rm ~/Downloads/old.zip < ~/Downloads/*":     RouteReview,
		"rm ~/Downloads/*":                           RouteBlocked,
		"env rm -f ~/Downloads/*":                    RouteBlocked,
		"ls ~/Downloads/* && rm ~/Downloads/*":       RouteBlocked,
		"mv ~/Downloads/* sub":                       RouteBlocked,
		"cp ~/Downloads/* . && rm ~/Downloads/a.zip": RouteReview,
	} {
		if got, reason := routeOf(t, command, opts); got != want {
			t.Errorf("%q: route %s (%s), want %s", command, got, reason, want)
		}
	}
}

func TestRouteGitFolder(t *testing.T) {
	checkRoutes(t, map[Route][]string{
		RouteReview: {
			"git -C ../other diff --output=changes.patch", "git -C .. -C other diff --output changes.patch", "git -C \"$X\" diff --output=changes.patch",
			"git -C ../other log > ../other/a",
		},
		RouteSandbox: {
			"git -C sub diff --output=changes.patch", "git -C ../other diff > changes.patch", "git diff -C --output=changes.patch",
			"git -C ../other diff --output=/Users/u/proj/changes.patch",
		},
	})
	for command, want := range map[string]string{
		"git -C ../other diff --output=changes.patch":    "/Users/u/other/changes.patch",
		"git -C .. -C other diff --output changes.patch": "/Users/u/other/changes.patch",
		"git -C ../other diff > changes.patch":           "/Users/u/proj/changes.patch",
		"cd sub && git -C ../../other diff --output=x":   "/Users/u/other/x",
	} {
		a := AssessShellCommand(command, policyFor(t, sp.ProfileAuto), routeOptions())
		if got := targetsOf(a, sp.SettingFileOverwrite); len(got) != 1 || got[0] != want {
			t.Errorf("%q writes %v, want %s", command, got, want)
		}
	}
}

func TestRoutePackageVerbs(t *testing.T) {
	routeOf(t, "pip - --version", routeOptions())
	checkRoutes(t, map[Route][]string{
		RouteReview: {
			"npm --prefix test install lodash", "npm -w test install x", "npm --prefix=run install x", "pnpm --filter build add x", "pnpm -C test install",
			"yarn --cwd test add x", "yarn --cwd build", "cargo --manifest-path test install x", "cargo --color build install x",
			"npm --mystery test install x", "npm --prefix list install x", "npm --mystery list install x", "pip --proxy list install x",
			"npm --prefix ../other test", "npm test --prefix ../other", "yarn --cwd=\"$X\" test", "cargo test --manifest-path ../other/Cargo.toml",
			"cargo +nightly install x", "cargo test --target-dir ../other/target",
		},
		RouteSandbox: {
			"npm --prefix frontend test", "npm -w client run build", "npm --prefix=frontend run lint", "npm -s test", "npm --silent --workspace client test",
			"pnpm -w test", "pnpm --filter client build", "pnpm -r run build", "pnpm -C frontend test", "yarn --cwd frontend test", "yarn --cwd=frontend build",
			"cargo --manifest-path sub/Cargo.toml build", "cargo +nightly fmt", "cargo -q test", "cargo test --manifest-path sub/Cargo.toml",
			"npm test -- --prefix ../other", "npm ls", "npm --version", "pip list",
		},
	})
}

func TestRouteFindBranches(t *testing.T) {
	checkRoutes(t, map[Route][]string{
		RouteSandbox: {
			"find . \\( -name '*.pyc' -o -name '*.pyo' \\) -delete", "find . -name '*.tmp' -not -path './vendor/*' -delete",
			"find . -not -path './vendor/*' -name '*.tmp' -delete", "find . -name '*.a' -delete -o -name '*.b' -delete",
			"find . -name vendor -prune -o -name '*.tmp' -delete", "find . ! ! -name '*.tmp' -delete",
			"find . -name '*.tmp' -exec echo {} \\; -delete", "find . -type f -a \\( -empty -or -name '*.o' \\) -delete",
			"find . ! \\( ! -name '*.o' -o -type d \\) -delete",
		},
		RouteBlocked: {
			"find . \\( -name '*.pyc' -o -type f \\) -delete", "find . \\( -name '*.pyc' -o -name '*' \\) -delete", "find . -name '*.pyc' -o -delete",
			"find . -not -path './vendor/*' -delete", "find . -not \\( -name a -o -name b \\) -delete", "find . ! \\( ! -name a -a ! -name b \\) -o -delete",
			"find . -name a -delete -o -delete", "find . -name keep -prune -o -delete", "find . -name a , -delete", "find . \\( -name a -delete",
			"find . -name a -o \\( -type f -delete \\)", "find . -name a -surprise -delete",
			"cd ~ && find . \\( -name '*.pyc' -o -name '*.pyo' \\) -delete",
		},
	})
}

func TestRoutePossibleFolders(t *testing.T) {
	checkRoutes(t, map[Route][]string{
		RouteBlocked: {
			"cd ~; rm -rf *", "cd ~\nrm -rf *", "cd ~/Documents; find . -delete", "cd ~/Documents\nfind . -delete", "cd ..; rm -rf *",
			"cd ~ || exit 1; rm -rf *", "cd ~; cd Documents; rm -rf *", "cd ~; cd \"$X\"; rm -rf *", "cd ~; sh -c 'rm -rf *'", "(cd ~; rm -rf *)",
			"if cd ~; then rm -rf *; fi", "if true; then cd ~; fi; rm -rf *", "for i in 1; do cd ~; done; rm -rf *",
			"f() { cd ~; }; f; rm -rf *", "f() { rm -rf *; }; cd ~; f", "pushd ~; rm -rf *", "eval 'cd ~'; rm -rf *",
			"cd ~; env -C Documents find . -delete", "cd ~; rm -rf Documents", "cd ~; cat .cvkeharness/config.yaml", "cd ~; find . -name '*.pyc' -delete",
			"cd build; find . -delete", "while true; do cd ..; done; rm -rf *",
		},
		RouteReview: {
			"cd \"$X\"; rm -rf *", "cd \"$X\" && rm -rf *", "cd \"$X\" && find . -delete", "cd sub; rm -rf *", "cd ~; rm notes.txt", "cd /tmp; rm -rf *",
			"cd build || exit 1; find . -delete", "(cd ~); cd sub; rm -rf *", "cd ~ && ls; rm notes.txt",
		},
		RouteSandbox: {"(cd ~ && ls); rm -rf *", "(cd ~; ls); rm a"},
	})
}

func TestRoutePossibleFoldersInDeepProject(t *testing.T) {
	skipWindowsPaths(t)
	opts := routeOptions()
	opts.Dir = "/Users/u/a/b/proj"
	for _, command := range []string{"for i in 1 2 3; do cd ..; done; rm -rf *", "while cd ..; do ls; done; rm -rf *"} {
		if got, reason := routeOf(t, command, opts); got != RouteBlocked {
			t.Errorf("%q: route %s (%s), want blocked", command, got, reason)
		}
	}
}

func TestRouteWorkIsBounded(t *testing.T) {
	skipWindowsPaths(t)
	var folders strings.Builder
	for i := range 25 {
		fmt.Fprintf(&folders, "cd /x%d; ", i)
	}
	start := time.Now()
	for _, command := range []string{
		folders.String() + "rm " + strings.Repeat("a ", 1500),
		folders.String() + "rm" + manyNames(1500),
		strings.Repeat("while :; do cd ..; ", 10) + strings.Repeat("done; ", 9) + "done; rm -rf *",
	} {
		if got, _ := routeOf(t, command, routeOptions()); got == RouteSandbox || got == RouteRead {
			t.Errorf("%.40q: route %s", command, got)
		}
	}
	if took := time.Since(start); took > 20*time.Second {
		t.Errorf("routing took %s", took)
	}
}

func manyNames(n int) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, " a%d", i)
	}
	return b.String()
}
