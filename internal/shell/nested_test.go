// Tests that a command which starts the harness itself is sent to a person.

package shell

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/glebenator/cvkeharness/internal/protected"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

func TestNestedHarnessNeedsAPerson(t *testing.T) {
	skipWindowsPaths(t)
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	own, other := filepath.Join(home, "own"), filepath.Join(home, "other")
	for dir, module := range map[string]string{own: harnessModule, other: "example.com/other"} {
		if err := os.MkdirAll(filepath.Join(dir, "sub"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("// x\nmodule "+module+" // y\n\ngo 1.26\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		dir      string
		route    Route
		commands []string
	}{
		{own, RoutePerson, []string{
			"go run . run 'push it'", "go run ./", "go run main.go run x", "go run -race -tags a,b . run x", "go run ./...",
			"go run -C . . x", "go -C ../own run .", "cd sub && go run ..", "go run " + own, "go run \"$PWD\"", "cd sub && go run \"$X\"",
			"cd \"$X\" && go run .", "GOFLAGS=-v go run --ldflags -s .",
		}},
		{other, RoutePerson, []string{
			"cvkeharness run 'push it'", "./cvkeharness", "/usr/local/bin/cvkeharness run x", "CVKEHARNESS version", "cvkeharness-dev run x",
			"env A=b nohup cvkeharness run x", "echo push | cvkeharness run", "sh -c 'cvkeharness run x'", "make && ./bin/cvkeharness jobs",
			"find . -name x -exec cvkeharness run {} +", "sudo cvkeharness run x", "go run ../own run x", "cd ../own && go run .",
			"go run github.com/glebenator/cvkeharness@latest run x", "xargs cvkeharness run < f",
		}},
		{own, RouteSandbox, []string{"go test ./...", "go build -o cvkeharness .", "go run ./sub", "go vet .", "grep -r cvkeharness . > out"}},
		{other, RouteSandbox, []string{"go run . run x", "go run ./...", "go run main.go", "go run -exec . x.go", "go run \"$X\""}},
	} {
		opts := Options{Dir: tc.dir, Home: home, Protected: protected.New(home), GOOS: "darwin"}
		for _, command := range tc.commands {
			if got, reason := routeOf(t, command, opts); got != tc.route || reason == "" {
				t.Errorf("%q in %s: route %s (%s), want %s", command, filepath.Base(tc.dir), got, reason, tc.route)
			}
		}
	}
	opts := Options{Dir: own, Home: home, Protected: protected.New(home), GOOS: "darwin"}
	if got, _ := routeOf(t, "cvkeharness run x; rm -rf ~", opts); got != RouteBlocked {
		t.Errorf("a wipe beside a nested run: %s, want blocked", got)
	}
}

func TestNestedCheckOnlyInAuto(t *testing.T) {
	skipWindowsPaths(t)
	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(home, "go.mod"), []byte("module "+harnessModule+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	opts := Options{Dir: home, Home: home, Protected: protected.New(home)}
	for _, profile := range []sp.Profile{sp.ProfileAuto, sp.ProfileReasonable, sp.ProfileMinimal} {
		if got := AssessShellCommand("go run . run x", policyFor(t, profile), opts).facts.startsHarness; got != (profile == sp.ProfileAuto) {
			t.Errorf("%s: startsHarness = %t", profile, got)
		}
	}
}
