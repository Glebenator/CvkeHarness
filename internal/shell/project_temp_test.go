// Tests which temp folder writes the project sandbox can carry out.

package shell

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

func TestTempFolderRoute(t *testing.T) {
	e, _ := autoEngine(t)
	host := os.Getenv("TMPDIR")
	testRepository(t, e.Options.Dir)
	for route, commands := range map[Route][]string{
		RouteReview: {
			"touch " + host + "/a", "echo x > " + host + "/a", "rm " + host + "/a", "cp clean.txt " + host, "mkdir -p " + host + "/x/y",
			"touch $TMPDIR/../a", "touch \"$TMPDIR/../../home/work/a\"", "TMPDIR=" + host + "; touch $TMPDIR/a", "TMPDIR=.. touch a && touch $TMPDIR/a",
			"unset TMPDIR; touch $TMPDIR/a", "read TMPDIR; touch $TMPDIR/a", "read TMP\"DIR\"; touch $TMPDIR/a", "TMP\\\nDIR=..; touch $TMPDIR/a", "read TMP\\DIR; touch $TMPDIR/a", "touch \"${TMPDIR:-/tmp}/a\"",
			"touch $TMPDIRS/a", "touch \"${TMPDIR}a\"", "touch '$TMPDIR/../../a'", "ssh h.example.com 'touch $TMPDIR/a'", "npm install && touch " + host + "/a",
		},
		RouteSandbox: {
			"echo x > $TMPDIR/a", "touch \"$TMPDIR/a\" \"${TMPDIR}/b\"", "go vet ./... > \"$TMPDIR/out.txt\" 2>&1", "cp clean.txt $TMPDIR",
			"mkdir -p \"$TMPDIR/x\" && touch \"$TMPDIR/x/a\"", "sh -c 'touch \"$TMPDIR/a\"'", "rm -rf \"$TMPDIR/x\"",
		},
	} {
		for _, command := range commands {
			x, err := e.Preflight(command)
			if got, reason := x.Route(); err != nil || got != route || x.NeedsApproval() != (route == RouteReview) {
				t.Errorf("%q: route %s (%s), %v, want %s", command, got, reason, err, route)
			}
		}
	}
	x, err := e.Preflight("npm install && touch " + host + "/a")
	if err != nil || x.mode != approvedShell {
		t.Errorf("a temp folder write is kept in the sandbox: %q, %v", x.mode, err)
	}
	if x, err := e.Preflight("npm install && touch $TMPDIR/a"); err != nil || x.mode != projectNetwork {
		t.Errorf("a private temp folder write leaves the sandbox: %q, %v", x.mode, err)
	}
	e.Policy = policyFor(t, sp.ProfileReasonable)
	a := AssessShellCommand("touch $TMPDIR/a", e.Policy, e.Options)
	if !targetHas(a, sp.SettingFileCreate, "/home/work/*/a") {
		t.Errorf("the classification changed outside auto: %+v", a.Effects)
	}
}

func TestPrivateTempFolderIsWritable(t *testing.T) {
	e := realAutoEngine(t)
	if out := runSilently(t, e, "echo hello > \"$TMPDIR/a\" && cat \"$TMPDIR/a\""); out.ExitCode != 0 || !strings.Contains(out.Text, "hello") {
		t.Errorf("%+v", out)
	}
}

func TestMoveToPrivateTempIsADelete(t *testing.T) {
	e, _ := autoEngine(t)
	writeProjectFile(t, filepath.Join(e.Options.Dir, "src", "main.go"), "package main\n")
	for _, repository := range []bool{false, true} {
		if repository {
			testRepository(t, e.Options.Dir)
			writeProjectFile(t, filepath.Join(e.Options.Dir, "src", "main.go"), "package edited\n")
		}
		for _, command := range []string{"mv src \"$TMPDIR/x\"", "mv -t $TMPDIR src", "mv src $TMPDIR"} {
			if x, err := e.Preflight(command); err != nil || !x.NeedsApproval() || len(x.DeleteTargets()) != 1 {
				t.Errorf("%q, repository %t: needs approval %t, %+v, %v", command, repository, x.NeedsApproval(), x.DeleteTargets(), err)
			}
		}
	}
	if x, err := e.Preflight("mv clean.txt $TMPDIR"); err != nil || x.NeedsApproval() {
		t.Errorf("moving a committed file asks: %v", err)
	}
}
