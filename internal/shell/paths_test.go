package shell

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

// pathMax is the platform's PATH_MAX: lstat of a longer absolute path fails
// with ENAMETOOLONG even when the child can open the relative spelling.
func pathMax() int {
	if runtime.GOOS == "darwin" {
		return 1024
	}
	return 4096
}

// assertNotAutoAllowed fails when command would run without approval or
// would print the fixture key when run without one.
func assertNotAutoAllowed(t *testing.T, e *Engine, command, key string) *Execution {
	t.Helper()
	x, err := e.Preflight(command)
	if err == nil && !x.NeedsApproval() {
		t.Fatalf("%q was auto-allowed: %+v", command, x.Assessment())
	}
	if err == nil {
		out, err := x.Run(t.Context(), nil)
		if !errors.Is(err, ErrApprovalRequired) || strings.Contains(out.Text, key) {
			t.Fatalf("%q ran without approval: %+v %v", command, out, err)
		}
	}
	return x
}

func TestLongRelativeSymlinkToCredentialIsNotAutoAllowed(t *testing.T) {
	e, _ := executionEngine(t, "cat")
	dir := e.Options.Dir
	const key = "fixture-key-material-91c2"
	if err := os.Mkdir(filepath.Join(dir, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, ".ssh", "id_rsa")
	if err := os.WriteFile(target, []byte(key+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A relative operand the child can open (shorter than PATH_MAX) whose
	// absolute spelling is longer than PATH_MAX.
	want := pathMax() + 16 - len(dir) - 1
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	var rel string
	for len(rel)+len("link")+1 < want {
		name := strings.Repeat("d", min(200, want-len(rel)-len("link")-2))
		next := filepath.Join(rel, name)
		if err := root.Mkdir(next, 0o700); err != nil {
			t.Fatal(err)
		}
		rel = next
	}
	rel = filepath.Join(rel, "link")
	if err := root.Symlink(target, rel); err != nil {
		t.Fatal(err)
	}
	if len(rel) >= pathMax() || len(dir)+1+len(rel) <= pathMax() {
		t.Fatalf("fixture lengths: rel %d abs %d", len(rel), len(dir)+1+len(rel))
	}
	assertNotAutoAllowed(t, e, "cat "+rel, key)
}

func TestAlternateSpellingOfCredentialIsRefused(t *testing.T) {
	e, _ := executionEngine(t, "cat")
	const key = "fixture-key-material-5d7e"
	if err := os.WriteFile(filepath.Join(e.Options.Dir, "id_rsa"), []byte(key+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, spelling := range []string{"./id_rſa", "./ID_RSA", "./Id_Rsa"} {
		if _, err := os.Stat(filepath.Join(e.Options.Dir, spelling)); err != nil {
			// A case-sensitive file system: the spelling names nothing,
			// so running it cannot read the key.
			x, err := e.Preflight("cat " + spelling)
			if err == nil && !x.NeedsApproval() {
				if out, _ := x.Run(t.Context(), nil); strings.Contains(out.Text, key) {
					t.Fatalf("%s printed the key: %q", spelling, out.Text)
				}
			}
			continue
		}
		x := assertNotAutoAllowed(t, e, "cat "+spelling, key)
		if !effectsHave(x.Assessment(), sp.SettingCredentialAccess) {
			t.Errorf("%s opens the credential but has no credential effect: %+v", spelling, x.Assessment())
		}
	}
}

func TestUnresolvablePathNeedsApproval(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory permissions")
	}
	e, _ := executionEngine(t, "cat")
	locked := filepath.Join(e.Options.Dir, "locked")
	if err := os.Mkdir(locked, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(locked, "f"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })
	x, err := e.Preflight("cat locked/f")
	if err != nil || !x.NeedsApproval() || x.Confined() && x.Assessment().Plan != nil {
		t.Fatalf("unverifiable path: %+v %v", x.Assessment(), err)
	}
	if !strings.Contains(strings.Join(x.Assessment().Reasons, "\n"), "cannot be verified") {
		t.Fatalf("no clear reason: %q", x.Assessment().Reasons)
	}
}
