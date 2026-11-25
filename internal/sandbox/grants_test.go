//go:build unix

package sandbox

import (
	"fmt"
	"io/fs"
	"math/rand/v2"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/glebenator/cvkeharness/internal/protected"
	"github.com/glebenator/cvkeharness/internal/secrets"
)

// realTemp returns a symlink-free temp dir (macOS t.TempDir is under the
// /var -> /private/var symlink).
func realTemp(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func mkfile(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func grantPaths(gs []grant) []string {
	var out []string
	for _, g := range gs {
		out = append(out, g.Path)
	}
	return out
}

func plan(t *testing.T, prot []string, home string, roots ...string) []grant {
	t.Helper()
	return planDenied(t, prot, home, nil, roots...)
}

func planDenied(t *testing.T, prot []string, home string, denied func(string) bool, roots ...string) []grant {
	t.Helper()
	var homes []string
	if home != "" {
		homes = []string{home}
	}
	p := newPlanner(prot, homes, denied)
	for _, r := range roots {
		p.add(r, accRead)
	}
	gs, err := p.result()
	if err != nil {
		t.Fatal(err)
	}
	return gs
}

func TestPlannerHomeSplitSkipsDotfilesAndProtected(t *testing.T) {
	root := realTemp(t)
	home := filepath.Join(root, "home", "u")
	for _, f := range []string{".ssh/id_ed25519", ".cvkeharness/state.db", ".bashrc", "notes.txt", "proj/main.go"} {
		mkfile(t, filepath.Join(home, f))
	}
	if err := os.Symlink(filepath.Join(home, ".ssh"), filepath.Join(home, "keys")); err != nil {
		t.Fatal(err)
	}
	prot := protected.New(home).Entries()
	// cwd == $HOME, an ancestor of $HOME, and $HOME through a symlinked root.
	link := filepath.Join(root, "homelink")
	if err := os.Symlink(home, link); err != nil {
		t.Fatal(err)
	}
	for _, r := range []string{home, filepath.Join(root, "home"), link} {
		got := grantPaths(plan(t, prot, home, r))
		want := []string{filepath.Join(home, "notes.txt"), filepath.Join(home, "proj")}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("root %s: grants %v, want %v", r, got, want)
		}
	}
}

func TestPlannerEtcStyleSubtraction(t *testing.T) {
	root := realTemp(t)
	etc := filepath.Join(root, "etc")
	for _, f := range []string{"passwd", "shadow", "sudoers.d/x", "ssh/sshd_config", "ssh/ssh_host_ed25519_key", "ssl/certs/ca.pem"} {
		mkfile(t, filepath.Join(etc, f))
	}
	prot := []string{etc + "/shadow", etc + "/sudoers.d", etc + "/ssh/ssh_host_*"}
	got := grantPaths(plan(t, prot, "", etc))
	want := []string{etc + "/passwd", etc + "/ssh/sshd_config", etc + "/ssl"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("grants %v, want %v", got, want)
	}
}

func TestPlannerDropsProtectedAndDeniedRoots(t *testing.T) {
	root := realTemp(t)
	mkfile(t, filepath.Join(root, "s/.ssh/k"))
	mkfile(t, filepath.Join(root, "s/app.pem"))
	mkfile(t, filepath.Join(root, "s/ok"))
	prot := []string{filepath.Join(root, "s/.ssh")}
	p := newPlanner(prot, nil, func(s string) bool { return strings.HasSuffix(s, ".pem") })
	p.add(filepath.Join(root, "s/.ssh/k"), accRead) // inside protected
	p.add(filepath.Join(root, "s"), accRead)        // split; .pem denied
	p.add("relative/path", accRead)                 // ignored
	gs, _ := p.result()
	if got, want := grantPaths(gs), []string{filepath.Join(root, "s/ok")}; !reflect.DeepEqual(got, want) {
		t.Fatalf("grants %v, want %v", got, want)
	}
}

func TestPlannerUnlistableSplitGrantsNothing(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	root := realTemp(t)
	mkfile(t, filepath.Join(root, "d/.ssh/k"))
	mkfile(t, filepath.Join(root, "d/f"))
	if err := os.Chmod(filepath.Join(root, "d"), 0o300); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(root, "d"), 0o755) })
	if gs := plan(t, []string{filepath.Join(root, "d/.ssh")}, "", filepath.Join(root, "d")); len(gs) != 0 {
		t.Fatalf("grants %v, want none", gs)
	}
}

func TestPlannerGrantLimit(t *testing.T) {
	root := realTemp(t)
	big := filepath.Join(root, "big")
	mkfile(t, filepath.Join(big, ".ssh/k"))
	for i := 0; i <= maxGrants; i++ {
		mkfile(t, filepath.Join(big, fmt.Sprintf("f%05d", i)))
	}
	p := newPlanner([]string{filepath.Join(big, ".ssh")}, nil, nil)
	p.add(big, accRead)
	if _, err := p.result(); err != errTooManyGrants {
		t.Fatalf("err = %v, want errTooManyGrants", err)
	}
}

func TestParseMountinfoAndBindAliases(t *testing.T) {
	mi := strings.Join([]string{
		`22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw`,
		`23 22 8:2 / /home rw - ext4 /dev/sda2 rw`,
		`24 22 0:5 / /proc rw - proc proc rw`,
		`30 22 8:2 /u /srv/u rw - ext4 /dev/sda2 rw`,           // exposes /home/u/.ssh
		`31 22 8:2 /u/.ssh/keys /mnt/k rw - ext4 /dev/sda2 rw`, // inside protected
		`32 22 8:1 / /mnt/root\040fs rw - ext4 /dev/sda1 rw`,   // whole root fs again
		`33 22 8:2 /other /srv/o rw - ext4 /dev/sda2 rw`,       // unrelated subtree
		`garbage`,
	}, "\n")
	mounts := parseMountinfo(mi)
	if len(mounts) != 7 || mounts[5].Point != "/mnt/root fs" {
		t.Fatalf("parsed %+v", mounts)
	}
	got := bindAliases([]string{"/home/u/.ssh", "/etc/ssh/ssh_host_*"}, mounts)
	sort.Strings(got)
	// /mnt/root fs/home/u/.ssh is the root filesystem's (shadowed) copy of
	// the path: a harmless extra deny.
	want := []string{"/mnt/k", "/mnt/root fs/etc/ssh/ssh_host_*", "/mnt/root fs/home/u/.ssh", "/srv/u/.ssh"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("aliases %q, want %q", got, want)
	}
}

// TestRulesetCoverageRandomized builds random trees (dirs, files, dotfiles,
// symlinks to protected dirs and to ancestors, symlinked roots), plans grants
// for random roots and checks the Landlock-relevant invariant: no grant is,
// is beneath, or is an ancestor of a protected path's real location, and
// every grant is a realpath. Landlock grants by resolved path, so this is
// exactly "no rule covers a protected path".
func TestRulesetCoverageRandomized(t *testing.T) {
	for seed := uint64(1); seed <= 150; seed++ {
		t.Run(fmt.Sprint(seed), func(t *testing.T) { coverageTrial(t, seed) })
	}
}

func coverageTrial(t *testing.T, seed uint64) {
	rng := rand.New(rand.NewPCG(seed, 0x5eed))
	root := realTemp(t)
	home := filepath.Join(root, "home", "u")
	names := []string{"a", "b", "etc", "ssh", ".ssh", ".x", "proj", "srv", "data", "keys", ".env", "tls.pem", ".kube", "[x]"}
	var dirs []string
	var grow func(dir string, depth int)
	grow = func(dir string, depth int) {
		dirs = append(dirs, dir)
		if depth == 0 {
			return
		}
		for i := rng.IntN(4); i >= 0; i-- {
			name := names[rng.IntN(len(names))]
			child := filepath.Join(dir, name)
			if rng.IntN(3) == 0 {
				mkfile(t, child+"f")
				continue
			}
			if err := os.MkdirAll(child, 0o755); err != nil {
				t.Fatal(err)
			}
			grow(child, depth-1)
		}
	}
	for _, f := range []string{".ssh/id_rsa", ".cvkeharness/state", ".docker/config.json", "notes", "proj/f"} {
		mkfile(t, filepath.Join(home, f))
	}
	grow(root, 3)
	grow(home, 2)

	// Random extra protected entries, some as glob patterns.
	prot := protectedPatterns([]string{home})
	for i := rng.IntN(4); i > 0; i-- {
		d := dirs[rng.IntN(len(dirs))]
		if d == root {
			continue
		}
		if rng.IntN(3) == 0 {
			prot = append(prot, filepath.Join(escapeGlob(filepath.Dir(d)), escapeGlob(filepath.Base(d)[:1])+"*"))
		} else {
			prot = append(prot, escapeGlob(d))
		}
	}
	// Symlinks: to protected dirs, to ancestors, and dangling.
	for i := 0; i < 6; i++ {
		at := filepath.Join(dirs[rng.IntN(len(dirs))], fmt.Sprintf("ln%d", i))
		targets := []string{filepath.Join(home, ".ssh"), home, root, dirs[rng.IntN(len(dirs))], filepath.Join(root, "missing")}
		_ = os.Symlink(targets[rng.IntN(len(targets))], at)
	}
	var roots []string
	for i := 1 + rng.IntN(4); i > 0; i-- {
		cands := append([]string{root, home, filepath.Join(root, "home")}, dirs...)
		r := cands[rng.IntN(len(cands))]
		if rng.IntN(4) == 0 {
			r = filepath.Join(r, fmt.Sprintf("ln%d", rng.IntN(6))) // maybe a symlinked root
		}
		roots = append(roots, r)
	}

	gs := planDenied(t, prot, home, secrets.IsCredentialTarget, roots...)
	realRoots := map[string]bool{} // a root naming a dotfile itself is granted
	for _, r := range roots {
		if real, err := filepath.EvalSymlinks(r); err == nil {
			realRoots[real] = true
		}
	}

	// Real locations of everything protected: walk the tree and collect
	// every path whose real path the protected patterns cover.
	checker := newPlanner(prot, nil, nil)
	var protectedReal []string
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		if checker.isProtected(splitPath(p)) {
			protectedReal = append(protectedReal, p)
		}
		return nil
	})
	for _, g := range gs {
		if real, err := filepath.EvalSymlinks(g.Path); err != nil || real != g.Path {
			t.Fatalf("seed %d: grant %s is not a realpath (%s, %v)", seed, g.Path, real, err)
		}
		gp := splitPath(g.Path)
		if checker.isProtected(gp) || checker.mustSplit(gp) {
			t.Fatalf("seed %d: grant %s covers a protected pattern %v", seed, g.Path, prot)
		}
		for _, pr := range protectedReal {
			if within(pr, g.Path) || within(g.Path, pr) {
				t.Fatalf("seed %d: grant %s overlaps protected %s", seed, g.Path, pr)
			}
		}
		if g.Access != accList && secrets.IsCredentialTarget(g.Path) {
			t.Fatalf("seed %d: credential path granted: %s", seed, g.Path)
		}
		if entries, err := os.ReadDir(g.Path); err == nil {
			for _, e := range entries {
				child := filepath.Join(g.Path, e.Name())
				if !secrets.IsCredentialTarget(child) || e.Type()&fs.ModeSymlink != 0 {
					continue
				}
				if g.Access != accList || e.IsDir() {
					t.Fatalf("seed %d: grant %s (access %d) covers credential child %s", seed, g.Path, g.Access, child)
				}
			}
		}
		if filepath.Dir(g.Path) == home && strings.HasPrefix(filepath.Base(g.Path), ".") && !realRoots[g.Path] {
			t.Fatalf("seed %d: home dotfile granted: %s", seed, g.Path)
		}
		if within(home, g.Path) {
			t.Fatalf("seed %d: grant %s covers $HOME", seed, g.Path)
		}
	}
}

// within reports whether p is base or beneath it.
func within(p, base string) bool {
	rel, err := filepath.Rel(base, p)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, "../")
}

func TestEscapeGlob(t *testing.T) {
	for _, lit := range []string{"plain", "backup[2026]", "a*b", "q?", `back\slash`, "[", "]", "x[!a]"} {
		if ok, err := path.Match(escapeGlob(lit), lit); err != nil || !ok {
			t.Errorf("escapeGlob(%q) = %q does not match itself (%v)", lit, escapeGlob(lit), err)
		}
	}
	for lit, other := range map[string]string{"backup[2026]": "backup2", "a*b": "axxb", "q?": "qz"} {
		if ok, _ := path.Match(escapeGlob(lit), other); ok {
			t.Errorf("escapeGlob(%q) matches %q", lit, other)
		}
	}
}

// TestPlannerHomeWithGlobChars: a home path is literal; "[2026]" in it must
// not turn its protected entries into patterns that fail to match it.
func TestPlannerHomeWithGlobChars(t *testing.T) {
	root := realTemp(t)
	home := filepath.Join(root, "backup[2026]", "u*")
	for _, f := range []string{".ssh/id_ed25519", "Library/Keychains/login.keychain-db", "Library/Prefs/p", "notes.txt"} {
		mkfile(t, filepath.Join(home, f))
	}
	prot := protectedPatterns([]string{home})
	for _, r := range []string{filepath.Join(home, "Library"), filepath.Join(home, ".ssh"), root} {
		for _, g := range plan(t, prot, home, r) {
			if strings.Contains(g.Path, "Keychains") || strings.Contains(g.Path, ".ssh") || within(home, g.Path) {
				t.Errorf("root %s: grant %s exposes a protected entry", r, g.Path)
			}
		}
	}
	if got, want := grantPaths(plan(t, prot, home, filepath.Join(home, "Library"))), []string{filepath.Join(home, "Library", "Prefs")}; !reflect.DeepEqual(got, want) {
		t.Errorf("grants %v, want %v", got, want)
	}
}

// TestProtectedPatternsCoverRealHome: entries are protected under the
// home's real spelling even when the symlinked component has glob chars.
func TestProtectedPatternsCoverRealHome(t *testing.T) {
	root := realTemp(t)
	real := filepath.Join(root, "real[1]")
	mkfile(t, filepath.Join(real, ".ssh", "k"))
	link := filepath.Join(root, "link[1]")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	checker := newPlanner(protectedPatterns([]string{link}), nil, nil)
	for _, p := range []string{filepath.Join(real, ".ssh", "k"), filepath.Join(link, ".ssh"), filepath.Join(real, ".kube"), filepath.Join(real, ".config", "gcloud")} {
		if !checker.isProtected(splitPath(p)) {
			t.Errorf("%s not protected", p)
		}
	}
	if checker.isProtected(splitPath(filepath.Join(real, "notes"))) {
		t.Error("ordinary file protected")
	}
}

func TestBindAliasesEscapeMountPaths(t *testing.T) {
	root := realTemp(t)
	home := filepath.Join(root, "home", "u")
	point := filepath.Join(root, "srv", "backup[2026]")
	mounts := []mountEntry{
		{Dev: "8:1", Root: "/", Point: "/"},
		{Dev: "8:2", Root: "/u", Point: home},
		{Dev: "8:2", Root: "/u", Point: point},       // $HOME again, glob chars in the point
		{Dev: "8:2", Root: "/x[1]", Point: "/mnt/x"}, // glob chars in the root: unrelated
	}
	prot := []string{escapeGlob(home) + "/.ssh"}
	aliases := bindAliases(prot, mounts)
	if want := escapeGlob(point) + "/.ssh"; !reflect.DeepEqual(aliases, []string{want}) {
		t.Fatalf("aliases %q, want [%q]", aliases, want)
	}
	// The planner sees the bind as an ordinary directory tree.
	mkfile(t, filepath.Join(point, ".ssh", "id_ed25519"))
	mkfile(t, filepath.Join(point, "notes"))
	got := grantPaths(plan(t, append(prot, aliases...), "", filepath.Join(root, "srv")))
	if want := []string{filepath.Join(point, "notes")}; !reflect.DeepEqual(got, want) {
		t.Fatalf("grants %v, want %v", got, want)
	}
	// A root with glob chars is matched literally.
	if got := bindAliases([]string{"/x[1]/s/.ssh"}, []mountEntry{{Dev: "1:1", Root: "/", Point: "/"}, {Dev: "1:1", Root: "/x[1]", Point: "/m"}}); len(got) != 0 {
		t.Errorf("pattern [1] matched mount root x[1] literally: %q", got)
	}
	if got := bindAliases([]string{escapeGlob("/x[1]") + "/s/.ssh"}, []mountEntry{{Dev: "1:1", Root: "/", Point: "/"}, {Dev: "1:1", Root: "/x[1]", Point: "/m"}}); !reflect.DeepEqual(got, []string{"/m/s/.ssh"}) {
		t.Errorf("escaped entry under mount root x[1]: %q", got)
	}
}

// TestPlannerWithholdsCredentialChildren documents the per-directory rule:
// credential-named direct children of a granted directory are withheld and
// the directory stays listable, unless a withheld entry is a directory.
func TestPlannerWithholdsCredentialChildren(t *testing.T) {
	root := realTemp(t)
	for _, f := range []string{"proj/.env", "proj/tls.key", "proj/main.go", "proj/sub/x", "proj/sub/deep/.env",
		"ops/.kube/config", "ops/run.sh", "clean/a", "clean/b/c"} {
		mkfile(t, filepath.Join(root, f))
	}
	got := map[string]access{}
	for _, g := range planDenied(t, nil, "", secrets.IsCredentialTarget,
		filepath.Join(root, "proj"), filepath.Join(root, "ops"), filepath.Join(root, "clean")) {
		got[strings.TrimPrefix(g.Path, root+"/")] = g.Access
	}
	want := map[string]access{
		"proj":         accList, // listable, .env and tls.key withheld
		"proj/main.go": accRead,
		"proj/sub":     accRead, // whole: no credential direct child (sub/deep/.env stays readable)
		"ops/run.sh":   accRead, // ops not listable: .kube is a directory
		"clean":        accRead,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("grants %v, want %v", got, want)
	}
}

func TestPlannerDevicesIgnoreProtectedSet(t *testing.T) {
	fi, err := os.Lstat("/dev/null")
	if err != nil || fi.Mode()&fs.ModeCharDevice == 0 {
		t.Skip("no /dev/null character device")
	}
	p := newPlanner([]string{"/dev"}, nil, nil)
	p.addDevice("/dev/null", accRead|accDev)
	p.add("/dev", accRead)
	p.addDevice("/etc/passwd", accRead) // not a device
	gs, err := p.result()
	if err != nil {
		t.Fatal(err)
	}
	if want := []grant{{Path: "/dev/null", Access: accRead | accDev}}; !reflect.DeepEqual(gs, want) {
		t.Fatalf("grants %v, want %v", gs, want)
	}
}
