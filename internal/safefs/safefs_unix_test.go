//go:build linux || darwin

package safefs

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/glebenator/cvkeharness/internal/protected"
)

func TestSymlinkEscapesDenied(t *testing.T) {
	f := newFixture(t)
	ssh := filepath.Join(f.home, ".ssh")
	links := map[string]string{
		"final":        filepath.Join(ssh, "id_ed25519"),
		"intermediate": ssh,
		"relative":     "../home/.ssh",
		"state":        filepath.Join(f.home, ".cvkeharness"),
		"chain":        filepath.Join(f.work, "intermediate"),
	}
	for name, target := range links {
		if err := os.Symlink(target, filepath.Join(f.work, name)); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct{ name, path string }{
		{"final-component symlink", filepath.Join(f.work, "final")},
		{"intermediate-directory symlink", filepath.Join(f.work, "intermediate", "id_ed25519")},
		{"relative symlink target", filepath.Join(f.work, "relative", "id_ed25519")},
		{"symlink to symlink", filepath.Join(f.work, "chain", "id_ed25519")},
		{"state dir symlink", filepath.Join(f.work, "state", "hmac.key")},
		{"dot-dot after symlink", f.work + "/intermediate/../.ssh/id_ed25519"},
		{"dot-dot traversal", f.work + "/../../" + filepath.Base(f.base) + "/home/.ssh/id_ed25519"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			file, err := f.fsys.OpenFile(tc.path)
			if err == nil {
				file.Close()
				t.Fatalf("opened %s (real %s)", tc.path, file.RealPath())
			}
			if !errors.Is(err, ErrProtected) {
				t.Fatalf("err = %v, want ErrProtected", err)
			}
		})
	}
	if _, err := f.fsys.OpenDir(filepath.Join(f.work, "intermediate")); !errors.Is(err, ErrProtected) {
		t.Errorf("OpenDir via symlink err = %v", err)
	}
	if _, _, err := f.fsys.Lstat(filepath.Join(f.work, "intermediate", "id_ed25519")); !errors.Is(err, ErrProtected) {
		t.Errorf("Lstat via symlink err = %v", err)
	}
}

func TestBenignSymlinkResolvesToRealPath(t *testing.T) {
	f := newFixture(t)
	if err := os.Symlink("notes.txt", filepath.Join(f.work, "alias")); err != nil {
		t.Fatal(err)
	}
	file, err := f.fsys.OpenFile(filepath.Join(f.work, "alias"))
	if err != nil {
		t.Fatal(err)
	}
	realWork, _ := filepath.EvalSymlinks(f.work)
	if want := filepath.Join(realWork, "notes.txt"); file.RealPath() != want {
		t.Errorf("RealPath = %s, want %s", file.RealPath(), want)
	}
	if got := readAll(t, file); got != "hello\n" {
		t.Errorf("content %q", got)
	}
	info, real, err := f.fsys.Lstat(filepath.Join(f.work, "alias"))
	if err != nil || info.Mode()&os.ModeSymlink == 0 || filepath.Base(real) != "alias" {
		t.Errorf("Lstat = %v %s %v, want the symlink itself", info, real, err)
	}
}

func TestRefuseSymlinksOption(t *testing.T) {
	f := newFixture(t)
	if err := os.Symlink("notes.txt", filepath.Join(f.work, "alias")); err != nil {
		t.Fatal(err)
	}
	strict, err := New(Options{RefuseSymlinks: true, Unguarded: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := strict.OpenFile(filepath.Join(f.work, "alias")); !errors.Is(err, ErrSymlink) {
		t.Errorf("err = %v, want ErrSymlink", err)
	}
	// Ancestors that are symlinks (macOS /var -> /private/var) are refused
	// too unless the real path is used.
	realWork, _ := filepath.EvalSymlinks(f.work)
	file, err := strict.OpenFile(filepath.Join(realWork, "notes.txt"))
	if err != nil {
		t.Fatal(err)
	}
	file.Close()
}

func TestDirChildSymlinkNeverFollowed(t *testing.T) {
	f := newFixture(t)
	if err := os.Symlink("notes.txt", filepath.Join(f.work, "alias")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(f.home, filepath.Join(f.work, "homelink")); err != nil {
		t.Fatal(err)
	}
	d, err := f.fsys.OpenDir(f.work)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if _, err := d.OpenFile("alias"); !errors.Is(err, ErrSymlink) {
		t.Errorf("child symlink file err = %v", err)
	}
	if _, err := d.OpenDir("homelink"); !errors.Is(err, ErrSymlink) {
		t.Errorf("child symlink dir err = %v", err)
	}
}

func TestSpecialFilesRefused(t *testing.T) {
	f := newFixture(t)
	fifo := filepath.Join(f.work, "pipe")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := f.fsys.OpenFile(fifo)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, ErrNotRegular) {
			t.Errorf("FIFO err = %v, want ErrNotRegular", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("opening a FIFO blocked")
	}
	if _, err := f.fsys.OpenFile("/dev/null"); !errors.Is(err, ErrNotRegular) {
		t.Errorf("/dev/null err = %v, want ErrNotRegular", err)
	}
	if err := os.Symlink("/dev/zero", filepath.Join(f.work, "zero")); err != nil {
		t.Fatal(err)
	}
	if _, err := f.fsys.OpenFile(filepath.Join(f.work, "zero")); !errors.Is(err, ErrNotRegular) {
		t.Errorf("symlink to device err = %v, want ErrNotRegular", err)
	}
}

func TestHardLinkRefused(t *testing.T) {
	f := newFixture(t)
	link := filepath.Join(f.work, "copy-of-key")
	if err := os.Link(filepath.Join(f.home, ".ssh", "id_ed25519"), link); err != nil {
		t.Skipf("hard links unavailable: %v", err)
	}
	if _, err := f.fsys.OpenFile(link); !errors.Is(err, ErrHardLink) {
		t.Errorf("err = %v, want ErrHardLink", err)
	}
}

// A protected entry that is created (as a symlink to an innocuous-looking
// directory) after the Set was built is still caught by identity.
func TestIdentityCheckCatchesLateAlias(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "home")
	other := filepath.Join(base, "innocuous")
	write(t, filepath.Join(other, "credentials"), "aws secret")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	set := protected.New(home)
	fsys, err := New(Options{Protected: &set})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, filepath.Join(home, ".aws")); err != nil {
		t.Fatal(err)
	}
	if _, err := fsys.OpenFile(filepath.Join(other, "credentials")); !errors.Is(err, ErrProtected) {
		t.Errorf("err = %v, want ErrProtected by identity", err)
	}
}

func TestCaseVariantDenied(t *testing.T) {
	f := newFixture(t)
	variant := filepath.Join(f.home, ".SSH", "id_ed25519")
	if _, err := os.Stat(variant); err != nil {
		t.Skip("case-sensitive filesystem")
	}
	if _, err := f.fsys.OpenFile(variant); !errors.Is(err, ErrProtected) {
		t.Errorf("err = %v, want ErrProtected", err)
	}
}

// openSame is the primitive that closes the check/open race: once a component
// has been examined, a symlink swapped into its place is refused, not
// followed.
func TestSwapBetweenCheckAndOpenRefused(t *testing.T) {
	f := newFixture(t)
	dir := filepath.Join(f.work, "sub")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	parent, err := unix.Open(f.work, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(parent)
	var st unix.Stat_t
	if err := unix.Fstatat(parent, "sub", &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		t.Fatal(err)
	}
	// Attacker swaps the checked directory for a symlink to ~/.ssh.
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(f.home, ".ssh"), dir); err != nil {
		t.Fatal(err)
	}
	if fd, err := openSame(parent, "sub", searchFlags|unix.O_DIRECTORY, &st); err == nil {
		unix.Close(fd)
		t.Fatal("swapped symlink was followed")
	}
	// Swapping in a different real directory is detected by identity. The
	// replacement is created before the swap so its inode cannot be a reuse.
	other := filepath.Join(f.work, "other")
	if err := os.Mkdir(other, 0o700); err != nil {
		t.Fatal(err)
	}
	os.Remove(dir)
	if err := os.Rename(other, dir); err != nil {
		t.Fatal(err)
	}
	if fd, err := openSame(parent, "sub", searchFlags|unix.O_DIRECTORY, &st); !errors.Is(err, ErrChanged) {
		if err == nil {
			unix.Close(fd)
		}
		t.Fatalf("swapped directory err = %v, want ErrChanged", err)
	}
}

// Stress the same race end to end: a goroutine flips a path component between
// a real directory and a symlink to ~/.ssh while readers open through it. No
// read may ever return the protected content.
func TestConcurrentSwapNeverLeaks(t *testing.T) {
	f := newFixture(t)
	// The benign name must itself be allowed, or every open fails by name
	// and the test passes without ever reading through the flipping path.
	write(t, filepath.Join(f.work, "real", "notes.txt"), "public")
	write(t, filepath.Join(f.home, ".ssh", "notes.txt"), "PRIVATE notes")
	flip := filepath.Join(f.work, "flip")
	var stop atomic.Bool
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		tmp := filepath.Join(f.work, "flip.tmp")
		for i := 0; !stop.Load(); i++ {
			os.Remove(tmp)
			target := filepath.Join(f.work, "real")
			if i%2 == 1 {
				target = filepath.Join(f.home, ".ssh")
			}
			if os.Symlink(target, tmp) == nil {
				os.Rename(tmp, flip)
			}
		}
	}()
	deadline := time.Now().Add(300 * time.Millisecond)
	opened := 0
	for time.Now().Before(deadline) {
		file, err := f.fsys.OpenFile(filepath.Join(flip, "notes.txt"))
		if err != nil {
			continue
		}
		opened++
		if got := readAll(t, file); strings.Contains(got, "PRIVATE") {
			stop.Store(true)
			wg.Wait()
			t.Fatalf("protected content leaked via %s", file.RealPath())
		}
	}
	stop.Store(true)
	wg.Wait()
	if opened == 0 {
		t.Fatal("no benign open succeeded during the swap storm; the test exercised nothing")
	}
	t.Logf("benign opens during swap storm: %d", opened)
}

func TestHandlePathMatchesRealPath(t *testing.T) {
	f := newFixture(t)
	file, err := f.fsys.OpenFile(filepath.Join(f.work, "notes.txt"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	got, ok := handlePath(int(file.Fd()))
	if !ok {
		t.Skip("platform cannot report a descriptor's path")
	}
	want, _ := filepath.EvalSymlinks(filepath.Join(f.work, "notes.txt"))
	if got != want {
		t.Errorf("handlePath = %q, want %q", got, want)
	}
}

func TestHandlePathAppliesDenyListAfterWalk(t *testing.T) {
	f := newFixture(t)
	walked := filepath.Join(f.work, "notes.txt")
	denied := filepath.Join(f.home, ".ssh", "handle-target")
	file, err := os.Create(denied)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	got, ok := handlePath(int(file.Fd()))
	if !ok {
		t.Skip("platform cannot report a descriptor path")
	}
	canonical, err := filepath.EvalSymlinks(denied)
	if err != nil || got != canonical {
		t.Fatalf("handle path %q, want %q: %v", got, canonical, err)
	}
	g, err := f.fsys.newGuard()
	if err != nil {
		t.Fatal(err)
	}
	if err = g.checkPath(walked); err != nil {
		t.Fatalf("walked path denied: %v", err)
	}
	var st unix.Stat_t
	if err = unix.Fstat(int(file.Fd()), &st); err != nil {
		t.Fatal(err)
	}
	if err = g.checkID(idOf(&st), walked); err != nil {
		t.Fatalf("identity denied before handle check: %v", err)
	}
	if err = checkOpened(g, int(file.Fd()), walked, &st, regularOnly); !errors.Is(err, ErrProtected) {
		t.Fatalf("opened descriptor with a denied path: %v", err)
	}
}
