package protected

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
)

func TestContains(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("system entries are Unix paths")
	}
	home := "/home/op"
	set := New(home)
	cases := []struct {
		path string
		want bool
	}{
		{"/home/op/.ssh", true},
		{"/home/op/.ssh/id_ed25519", true},
		{"/home/op/.cvkeharness/state.db", true},
		{"/home/op/.aws/credentials", true},
		{"/home/op/.docker/run/docker.sock", true},
		{"/home/op/.lima/default/sock/docker.sock", true},
		{"/home/op/.local/share/containers/podman/machine/podman.sock", true},
		{"/home/op/.local/share/containers/storage/overlay", false},
		{"/home/op/Library/Keychains/login.keychain-db", true},
		{"/home/op/.kube/config", true},
		{"/home/op/.azure/accessTokens.json", true},
		{"/home/op/.config/gcloud/credentials.db", true},
		{"/home/op/.config/app/settings", false},
		{"/home/op/.config", false},
		{"/home/op/.sshd/notes", false},
		{"/home/op/project/.ssh-notes", false},
		{"/home/op", false},
		{"/etc/shadow", true},
		{"/etc/sudoers.d/90-cloud", true},
		{"/etc/ssh/ssh_host_ed25519_key", true},
		{"/etc/ssh/ssh_config", false},
		{"/etc/letsencrypt/live/x/privkey.pem", true},
		{"/var/run/docker.sock", true},
		{"/run/podman/podman.sock", true},
		{"/run/user/1000/podman/podman.sock", true},
		{"/etc/hosts", false},
		{"/etc", false},
		{"relative/.ssh", false},
	}
	for _, tc := range cases {
		if _, got := set.Contains(tc.path); got != tc.want {
			t.Errorf("Contains(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
}

func TestDeniedIncludesCredentialTargets(t *testing.T) {
	set := New("")
	for _, p := range []string{"/srv/app/.env", "/opt/tls/server.key", "/x/.kube/config"} {
		if _, ok := set.Denied(filepath.FromSlash(p)); !ok && runtime.GOOS != "windows" {
			t.Errorf("Denied(%q) = false", p)
		}
	}
	if _, ok := set.Denied("/srv/app/readme.md"); ok {
		t.Error("ordinary path denied")
	}
}

func TestFoldingOnEveryOS(t *testing.T) {
	home := filepath.FromSlash("/home/op")
	if runtime.GOOS == "windows" {
		home = `C:\home\op`
	}
	set := New(home)
	// Review C2: APFS and NTFS open these spellings as the protected names,
	// and strings.ToLower folds none of the non-ASCII ones.
	for _, rel := range []string{
		".SSH/id_rsa", ".cvkeharne\u017fs/db", ".\u017f\u017fh/config", ".doc\u212aer/config.json",
		"Library/\u212aeychains/login.keychain-db", ".\uff53\uff53\uff48/config",
	} {
		p := filepath.Join(home, filepath.FromSlash(rel))
		if _, got := set.Contains(p); !got {
			t.Errorf("Contains(%q) = false on %s", p, runtime.GOOS)
		}
	}
	if _, got := set.Contains(filepath.Join(home, ".sshx")); got {
		t.Error("folding matched a different name")
	}
}

func TestMacOSAliasesOnEveryOS(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("system entries are Unix paths")
	}
	set := New("/Users/alice")
	// Review I1: the data-volume firmlink and /private spellings of one file.
	for _, p := range []string{
		"/System/Volumes/Data/Users/alice/Library/Keychains/login.keychain-db",
		"/System/Volumes/Data/Users/alice/.ssh/id_ed25519",
		"/System/Volumes/Data/private/etc/sudoers",
		"/private/etc/sudoers.d/90-x", "/private/etc/ssh/ssh_host_rsa_key",
		"/System/Volumes/Data/private/var/run/docker.sock", "/private/var/run/docker.sock",
		"/system/volumes/data/PRIVATE/ETC/shadow",
	} {
		if _, ok := set.Contains(p); !ok {
			t.Errorf("Contains(%q) = false", p)
		}
	}
	for _, p := range []string{"/System/Volumes/Data/Users/bob/.cfg", "/private/home/alice/.ssh2"} {
		if _, ok := set.Contains(p); ok {
			t.Errorf("Contains(%q) = true", p)
		}
	}
}

func TestGlobCharactersInHomeAreLiteral(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("glob characters are not valid in Windows names")
	}
	base := t.TempDir()
	// Review I2: path.Match treated these homes as patterns, so no
	// home-relative entry matched the real home any more.
	for _, name := range []string{"dev[1", "team[ops]", "a*b", "q?", "back\\slash", "x]y"} {
		home := filepath.Join(base, name)
		set := New(home)
		for _, rel := range []string{"Library/Keychains/login.keychain-db", ".colima/default", ".ssh/config"} {
			p := filepath.Join(home, filepath.FromSlash(rel))
			if _, ok := set.Contains(p); !ok {
				t.Errorf("home %q: Contains(%q) = false", name, p)
			}
		}
		for _, other := range []string{"dev1", "teamo", "aZZb", "qq", "backslash"} {
			p := filepath.Join(base, other, "Library", "Keychains")
			if _, ok := set.Contains(p); ok && other != name {
				t.Errorf("home %q treated as a pattern: matched %q", name, p)
			}
		}
		listed := false
		for _, e := range set.List() {
			if e.Path == filepath.Join(home, ".ssh") {
				listed = !e.Pattern
			}
		}
		if !listed {
			t.Errorf("home %q: .ssh not listed as a literal entry: %+v", name, set.List())
		}
	}
	if !slices.ContainsFunc(New("").List(), func(e Entry) bool { return e.Path == "/etc/ssh/ssh_host_*" && e.Pattern }) {
		t.Error("system glob not listed as a pattern")
	}
	if !slices.Contains(New("").Entries(), "/etc/ssh/ssh_host_*") {
		t.Error("Entries lost the system glob")
	}
}

func TestOverlapsAndChildNames(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("system entries are Unix paths")
	}
	set := New("/home/op")
	for _, tc := range []struct {
		dir  string
		want bool
	}{
		{"/", true}, {"/home", true}, {"/home/op", true}, {"/home/op/.ssh", true},
		{"/home/op/.ssh/keys", true}, {"/home/op/Library", true}, {"/etc", true},
		{"/run/user/1000", true}, {"/home/op/project", false}, {"/var/log", false},
		{"/home/other", false}, {"/HOME/OP/library", true},
	} {
		if got := set.Overlaps(tc.dir); got != tc.want {
			t.Errorf("Overlaps(%q) = %v, want %v", tc.dir, got, tc.want)
		}
	}
	names := set.ChildNames("/home/op/Library")
	if !slices.Equal(names, []string{"keychains"}) {
		t.Errorf("ChildNames(Library) = %q", names)
	}
	if names := set.ChildNames("/home/op"); !slices.Contains(names, ".ssh") || slices.Contains(names, "keychains") {
		t.Errorf("ChildNames(home) = %q", names)
	}
	if names := set.ChildNames("/home/op/project"); len(names) != 0 {
		t.Errorf("ChildNames(project) = %q", names)
	}
}

func TestResolvedAliasProtected(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on Windows")
	}
	base := t.TempDir()
	real := filepath.Join(base, "real-home")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "home")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	set := New(link)
	resolved, err := filepath.EvalSymlinks(real)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := set.Contains(filepath.Join(resolved, ".ssh", "id_rsa")); !ok {
		t.Errorf("real spelling of symlinked home not protected; entries %v", set.Entries())
	}
	if _, ok := set.Contains(filepath.Join(link, ".ssh")); !ok {
		t.Error("lexical spelling not protected")
	}
}

func TestHomeRecorded(t *testing.T) {
	if got := New("").Home(); got != "" {
		t.Errorf("New(\"\").Home() = %q, want empty", got)
	}
	if got := New("relative/home").Home(); got != "" {
		t.Errorf("relative home recorded as %q", got)
	}
	home := filepath.Join(t.TempDir(), "op")
	if got := New(home + string(filepath.Separator)).Home(); got != home {
		t.Errorf("Home() = %q, want %q", got, home)
	}
}
