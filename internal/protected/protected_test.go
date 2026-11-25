package protected

import (
	"os"
	"path/filepath"
	"runtime"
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

func TestCaseFoldingOnCaseInsensitiveHosts(t *testing.T) {
	home := filepath.FromSlash("/home/op")
	if runtime.GOOS == "windows" {
		home = `C:\home\op`
	}
	set := New(home)
	_, got := set.Contains(filepath.Join(home, ".SSH", "id_rsa"))
	want := runtime.GOOS == "darwin" || runtime.GOOS == "windows"
	if got != want {
		t.Errorf("Contains(.SSH) = %v, want %v on %s", got, want, runtime.GOOS)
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
