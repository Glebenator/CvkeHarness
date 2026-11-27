package shell

import (
	"path/filepath"
	"strings"
	"testing"
)

// StartupPath is the one list of shell and session startup files: the
// shell classifier (writes), recovery and compose_manage all use it, so a
// file one of them refuses to change is refused by all; StartupSecretPath
// is its read-denied subset, shared by the classifier and the read tools.
func TestStartupPathIsTheCompleteList(t *testing.T) {
	for _, home := range []string{"/home/op", "/Users/Op", "/root", "/var/lib/svc"} {
		for _, entry := range StartupEntries() {
			for _, p := range []string{filepath.Join(home, entry), filepath.Join(home, entry, "child")} {
				if !StartupPath(p) {
					t.Errorf("StartupPath(%q) = false", p)
				}
				if upper := strings.ToUpper(p); !StartupPath(upper) {
					t.Errorf("StartupPath(%q) = false (case variant)", upper)
				}
			}
		}
	}
	for _, p := range []string{
		"/home/op/.bash_logout", "/home/op/.zlogout", "/home/op/.kshrc", "/home/op/.cshrc", "/home/op/.tcshrc",
		"/home/op/.login", "/home/op/.pam_environment", "/home/op/.config/fish/config.fish",
		"/home/op/.config/systemd/user/evil.service", "/home/op/.config/autostart/evil.desktop",
		"/Users/op/Library/LaunchAgents/evil.plist", "/srv/repo/.git/hooks/pre-commit",
	} {
		if !StartupPath(p) {
			t.Errorf("StartupPath(%q) = false", p)
		}
	}
	for _, p := range []string{"/home/op/.config/nvim/init.lua", "/home/op/project/profile", "/srv/app/login.html", "/home/op/.bashrc.d.bak2"} {
		if StartupPath(p) {
			t.Errorf("StartupPath(%q) = true", p)
		}
	}
	for _, p := range []string{
		"/home/op/.bashrc.d/10-tokens.sh", "/home/op/.bash_aliases", "/home/op/.gitconfig", "/home/op/.config/git/config",
		"/home/op/.local/share/systemd/user/evil.service", "/home/op/.config/environment.d/10-path.conf",
		"/home/op/.xprofile", "/home/op/.xsessionrc", "/home/op/.xsession", "/home/op/.xinitrc", "/home/op/.inputrc",
		"/home/op/.bash_completion", "/home/op/.config/plasma-workspace/env/x.sh", "/home/op/.config/autostart-scripts/x.sh",
	} {
		if !StartupPath(p) {
			t.Errorf("StartupPath(%q) = false", p)
		}
	}
	// Read protection covers exactly the token-bearing subset.
	for _, entry := range startupSecretEntries {
		if !StartupPath("/home/op/" + entry) {
			t.Errorf("read-denied entry %q is not write-protected", entry)
		}
	}
	for _, p := range []string{"/home/op/.bashrc", "/home/op/.zshenv", "/home/op/.gitconfig", "/home/op/.config/git/credentials",
		"/srv/repo/.git/config", "/srv/repo/.git/modules/sub/config", "/srv/repo/.git/worktrees/w/config.worktree",
		"/home/op/.config/environment.d/x.conf", "/home/op/.config/plasma-workspace/env/x.sh"} {
		if !StartupSecretPath(p) {
			t.Errorf("StartupSecretPath(%q) = false", p)
		}
	}
	for _, p := range []string{"/home/op/.config/systemd/user/app.service", "/Users/op/Library/LaunchAgents/x.plist",
		"/srv/repo/.git/HEAD", "/srv/repo/.git/hooks/pre-commit", "/home/op/.local/bin/tool", "/home/op/.inputrc",
		"/srv/repo/.git/configs-backup/x", "/home/op/project/config"} {
		if StartupSecretPath(p) {
			t.Errorf("StartupSecretPath(%q) = true", p)
		}
	}
	entries := StartupEntries()
	entries[0] = "mutated"
	if StartupEntries()[0] == "mutated" {
		t.Fatal("StartupEntries returned the shared slice")
	}
}
