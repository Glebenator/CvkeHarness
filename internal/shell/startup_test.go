package shell

import (
	"path/filepath"
	"strings"
	"testing"
)

// StartupPath is the one list of shell and session startup files: the
// shell classifier, the typed read tools, recovery and compose_manage all
// use it, so a file one of them refuses is refused by all.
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
	entries := StartupEntries()
	entries[0] = "mutated"
	if StartupEntries()[0] == "mutated" {
		t.Fatal("StartupEntries returned the shared slice")
	}
}
