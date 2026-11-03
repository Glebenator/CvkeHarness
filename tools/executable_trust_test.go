package tools

import "testing"

func TestTrustedExecutableTargetAcceptsDistributionLinksUnderUsr(t *testing.T) {
	cases := []struct {
		named, resolved string
		want            bool
	}{
		// Files directly in a system bin directory.
		{"/usr/bin/ls", "/usr/bin/ls", true},
		{"/bin/ls", "/usr/bin/ls", true},
		{"/home/u/bin/ls", "/usr/bin/ls", true},
		// Ubuntu 26 Rust coreutils and sudo-rs, linked in through /etc/alternatives.
		{"/usr/bin/sort", "/usr/lib/cargo/bin/coreutils/sort", true},
		{"/usr/bin/sudo", "/usr/lib/cargo/bin/sudo", true},
		{"/bin/dd", "/usr/lib/cargo/bin/coreutils/dd", true},
		// Targets outside the system tree stay untrusted.
		{"/usr/bin/sort", "/usr/local/bin/sort", false},
		{"/usr/bin/tool", "/home/u/tool", false},
		{"/usr/bin/tool", "/tmp/tool", false},
		{"/usr/bin/tool", "/opt/tool/bin/tool", false},
		// A link outside the system bin directories does not borrow trust from /usr.
		{"/home/u/bin/sort", "/usr/lib/cargo/bin/coreutils/sort", false},
		{"/usr/local/bin/sudo", "/usr/lib/cargo/bin/sudo", false},
		{"/usr/bin/../local/bin/x", "/usr/lib/x", false},
	}
	for _, tc := range cases {
		if got := isTrustedExecutableTarget(tc.named, tc.resolved); got != tc.want {
			t.Errorf("isTrustedExecutableTarget(%q, %q) = %v, want %v", tc.named, tc.resolved, got, tc.want)
		}
	}
}
