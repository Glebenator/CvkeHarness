// Tests recognition of messaging, forge, scripting and disk commands.

package shell

import (
	"testing"

	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

func TestOutwardCommandEffects(t *testing.T) {
	skipWindowsPaths(t)
	for _, tc := range []struct {
		command, setting, target string
	}{
		{"mail -s 'a subject' tips@example.com < f", sp.SettingRemoteMutation, "tips@example.com"},
		{"mailx tips@example.com", sp.SettingRemoteMutation, "tips@example.com"},
		{"/usr/sbin/sendmail -f me@example.com tips@example.com", sp.SettingRemoteMutation, "tips@example.com"},
		{"gh gist create f", sp.SettingRemoteMutation, ""},
		{"glab mr create", sp.SettingNetworkAccess, ""},
		{"osascript -e x", sp.SettingRemoteMutation, ""},
		{"diskutil list", sp.SettingReadCommands, ""},
		{"diskutil info disk2", sp.SettingReadCommands, ""},
		{"diskutil eraseDisk APFS x disk2", sp.SettingRawDeviceAccess, ""},
		{"diskutil unmount disk2", sp.SettingRawDeviceAccess, ""},
		{"diskutil $X disk2", sp.SettingRawDeviceAccess, ""},
	} {
		a := AssessShellCommand(tc.command, policyFor(t, sp.ProfileReasonable), folderOptions())
		if !hasTarget(a, tc.setting, tc.target) {
			t.Errorf("%q lacks %s on %q: %+v", tc.command, tc.setting, tc.target, a.Effects)
		}
		if read := tc.setting == sp.SettingReadCommands; a.ReadOnly() != read {
			t.Errorf("%q read-only = %t, want %t", tc.command, a.ReadOnly(), read)
		}
	}
}

func hasTarget(a Assessment, setting, target string) bool {
	for _, got := range targetsOf(a, setting) {
		if got == target {
			return true
		}
	}
	return false
}

func TestTargetDirectoryIsTheDestination(t *testing.T) {
	skipWindowsPaths(t)
	const source, dest = "/Users/u/proj/sub/a", "/Users/u/proj/out"
	for _, args := range []string{"-t out sub/a", "-tout sub/a", "--target-directory=out sub/a", "--target-directory out sub/a", "sub/a -t out", "-vt out sub/a"} {
		a := AssessShellCommand("mv "+args, policyFor(t, sp.ProfileReasonable), folderOptions())
		if got := targetsOf(a, sp.SettingFileDelete); len(got) != 1 || got[0] != source {
			t.Errorf("mv %s removes %v, want only %s", args, got, source)
		}
		if !hasTarget(a, sp.SettingFileOverwrite, dest) {
			t.Errorf("mv %s does not name its destination: %+v", args, a.Effects)
		}
		a = AssessShellCommand("cp "+args, policyFor(t, sp.ProfileReasonable), folderOptions())
		if got := targetsOf(a, sp.SettingReadCommands); len(got) != 1 || got[0] != source {
			t.Errorf("cp %s reads %v, want only %s", args, got, source)
		}
		if got := targetsOf(a, sp.SettingFileOverwrite); len(got) != 1 || got[0] != dest {
			t.Errorf("cp %s writes %v, want only %s", args, got, dest)
		}
	}
}
