// Recognises disk erasure and changes that would wipe the home, project or system folders.

package shell

import (
	"strings"

	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

const diskEraseEffect = "diskutil erases a disk or volume"

func (a *analyzer) diskutilEffects(args []string) {
	words := strings.Fields(strings.ToLower(strings.Join(args, " ")))
	if len(words) > 0 && words[0] == "quiet" {
		words = words[1:]
	}
	apfs := len(words) > 0 && words[0] == "apfs"
	if apfs {
		words = words[1:]
	}
	verb := ""
	if len(words) > 0 {
		verb = words[0]
	}
	switch {
	case !apfs && (verb == "list" || verb == "info"):
		a.add(sp.SettingReadCommands, "diskutil read", "")
	case strings.HasPrefix(verb, "erase"), verb == "partitiondisk", verb == "zerodisk", verb == "secureerase", apfs && verb == "deletecontainer":
		a.add(sp.SettingRawDeviceAccess, diskEraseEffect, "")
	default:
		a.add(sp.SettingRawDeviceAccess, "diskutil device operation", "")
	}
}
