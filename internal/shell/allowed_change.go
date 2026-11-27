// Defines effect-level floors that require operator approval even under allowed_changes: run.

package shell

import (
	"path/filepath"

	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

const (
	FloorNotChange  = "only changes run without approval; a read that is not confined or a dry run still asks"
	FloorScheduled  = "a scheduled change always needs approval: it installs a command that runs later, unattended"
	FloorSystemPath = "it touches a critical system path"
)

func AllowedChangeFloor(effects []sp.Effect, home string) string {
	change := false
	for _, e := range effects {
		if e.Setting != sp.SettingReadCommands && e.Setting != sp.SettingRemoteRead {
			change = true
		}
	}
	if !change {
		return FloorNotChange
	}
	for _, e := range effects {
		if e.Setting == sp.SettingScheduledChanges {
			return FloorScheduled
		}
	}
	for _, e := range effects {
		if CriticalMutationEffect(e) {
			return FloorSystemPath
		}
		if e.Setting != sp.SettingReadCommands && e.Setting != sp.SettingRemoteRead && filepath.IsAbs(e.Target) && CriticalMutation(e.Target, home) {
			return FloorSystemPath
		}
	}
	return ""
}
