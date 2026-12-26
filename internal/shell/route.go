// Decides how the auto profile handles a classified command and records the facts it needs.

package shell

import sp "github.com/glebenator/cvkeharness/securitypolicy"

var messageOptions = map[string]optGrammar{
	"mail":     valueOptions("abcrsSqAT", "subject", "attach", "append", "return-address"),
	"mailx":    valueOptions("abcrsSqAT", "subject", "attach", "append", "return-address"),
	"sendmail": valueOptions("BCDdFfhLNOopQqRrVX"),
}

func (a *analyzer) messageEffects(key string, args []string) {
	_, recipients := scanPermuted(messageOptions[key], args)
	a.add(sp.SettingNetworkAccess, key+" sends mail", "")
	a.operationEffects(sp.SettingRemoteMutation, key+" may send a message", recipients)
}
