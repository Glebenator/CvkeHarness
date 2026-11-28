// Reports whether the Codex CLI login a codex connection depends on is usable.

package doctor

import (
	"time"

	"github.com/glebenator/cvkeharness/config"
)

const CodexLoginCheckID = "secrets.codex_login"

func checkCodexLogin(add func(Check), cfg *config.Config, lookupEnv func(string) (string, bool), home string, now time.Time, noResolve bool) {
	if cfg == nil {
		return
	}
	used := false
	for _, conn := range cfg.Connections {
		used = used || conn.Provider == config.ProviderCodex
	}
	if !used {
		return
	}
	c := Check{Group: "Secrets", ID: CodexLoginCheckID, Name: "Codex CLI login", Status: StatusOK}
	if noResolve {
		c.Message = "not checked (--no-resolve)"
		add(c)
		return
	}
	st := config.CheckCodexLogin(lookupEnv, home, now)
	c.Message, c.NextStep = st.Message, st.NextStep
	switch {
	case !st.OK:
		c.Status = StatusProblem
	case st.Soon:
		c.Status = StatusWarning
	}
	add(c)
}
