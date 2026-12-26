// Writes the facts about a shell command that the auto-mode reviewer sees, one line each.

package tools

import (
	"fmt"

	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/internal/shell"
)

func (t *ShellTool) facts(x *shell.Execution) []string {
	if route, _ := x.Route(); route != shell.RouteReview {
		return nil
	}
	return []string{"project folder: " + quoteFact(t.engine.Options.Dir)}
}

func quoteFact(s string) string { return fmt.Sprintf("%q", secrets.Mask(s)) }
