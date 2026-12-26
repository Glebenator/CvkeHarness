// Writes the facts about a shell command that the auto-mode reviewer sees, one line each.

package tools

import (
	"fmt"

	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/internal/shell"
)

const maxDeleteFacts = 20

func (t *ShellTool) facts(x *shell.Execution) []string {
	if route, _ := x.Route(); route != shell.RouteReview {
		return nil
	}
	dir := t.engine.Options.Dir
	facts := []string{"project folder: " + quoteFact(dir)}
	deletes := x.DeleteTargets()
	for i, d := range deletes {
		if i == maxDeleteFacts {
			facts = append(facts, fmt.Sprintf("%d more delete targets are not listed", len(deletes)-i))
			break
		}
		facts = append(facts, "delete target "+quoteFact(shortPath(d.Path, dir))+" "+string(d.State))
	}
	return facts
}

func quoteFact(s string) string { return fmt.Sprintf("%q", secrets.Mask(s)) }
