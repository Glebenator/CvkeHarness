// Verifies operational memory store integrity against the authority key during doctor runs.

package doctor

import (
	"context"
	"errors"
	"os"
	"path/filepath"

	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/memory"
	"github.com/glebenator/cvkeharness/state"
)

func checkMemoryIntegrity(ctx context.Context, dir string, add func(Check)) {
	path := filepath.Join(dir, "state.db")
	if info, err := os.Stat(path); err != nil || info.Size() == 0 {
		return
	}
	base := Check{Group: "Configuration & State", ID: "state.memory", Name: "Operational memory", Status: StatusProblem}
	problem := func(err error) {
		c := base
		c.Message = err.Error()
		add(c)
	}
	db, err := state.Open(path)
	if err != nil {
		var foreign *state.ForeignDatabaseError
		if errors.As(err, &foreign) {
			c := base
			c.ID = ForeignStateDBCheckID
			c.Name = "State database"
			c.Message = "state.db was created by an earlier CvkeHarness version; v2 cannot read it."
			c.NextStep = "Run cvkeharness doctor on a terminal to back it up or delete it. " + foreign.NextStep()
			add(c)
			return
		}
		problem(err)
		return
	}
	defer db.Close()
	var exists bool
	if err := db.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE domain='memory')").Scan(&exists); err != nil {
		problem(err)
		return
	}
	if !exists {
		return
	}
	if _, err := os.Stat(filepath.Join(dir, "authority.key")); err != nil {
		c := base
		c.Message = "Memory integrity check requires the existing authority key."
		c.NextStep = "Restore authority.key from a trusted backup."
		add(c)
		return
	}
	policy, err := config.DefaultConfig().EffectiveSecurity()
	if err != nil {
		problem(err)
		return
	}
	auth, err := authority.New(ctx, db, authority.Options{Policy: policy})
	if err != nil {
		problem(err)
		return
	}
	mem, err := memory.New(ctx, db, auth, memory.Options{})
	if err != nil {
		problem(err)
		return
	}
	issues, err := mem.IntegrityIssues(ctx)
	if err != nil {
		problem(err)
		return
	}
	for _, issue := range issues {
		problem(issue)
	}
}

const ForeignStateDBCheckID = "state.foreign_database"
