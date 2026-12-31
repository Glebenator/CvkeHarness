// Tests that doctor memory integrity checks detect deleted memory rows.

package doctor

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/memory"
	"github.com/glebenator/cvkeharness/state"
)

func TestMemoryIntegrityDetectsDeletedLastRow(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	db, err := state.Open(filepath.Join(dir, "state.db"))
	check(err)
	defer db.Close()
	policy, err := config.DefaultConfig().EffectiveSecurity()
	check(err)
	auth, err := authority.New(ctx, db, authority.Options{Policy: policy})
	check(err)
	mem, err := memory.New(ctx, db, auth, memory.Options{})
	check(err)
	check(mem.AddTarget(ctx, memory.Target{ID: "test-prod", Label: "Test", Environment: "prod"}))
	_, err = mem.Remember(ctx, memory.WriteRequest{
		Kind: memory.Caution, Text: "Test caution", Provenance: memory.Provenance{Source: memory.Operator},
		Target: memory.TargetRef{ID: "test-prod", Environment: "prod"},
	})
	check(err)
	_, err = db.Exec(ctx, "DELETE FROM memory_items")
	check(err)
	var checks []Check
	checkMemoryIntegrity(ctx, dir, func(c Check) { checks = append(checks, c) })
	if len(checks) != 1 || checks[0].Status != StatusProblem || !strings.Contains(checks[0].Message, "memory reseal test-prod") {
		t.Fatalf("checks = %+v", checks)
	}
}
