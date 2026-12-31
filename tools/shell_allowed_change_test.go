//go:build linux || darwin

// Tests that shell runs allowed changes only when the execution digest matches the reviewed plan.

package tools

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/shell"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

func TestShellRunsAllowedChangeOnlyForTheReviewedDigest(t *testing.T) {
	requireSystem(t, "mkdir")
	allow := map[string]string{sp.SettingUnknownCommands: "allow", sp.SettingAllowedChanges: sp.AllowedChangesRun}
	args := json.RawMessage(`{"command":"mkdir newdir"}`)
	for _, tc := range []struct {
		name      string
		overrides map[string]string
		digest    func([32]byte) [32]byte
		grant     bool
		runs      bool
	}{
		{"reviewed digest", allow, func(d [32]byte) [32]byte { return d }, false, true},
		{"other digest", allow, func(d [32]byte) [32]byte { d[0] ^= 1; return d }, false, false},
		{"grant required", allow, func(d [32]byte) [32]byte { return d }, true, false},
		{"allowed changes ask", map[string]string{sp.SettingUnknownCommands: "allow"}, func(d [32]byte) [32]byte { return d }, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newShellFixture(t, config.SandboxPreferred, false, tc.overrides)
			review, err := f.tool.Preflight(args)
			if err != nil || !review.NeedsApproval || review.Assessment.Verdict.Decision != sp.DecisionAllow {
				t.Fatalf("preflight %+v %v", review.Assessment, err)
			}
			ctx := WithAllowedChange(t.Context(), tc.digest(review.ExecutionDigest))
			if tc.grant {
				ctx = WithGrantRequired(ctx)
			}
			_, err = f.tool.Run(ctx, args)
			_, statErr := os.Stat(filepath.Join(f.dir, "newdir"))
			if tc.runs != (err == nil) || tc.runs != (statErr == nil) {
				t.Fatalf("run err %v, stat %v", err, statErr)
			}
			if !tc.runs && !errors.Is(err, shell.ErrApprovalRequired) {
				t.Fatalf("err = %v, want ErrApprovalRequired", err)
			}
		})
	}
}
