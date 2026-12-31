//go:build linux || darwin

// Tests that an approved action stays bound to the reviewed plan.

package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/tools"
)

func TestReviewedPlanBoundAfterApproval(t *testing.T) {
	f := typedFixture(t)
	var mu sync.Mutex
	now, approved := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC), false
	f.opts.Now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		if approved {
			now = now.Add(5 * time.Second)
		}
		return now
	}
	f.broker.decide = func(approval.Request) approval.Outcome {
		mu.Lock()
		now, approved = now.Add(14*time.Minute+50*time.Second), true
		mu.Unlock()
		return approval.Approved
	}
	applied := filepath.Join(f.work, "applied")
	f.fakeBinary(t, "apt-get", fmt.Sprintf(`
if [ "$1" = -s ]; then
  printf '1 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\nInst jq [1.1] (1.2 Debian:13/stable [arm64])\nConf jq (1.2 Debian:13/stable [arm64])\n'
elif [ "$1" = -y ]; then
  : > %q
fi
`, applied))
	f.fakeBinary(t, "dpkg-query", `printf 'jq\tamd64\t1.2\tii \n'`)
	pkg := tools.NewPackageManage(tools.PackageManageConfig{
		GOOS: "linux", Host: f.opts.Host, TrustedPath: []string{filepath.Join(f.home, "bin")}, SudoArgv: fakeElevation,
	})
	f.register(t, pkg)
	f.model.steps = []step{
		callTool("upgrade", pkg.Name(), `{"action":"upgrade","manager":"apt","packages":["jq"]}`),
		say("done"),
	}
	f.run(t, f.agent(t), "upgrade jq")
	wantStatus(t, f, ToolOK)
	if _, err := os.Stat(applied); err != nil {
		t.Fatalf("the late approval did not apply: %v\n%s", err, lastToolResult(t, f.model.requests()[1]))
	}
	if out := lastToolResult(t, f.model.requests()[1]); strings.Contains(out, "expired") {
		t.Fatalf("plan expired: %s", out)
	}
}
