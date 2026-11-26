//go:build linux || darwin

package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	sp "github.com/glebenator/cvkeharness/securitypolicy"
	"github.com/glebenator/cvkeharness/tools"
)

// Under a policy that denies container changes the model cannot make
// compose_manage start docker at all, so it cannot have compose parse an
// env_file of its choosing and return the parse error (C1).
func TestComposeDeniedStartsNoDocker(t *testing.T) {
	f := newFixture(t, fixtureConfig{overrides: map[string]string{sp.SettingContainerChanges: "deny", sp.SettingNetworkAccess: "allow"}})
	f.reg = tools.NewRegistry()
	f.opts.Registry, f.opts.Host = f.reg, "lab-host"
	f.broker.decide = approveAll
	calls := filepath.Join(f.work, "docker-calls")
	f.fakeBinary(t, "docker", fmt.Sprintf("printf '%%s\\n' \"$*\" >> %q\nexit 1\n", calls))
	f.write(t, "work/shop/compose.yaml", "services:\n  web:\n    image: nginx\n    env_file: web.env\n")
	f.write(t, "work/shop/web.env", "A=1\n")
	compose, err := tools.NewComposeManage(tools.ComposeManageConfig{
		Host: f.opts.Host, Home: f.home, TrustedPath: []string{filepath.Join(f.home, "bin")}, Authority: f.auth,
	})
	if err != nil {
		t.Fatal(err)
	}
	f.register(t, compose)
	project := filepath.Join(f.work, "shop")
	f.model.steps = []step{
		callTool("up", compose.Name(), fmt.Sprintf(`{"action":"up","project_dir":%q}`, project)),
		callTool("restart", compose.Name(), fmt.Sprintf(`{"action":"restart","project_dir":%q,"services":["web"]}`, project)),
		say("done"),
	}
	f.run(t, f.agent(t), "update shop")
	wantStatus(t, f, ToolDenied, ToolDenied)
	if b, err := os.ReadFile(calls); err == nil || len(b) > 0 {
		t.Fatalf("docker ran under a deny policy:\n%s", b)
	}
	if len(f.broker.requests()) != 0 {
		t.Fatal("a denied action was shown for approval")
	}
}
