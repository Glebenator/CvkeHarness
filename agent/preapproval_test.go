// Tests that no default tool spawns a gated process or contacts the network before its approval.

package agent

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

const preapprovalFake = `#!/bin/sh
printf '%%s %%s\n' "${0##*/}" "$*" >> %q
case "${0##*/} $*" in
  "docker compose "*" config --format json") /bin/cat %q;;
  "docker compose "*" ps --all --format json") echo '[]';;
  *) exit 1;;
esac
`

func TestNoToolSpawnsOrConnectsBeforeApproval(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the fake binaries are POSIX sh scripts")
	}
	bin := t.TempDir()
	calls, spec := filepath.Join(bin, "calls"), filepath.Join(bin, "config.json")
	if err := os.WriteFile(spec, []byte(`{"name":"shop","services":{"web":{"image":"nginx:1.27"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"docker", "crontab", "apt-get", "dnf", "brew", "rpm", "systemctl", "journalctl", "launchctl", "touch"} {
		if err := os.WriteFile(filepath.Join(bin, name), fmt.Appendf(nil, preapprovalFake, calls, spec), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	t.Setenv("CVKE_TEST_TAVILY", "tvly-test-key-0123456789")

	none := func(string) bool { return false }
	any := func(string) bool { return true }
	prefix := func(names ...string) func(string) bool {
		return func(line string) bool {
			for _, n := range names {
				if strings.HasPrefix(line, n+" ") {
					return true
				}
			}
			return false
		}
	}
	registry := func(line string) bool { return strings.Contains(line, " buildx ") }
	reasonable := fixtureConfig{profile: sp.ProfileReasonable}
	unattended := fixtureConfig{profile: sp.ProfileReasonable, unattended: true}
	minimal := fixtureConfig{profile: sp.ProfileMinimal}
	compose := `{"action":"plan","project_dir":"$WORK/shop"}`
	cases := []struct {
		name, tool, args string
		fc               fixtureConfig
		taint            bool
		forbidden        func(string) bool
		required         string
	}{
		{name: "cron add, required sandbox", tool: "system_cron_manage", args: `{"action":"add","name":"nightly","schedule":"0 3 * * *","command":"echo hi"}`, fc: unattended, forbidden: prefix("crontab")},
		{name: "cron update, required sandbox", tool: "system_cron_manage", args: `{"action":"update","id":"0123456789ab","schedule":"0 3 * * *","command":"echo hi"}`, fc: unattended, forbidden: prefix("crontab")},
		{name: "cron remove, required sandbox", tool: "system_cron_manage", args: `{"action":"remove","id":"0123456789ab"}`, fc: unattended, forbidden: prefix("crontab")},
		{name: "cron list, required sandbox", tool: "system_cron_manage", args: `{"action":"list"}`, fc: unattended, forbidden: prefix("crontab")},
		{name: "package plan, required sandbox", tool: "package_manage", args: `{"action":"plan"}`, fc: unattended, forbidden: prefix("apt-get", "dnf", "brew", "rpm")},
		{name: "package plan, interactive", tool: "package_manage", args: `{"action":"plan"}`, fc: reasonable, forbidden: prefix("apt-get", "dnf", "brew", "rpm")},
		{name: "compose plan, network asks", tool: "compose_manage", args: compose, fc: reasonable, forbidden: registry},
		{name: "compose up, network asks", tool: "compose_manage", args: `{"action":"up","project_dir":"$WORK/shop"}`, fc: reasonable, forbidden: registry},
		{name: "compose plan, tainted session", tool: "compose_manage", args: compose, fc: minimal, taint: true, forbidden: registry},
		{name: "compose plan, network allowed and untainted", tool: "compose_manage", args: compose, fc: minimal, forbidden: none, required: " buildx "},
		{name: "service restart", tool: "service_manage", args: `{"action":"restart","unit":"nginx.service"}`, fc: reasonable, forbidden: func(l string) bool { return strings.Contains(l, "restart") }},
		{name: "shell write", tool: "shell", args: `{"command":"touch notes.txt"}`, fc: reasonable, forbidden: any},
		{name: "web search", tool: "web_search", args: `{"query":"nginx release notes"}`, fc: reasonable, forbidden: any},
		{name: "web fetch", tool: "web_fetch", args: `{"url":"https://nginx.org/en/CHANGES"}`, fc: reasonable, forbidden: any},
		{name: "file read", tool: "file_read", args: `{"path":"notes.txt"}`, fc: reasonable, forbidden: none},
		{name: "file search", tool: "file_search", args: `{"pattern":"x","path":"."}`, fc: reasonable, forbidden: none},
		{name: "log inspect", tool: "log_inspect", args: `{"path":"app.log"}`, fc: reasonable, forbidden: none},
		{name: "service inspect", tool: "service_inspect", args: `{"unit":"nginx.service"}`, fc: reasonable, forbidden: none},
	}
	covered := map[string]bool{}
	var names []string
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_ = os.Remove(calls)
			hits.Store(0)
			c.fc.trustedPath, c.fc.tavily = []string{bin}, srv.URL
			f := newFixture(t, c.fc)
			names = f.reg.Names()
			f.opts.Unattended = c.fc.unattended
			if err := os.MkdirAll(filepath.Join(f.work, "shop"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(f.work, "shop", "compose.yaml"), []byte("services:\n  web:\n    image: nginx:1.27\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			f.model.steps = []step{callTool("1", c.tool, strings.ReplaceAll(c.args, "$WORK", f.work)), say("done")}
			a := f.agent(t)
			if c.taint {
				a.taint.add("test:untrusted", time.Now())
			}
			_, _ = a.Run(t.Context(), "go")
			raw, _ := os.ReadFile(calls)
			log := string(raw)
			for _, line := range strings.Split(strings.TrimSpace(log), "\n") {
				if line != "" && c.forbidden(line) {
					t.Errorf("%s ran %q before any approval (approvals asked: %d)", c.tool, line, len(f.broker.requests()))
				}
			}
			if c.required != "" && !strings.Contains(log, c.required) {
				t.Errorf("control case: expected %q in\n%s", c.required, log)
			}
			if n := hits.Load(); n != 0 {
				t.Errorf("%s contacted the network %d times before approval", c.tool, n)
			}
			covered[c.tool] = true
		})
	}
	for _, name := range names {
		if !covered[name] {
			t.Errorf("tool %s has no pre-approval case in this test", name)
		}
	}
}
