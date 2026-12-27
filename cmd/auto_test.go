// Tests what the CLI says about the auto profile: session start, activity lines and policy show.

package cmd

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/glebenator/cvkeharness/agent"
	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/sandbox"
	"github.com/glebenator/cvkeharness/internal/tui"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

const noProjectSandboxNotice = "No project sandbox on this system. The reviewer checks project commands too, and approved ones run unconfined."

func setProjectSandbox(t *testing.T, supported bool) {
	t.Helper()
	prev := projectSandboxSupported
	projectSandboxSupported = supported
	t.Cleanup(func() { projectSandboxSupported = prev })
}

func TestAutoSessionStartNamesTheMissingSandbox(t *testing.T) {
	srv := httptest.NewServer(&fakeChat{})
	defer srv.Close()
	_, work := setupRunHome(t, srv, "")
	for _, c := range []struct {
		name                              string
		profile                           sp.Profile
		supported, unattended, noOperator bool
		want                              bool
	}{
		{"auto without a project sandbox", sp.ProfileAuto, false, false, false, true},
		{"auto with a project sandbox", sp.ProfileAuto, true, false, false, false},
		{"other profile", sp.ProfileReasonable, false, false, false, false},
		{"unattended", sp.ProfileAuto, false, true, false, false},
		{"no terminal", sp.ProfileAuto, false, false, true, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			setProjectSandbox(t, c.supported)
			cfg, err := config.Load()
			if err != nil {
				t.Fatal(err)
			}
			cfg.Security = &sp.Selection{Version: sp.SchemaVersion, Profile: c.profile}
			s, err := openAgentSession(t.Context(), cfg, sessionOptions{
				workDir: work, maxSteps: 1, broker: approval.NewDeferredBroker(), unattended: c.unattended, noOperator: c.noOperator,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer s.close()
			if got := slices.Contains(s.notices, noProjectSandboxNotice); got != c.want {
				t.Fatalf("notice shown = %v, want %v: %q", got, c.want, s.notices)
			}
		})
	}
}

func TestSandboxTextUnderAuto(t *testing.T) {
	for profile, want := range map[sp.Profile]string{sp.ProfileAuto: "local reads run unconfined", sp.ProfileReasonable: "approval"} {
		policy, err := sp.Resolve(&sp.Selection{Version: sp.SchemaVersion, Profile: profile})
		if err != nil {
			t.Fatal(err)
		}
		for _, text := range []string{
			sandboxUnavailableNotice(sandbox.Status{}, config.SandboxPreferred, policy),
			statusHeader(sandbox.Status{}, config.SandboxPreferred, policy, "m", "h"),
		} {
			if !strings.Contains(text, want) {
				t.Errorf("%s: %q lacks %q", profile, text, want)
			}
		}
	}
}

func TestReviewerOnActivityLines(t *testing.T) {
	const network = "project sandbox with network"
	for _, c := range []struct {
		event agent.ToolEvent
		want  []string
	}{
		{agent.ToolEvent{Confinement: "project sandbox", Status: agent.ToolOK, Lines: 2}, []string{"→ shell: npm test (project sandbox)", "✓ 2 lines"}},
		{agent.ToolEvent{Confinement: network, Status: agent.ToolOK, Lines: 2, Review: "approved by reviewer: Routine install."},
			[]string{"(" + network + ")", "✓ 2 lines · approved by reviewer: Routine install."}},
		{agent.ToolEvent{Confinement: network, Status: agent.ToolFailed, Detail: "exit status 1", Lines: 1, Review: "approved by reviewer: Routine install."},
			[]string{"✗ exit status 1 · 1 line · approved by reviewer: Routine install."}},
		{agent.ToolEvent{Confinement: "unconfined", Status: agent.ToolBlocked, Detail: "Not asked for.", Review: "blocked by reviewer: Not asked for."},
			[]string{"(UNCONFINED)", "✗ blocked by reviewer: Not asked for."}},
	} {
		var out strings.Builder
		r := newRenderer(&out, &out)
		c.event.Name, c.event.Summary = "shell", "npm test"
		for _, kind := range []agent.EventKind{agent.EventToolStarted, agent.EventToolFinished} {
			r.OnEvent(agent.Event{Kind: kind, Tool: &c.event})
		}
		for _, want := range c.want {
			if !strings.Contains(out.String(), want) {
				t.Errorf("%q lacks %q", out.String(), want)
			}
		}
	}
}

func TestTerminalUICanAllowBlockedCalls(t *testing.T) {
	var runner tui.TurnRunner = tuiTurns{}
	if _, ok := runner.(tui.BlockedCallAllower); !ok {
		t.Fatal("/approve cannot reach the agent")
	}
}

func TestPolicyShowUnderAuto(t *testing.T) {
	const changes = "Changes: project work runs in a sandbox; a reviewer model decides the rest. Still asked: credentials, scheduled changes, and risky changes on a PROD target.\n"
	srv := httptest.NewServer(&fakeChat{})
	defer srv.Close()
	for name, c := range map[string]struct {
		profile   string
		overrides string
		supported bool
		auto      bool
	}{
		"auto":                               {"auto", "", true, true},
		"auto without a project sandbox":     {"auto", "", false, true},
		"auto ignores allowed changes: run":  {"auto", "  overrides:\n    approval.allowed_changes: run\n", true, true},
		"another profile keeps its own line": {"reasonable", "", false, false},
	} {
		t.Run(name, func(t *testing.T) {
			home, _ := setupRunHome(t, srv, c.overrides)
			path := config.PathIn(filepath.Join(home, ".cvkeharness"))
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(strings.Replace(string(raw), "profile: reasonable", "profile: "+c.profile, 1)), 0o600); err != nil {
				t.Fatal(err)
			}
			setProjectSandbox(t, c.supported)
			code, out, stderr := runRootCmd(t, "policy", "show")
			if code != ExitOK {
				t.Fatalf("exit %d: %s", code, stderr)
			}
			if strings.Contains(out, changes) != c.auto || strings.Contains(out, "Allowed changes:") == c.auto {
				t.Errorf("changes line:\n%s", out)
			}
			if want := c.auto && !c.supported; strings.Contains(out, noProjectSandboxNotice) != want {
				t.Errorf("sandbox line shown = %v, want %v:\n%s", !want, want, out)
			}
		})
	}
}
