// Tests what the CLI says about the auto profile: session start, activity lines and policy show.

package cmd

import (
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/sandbox"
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
