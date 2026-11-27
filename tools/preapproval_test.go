// Tests what compose, crontab and package reviews may do and reveal before an approval.

package tools

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/glebenator/cvkeharness/config"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

func offlineNetwork(ctx context.Context) context.Context {
	return WithPreapprovalGate(ctx, func(e sp.Effect) bool { return e.Setting != sp.SettingNetworkAccess })
}

func TestComposeResolvesTagsOnlyAfterAnApprovedPlan(t *testing.T) {
	f := newComposeFake(t)
	tl := f.tool(ComposeAllowlist{})
	ctx := offlineNetwork(t.Context())
	registry := func() int { return strings.Count(f.calls(), "buildx imagetools") }
	card, err := tl.Review(ctx, f.args(`"action":"plan"`))
	if err != nil {
		t.Fatal(err)
	}
	if registry() != 0 || !strings.Contains(card.Summary, "Approving contacts the registries of nginx:1.27, postgres:16") {
		t.Fatalf("plan review contacted the registry or hid the lookup: %d calls, %s", registry(), card.Summary)
	}
	if _, err := tl.Review(ctx, f.args(`"action":"up","services":["web"]`)); err == nil || !strings.Contains(err.Error(), "run compose_manage with action plan first") {
		t.Fatalf("up with an unresolved tag = %v", err)
	}
	if registry() != 0 {
		t.Fatal("up review contacted the registry before approval")
	}
	if _, err := tl.Run(WithGrantRequired(ctx), f.args(`"action":"plan"`)); err != nil {
		t.Fatal(err)
	}
	after := registry()
	if after == 0 {
		t.Fatal("the approved plan did not resolve the tags")
	}
	card, err = tl.Review(ctx, f.args(`"action":"up","services":["web"]`))
	if err != nil || registry() != after || !strings.Contains(card.Changes[0].After, dWebNew) {
		t.Fatalf("up after an approved plan: %v, registry calls %d -> %d, card %+v", err, after, registry(), card.Changes)
	}
}

func TestCronPreapprovalErrorsHideCrontabContent(t *testing.T) {
	const secretLine = "*/5 * * * * /usr/local/bin/backup --token zz-very-private-zz"
	h := newFakeCronHarness(t, secretLine+"\n", true, sp.ProfileReasonable, nil)
	for _, args := range []string{
		`{"action":"remove","hash":"deadbeefdeadbeef"}`,
		`{"action":"update","hash":"deadbeefdeadbeef","schedule":"0 3 * * *","command":"echo hi"}`,
	} {
		_, err := h.tool.(Reviewer).Review(t.Context(), json.RawMessage(args))
		if err == nil {
			t.Fatalf("%s: review of a missing entry succeeded", args)
		}
		for _, leak := range []string{"backup", "zz-very-private-zz", "line 1", "available"} {
			if strings.Contains(err.Error(), leak) {
				t.Errorf("%s: pre-approval error reveals crontab content %q: %v", args, leak, err)
			}
		}
	}
	h = newFakeCronHarness(t, "", true, sp.ProfileReasonable, func(c *SystemCronConfig) { c.Mode = config.SandboxRequired })
	for _, args := range []string{
		`{"action":"add","name":"nightly","schedule":"0 3 * * *","command":"echo hi"}`,
		`{"action":"remove","hash":"deadbeefdeadbeef"}`,
	} {
		if err := h.tool.(Prechecker).Precheck(json.RawMessage(args)); err == nil {
			t.Errorf("%s: Precheck accepted a crontab read under a required sandbox", args)
		}
		if _, err := h.tool.(Reviewer).Review(t.Context(), json.RawMessage(args)); err == nil {
			t.Errorf("%s: Review accepted a crontab read under a required sandbox", args)
		}
	}
	if n := h.callCount(t); n != 0 {
		t.Fatalf("crontab ran %d times under a required sandbox", n)
	}
}

func TestPackagePlanUnderRequiredSandboxRunsOnlyAfterApproval(t *testing.T) {
	f := packageFakes(t, "linux")
	f.apt(t, "apt-install.txt")
	f.tool.cfg.Mode = config.SandboxRequired
	raw := json.RawMessage(`{"action":"plan","packages":["jq"]}`)
	card := packageReviewFor(t, f.tool, raw)
	if calls := f.calls(t); calls != "" {
		t.Fatalf("plan review ran the package manager before approval: %s", calls)
	}
	if !card.DryRun || !strings.Contains(card.Summary, "runs only after approval") ||
		!strings.Contains(card.Command, "apt-get -s") || len(card.Changes) != 1 || card.Changes[0].Action != "preview" {
		t.Fatalf("offline plan card = %+v", card)
	}
	effects, err := f.tool.Effects(raw)
	if err != nil {
		t.Fatal(err)
	}
	if v := newFakeCronAuthority(t, sp.ProfileReasonable).Policy().Evaluate(effects); v.Decision != sp.DecisionAsk {
		t.Fatalf("plan decision under reasonable = %s, want ask", v.Decision)
	}
	if _, err := f.tool.Run(t.Context(), raw); err == nil || f.calls(t) != "" {
		t.Fatalf("an unapproved plan under a required sandbox = %v, calls %s", err, f.calls(t))
	}
	res, err := f.tool.Run(WithGrantRequired(t.Context()), raw)
	if err != nil || !strings.Contains(res.Output, "jq") || strings.Count(f.calls(t), "apt-get\t-s\t") != 1 {
		t.Fatalf("approved plan = %+v, %v, calls %s", res, err, f.calls(t))
	}
}
