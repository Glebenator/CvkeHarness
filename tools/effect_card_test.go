//go:build linux || darwin

package tools

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"unicode"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/recovery"
)

func TestTypedEffectCardsMaskAndSanitize(t *testing.T) {
	ctx := t.Context()
	const literal = "s209-synthetic-secret-1d679111"
	const key = "PRIVATE-KEY-SENTINEL-S209"
	if !secrets.RegisterLiteral(literal) {
		t.Fatal("could not register synthetic literal")
	}
	const forged = "S209-FORGED APPROVAL LINE"
	hostile := "\x1b[31m\x1b]8;;https://example.com\x1b\\link\x1b]8;;\x1b\\\u202e\u2067\n" +
		forged + "\n" + literal + "\n-----BEGIN PRIVATE KEY-----\n" + key +
		"\n-----END PRIVATE KEY-----\n" + strings.Repeat("x", 5000)

	for _, tc := range []struct {
		name string
		card func(*testing.T) approval.EffectCard
	}{
		{"recovery_manage", func(t *testing.T) approval.EffectCard {
			engine, root := recoveryFixture(t)
			local, _ := localTools(t, engine, nil)
			path := filepath.Join(root, "obsolete.conf")
			writeFile(t, path, "captured data")
			op := prepareOp(t, engine, recovery.Change{Action: "delete", Path: path})
			return reviewCard(t, ctx, local, mustJSON(t, RecoveryArguments{Action: "apply", ID: op.ID, Digest: op.Digest}))
		}},
		{"recovery_fleet", func(t *testing.T) approval.EffectCard {
			engine, root := recoveryFixture(t)
			path := filepath.Join(root, "site.conf")
			op := prepareOp(t, engine, recovery.Change{Action: "create", Path: path, Content: "staged"})
			batch := recovery.FleetBatch{BatchRecord: recovery.BatchRecord{ID: "fleet-fixture", Digest: strings.Repeat("7", 64), Status: recovery.Committed}}
			batch.Plan.Impact.Hosts, batch.Plan.Impact.Files, batch.Plan.Impact.Bytes = 1, 1, 6
			batch.Plan.Entries = []recovery.FleetEntry{{
				Host:      recovery.FleetHostPlan{Config: recovery.FleetHost{Name: "web1", Address: "web1.example", Port: 22}},
				Operation: op,
			}}
			batch.Outcomes = []recovery.FleetOutcome{{State: recovery.Committed, Dispatched: true}}
			return FleetCard("recover", batch)
		}},
		{"compose_manage", func(t *testing.T) approval.EffectCard {
			f := newComposeFake(t)
			return reviewCard(t, ctx, f.tool(ComposeAllowlist{}), f.args(`"action":"up","services":["db"]`))
		}},
		{"package_manage", func(t *testing.T) approval.EffectCard {
			f := packageFakes(t, "linux")
			f.apt(t, "apt-single.txt")
			return reviewCard(t, ctx, f.tool, json.RawMessage(`{"action":"upgrade","packages":["nginx"]}`))
		}},
		{"service_manage", func(t *testing.T) approval.EffectCard {
			bin := realTempDir(t)
			makeStatefulSystemctl(t, bin, filepath.Join(t.TempDir(), "calls"), filepath.Join(t.TempDir(), "state"), "")
			tool := newManageTool(t, ServiceManageConfig{GOOS: "linux", TrustedPath: []string{bin}})
			tool.geteuid = func() int { return 0 }
			return reviewCard(t, ctx, tool, json.RawMessage(`{"action":"restart","unit":"nginx.service"}`))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := tc.card(t)
			card.Target = approval.Target{Host: "lab-host", Environment: "prod"}
			clean := approval.EffectiveTier(card)
			if len(card.Changes) == 0 || len(card.Effects) == 0 || card.Undo == "" || approval.SalientTarget(card) == "" {
				t.Fatalf("incomplete card %+v", card)
			}
			t.Logf("clean example\n%s", approval.FormatCard(approval.Request{Card: card}, approval.FormatOptions{Width: 100}))
			// Use real tool cards, then exercise every renderer ingress,
			// including fields whose parsers already reject these bytes.
			card.Target.Host, card.Target.Environment = hostile, "prod"+hostile
			card.Summary, card.Command, card.Undo = hostile, hostile, hostile
			card.Action, card.PlanDigest, card.SalientTarget = hostile, hostile, hostile
			card.Taint = []approval.TaintSource{{Label: hostile}}
			for i := range card.Changes {
				change := &card.Changes[i]
				change.Kind, change.Subject, change.Via = approval.ChangeKind(hostile), hostile, hostile
				change.Action, change.Before, change.After, change.Diff = hostile, hostile, hostile, hostile
			}
			for i := range card.Effects {
				card.Effects[i].Detail, card.Effects[i].Target, card.Effects[i].Setting = hostile, hostile, hostile
			}
			req := approval.Request{Card: card, Reason: hostile, Advice: hostile, GrantDigest: hostile}
			render := approval.FormatCard(req, approval.FormatOptions{Width: 92})
			for _, forbidden := range []string{literal, key, "https://example.com", "\n" + forged, strings.Repeat("x", 5000)} {
				if strings.Contains(render, forbidden) {
					t.Fatalf("untrusted field escaped its rendering boundary: %q", forbidden[:min(40, len(forbidden))])
				}
			}
			for _, r := range render {
				if r != '\n' && (unicode.IsControl(r) || unicode.In(r, unicode.Cf)) {
					t.Fatalf("rendered control or format rune U+%04X", r)
				}
			}
			if got := approval.EffectiveTier(card); got != clean {
				t.Fatalf("hostile text changed tier from %s to %s", clean, got)
			}
		})
	}
}

func reviewCard(t *testing.T, ctx context.Context, tool Reviewer, args json.RawMessage) approval.EffectCard {
	t.Helper()
	card, err := tool.Review(ctx, args)
	if err != nil {
		t.Fatal(err)
	}
	return card
}
