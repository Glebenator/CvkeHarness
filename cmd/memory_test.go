package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/memory"
	"github.com/glebenator/cvkeharness/state"
)

func TestMemoryCommand(t *testing.T) {
	ctx := context.Background()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	db, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
	check(err)
	t.Cleanup(func() { _ = db.Close() })
	policy, err := config.DefaultConfig().EffectiveSecurity()
	check(err)
	auth, err := authority.New(ctx, db, authority.Options{Policy: policy})
	check(err)
	store, err := memory.New(ctx, db, auth, memory.Options{Now: func() time.Time {
		return time.Date(2026, 7, 14, 12, 0, 0, 0, time.UTC)
	}})
	check(err)
	run := func(args ...string) (string, error) {
		t.Helper()
		cmd := newMemoryCommand(func(context.Context) (*memory.Store, func(), error) {
			return store, func() {}, nil
		})
		var out bytes.Buffer
		cmd.SetIn(strings.NewReader("yes\n"))
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs(args)
		cmd.SilenceUsage, cmd.SilenceErrors = true, true
		err := cmd.ExecuteContext(ctx)
		return out.String(), err
	}
	must := func(args ...string) string {
		t.Helper()
		out, err := run(args...)
		check(err)
		return out
	}
	must("targets", "add", "--id", "web-prod", "--environment", "prod", "--label", "Web")
	if got := must("targets"); !strings.Contains(got, "web-prod") || !strings.Contains(got, "valid") {
		t.Fatalf("targets = %q", got)
	}
	if _, err := run("add", "--target", "missing", "--kind", "fact", "--text", "TLS"); err == nil || !strings.Contains(err.Error(), "memory targets") {
		t.Fatalf("unknown target error = %v", err)
	}
	token := "ghp_" + strings.Repeat("z", 36)
	added := must("add", "--target", "web-prod", "--kind", "fact", "--text", "nginx uses TLS\nused "+token)
	if strings.Contains(added, token) || !strings.Contains(added, "masking changed") {
		t.Fatalf("add output = %q", added)
	}
	parts := strings.Fields(added)
	id := parts[1]
	inspected, err := store.Inspect(ctx, id)
	check(err)

	got := strings.ReplaceAll(must("list", "--kind", "fact", "--target", "web-prod"), id, strings.Repeat("X", 32))
	const wantList = `ID                                TARGET    ENVIRONMENT  KIND  STATUS  TRUST     RECALL               BODY
XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX  web-prod  prod         fact  active  verified  eligible for recall  "nginx uses TLS used REDACTED"
`
	if got != wantList {
		t.Errorf("list output differs\ngot:  %q\nwant: %q", got, wantList)
	}
	got = strings.NewReplacer(id, "<id>", inspected.Digest, "<digest>", inspected.MAC, "<mac>").Replace(must("inspect", id))
	const wantInspect = `ID: <id>
Target: web-prod
Environment: prod
Kind: fact
Status: active
Trust: verified
Source: operator_cli
Session: ""
Taint: ""
Created: 2026-07-14T12:00:00Z
Updated: 2026-07-14T12:00:00Z
Expires: none
Digest: <digest>
MAC: <mac>
MAC valid: true
Effective status: active
Effective trust: verified
Live: true
Reason: ""
Body: "nginx uses TLS\nused REDACTED"
`
	if got != wantInspect {
		t.Errorf("inspect output differs\ngot:  %q\nwant: %q", got, wantInspect)
	}

	got = must("export", "--target", "web-prod", "--format", "md")
	if !strings.Contains(got, "# Operational memory\n\n    ID: "+id) || strings.Contains(got, token) {
		t.Fatalf("Markdown export = %q", got)
	}
	var exported []memory.Inspection
	check(json.Unmarshal([]byte(must("export", "--format", "json")), &exported))
	if len(exported) != 1 || exported[0].ID != id || !exported[0].MACValid {
		t.Fatalf("JSON export = %+v", exported)
	}
	must("confirm", id)
	must("retire", id)
	if out := must("list", "--json"); out != "[]\n" {
		t.Fatalf("retired row appeared in default list: %s", out)
	}
	check(json.Unmarshal([]byte(must("inspect", id, "--json")), &inspected))
	if inspected.Live || inspected.Status != memory.Retired || inspected.Reason != "retired" {
		t.Fatalf("retired verification = %+v", inspected)
	}
	got = strings.ReplaceAll(must("list", "--all"), id, strings.Repeat("X", 32))
	const wantRetired = `ID                                TARGET    ENVIRONMENT  KIND  STATUS   TRUST     RECALL                BODY
XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX  web-prod  prod         fact  retired  verified  excluded from recall  "nginx uses TLS used REDACTED"
`
	if got != wantRetired {
		t.Errorf("retired list output differs\ngot:  %q\nwant: %q", got, wantRetired)
	}
	if must("prune") != "Pruned 1 items\n" {
		t.Fatal("missing retired item or incorrect prune count")
	}
	if _, err := run("inspect", id); err == nil {
		t.Fatal("pruned row remains inspectable")
	}
	b := must("add", "--target", "web-prod", "--kind", "caution", "--text", "check access")
	itemID := strings.Fields(b)[1]
	_, err = db.Exec(ctx, "DELETE FROM memory_items WHERE id=?", itemID)
	check(err)
	if _, err := run("list", "--target", "web-prod"); err == nil || !strings.Contains(err.Error(), "failed its integrity check") {
		t.Fatalf("list after deletion = %v", err)
	}
	if got := must("export", "--target", "web-prod"); got != "[]\n" {
		t.Fatalf("export after deletion = %q", got)
	}
	if _, err := run("reseal", "web-prod"); err == nil || !strings.Contains(err.Error(), "open a terminal") {
		t.Fatalf("nonterminal reseal = %v", err)
	}
	if _, err := run("list", "--target", "web-prod"); err == nil {
		t.Fatal("nonterminal reseal reset the integrity failure")
	}
}
