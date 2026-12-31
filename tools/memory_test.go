// Tests memory_recall and memory_remember argument validation, effects, provenance, and tainting.

package tools

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/memory"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
	"github.com/glebenator/cvkeharness/state"
)

func TestMemoryToolsStrictEffects(t *testing.T) {
	for _, tc := range []struct {
		write bool
		valid string
		want  string
		bad   []string
	}{
		{false, `{"kind":"fact","query":"web"}`, sp.SettingReadCommands,
			[]string{`{"query":null}`, `{"query":1}`, `{"kind":"unknown"}`, `{"target":"prod"}`, `{"Kind":"fact"}`, `{"query":"a","query":"b"}`, `{}` + ` {}`, `null`, `[]`, `{"query":"` + strings.Repeat("x", 513) + `"}`}},
		{true, `{"kind":"fact","text":"web uses TLS"}`, sp.SettingMemoryWrite,
			[]string{`{"kind":"fact","text":null}`, `{"kind":"fact","text":"a","text":"b"}`, `{"kind":"fact","text":"a","Text":"b"}`, `{"kind":"fact","text":"a","trust":"verified"}`,
				`{"kind":"fact","text":"a","environment":"prod"}`, `{"kind":"fact","text":"   "}`, `{"kind":"fact","text":"\u001b[31m"}`, `{"text":"a"}`, `{"kind":"fact"}`, `{"kind":"fact","text":"` + strings.Repeat("x", 4097) + `"}`}},
	} {
		tool := &memoryTool{write: tc.write}
		t.Run(tool.Name(), func(t *testing.T) {
			if !json.Valid(tool.Schema()) {
				t.Fatal("invalid tool schema")
			}
			effects, err := tool.Effects(json.RawMessage(tc.valid))
			if err != nil || len(effects) != 1 || effects[0].Setting != tc.want {
				t.Fatalf("effects = %+v, err = %v", effects, err)
			}
			for _, raw := range tc.bad {
				if got, err := tool.Effects(json.RawMessage(raw)); err == nil || len(got) != 0 {
					t.Errorf("bad arguments classified: %q", raw)
				}
				if _, err := tool.Run(context.Background(), json.RawMessage(raw)); err == nil {
					t.Errorf("bad arguments executed: %q", raw)
				}
			}
		})
	}
}

func TestMemoryToolsUseSessionAndNeutralProvenance(t *testing.T) {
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
	store, err := memory.New(ctx, db, auth, memory.Options{})
	check(err)
	for _, env := range []string{"prod", "staging"} {
		check(store.AddTarget(ctx, memory.Target{ID: "web-" + env, Environment: env, Label: "web"}))
	}
	cfg := MemoryToolsConfig{Store: store, Target: memory.TargetRef{ID: "web-prod", Environment: "prod"}, SessionID: "session-12"}
	cfg.Taint = func() []approval.TaintSource { return []approval.TaintSource{{Label: "log_inspect:remote"}} }
	registered, err := NewMemoryTools(cfg)
	check(err)
	reg := NewRegistry()
	for _, tool := range registered {
		check(reg.Register(tool))
	}
	write := registered[1].(*memoryTool)
	res, err := write.Run(ctx, json.RawMessage(`{"kind":"fact","text":"db is down"}`))
	check(err)
	if res.Taint != "" || !strings.Contains(res.Output, "[operational_memory taint=none]") ||
		!strings.Contains(res.Output, "candidate/untrusted") || strings.Contains(res.Output, "db is down") {
		t.Fatalf("write result: %+v", res)
	}
	items, err := store.List(ctx, memory.ListOptions{All: true})
	check(err)
	if len(items) != 1 || items[0].TargetID != "web-prod" || items[0].Provenance.SessionID != cfg.SessionID ||
		items[0].Provenance.Taint != "log_inspect:remote" || items[0].Live {
		t.Fatalf("stored item: %+v", items)
	}
	_, err = store.Confirm(ctx, items[0].ID)
	check(err)
	read := registered[0].(*memoryTool)
	res, err = read.Run(ctx, json.RawMessage(`{}`))
	check(err)
	if res.Taint != "" || !strings.Contains(res.Output, "provenance=operational_memory taint=none") ||
		!strings.Contains(res.Output, "db is down") {
		t.Fatalf("recall result: %+v", res)
	}
	read.cfg.OutputBytes = 15
	res, err = read.Run(ctx, json.RawMessage(`{}`))
	check(err)
	if !res.Truncated || len(res.Output) > 15 {
		t.Fatalf("bounded result: %+v", res)
	}
}
