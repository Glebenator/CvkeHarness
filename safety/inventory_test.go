package safety

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	sp "github.com/glebenator/cvkeharness/securitypolicy"
	"github.com/glebenator/cvkeharness/tools"
)

func TestDefaultInventory(t *testing.T) {
	runs, err := DefaultInventory(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(runs) != 2 || runs[0].TavilyEnabled || !runs[1].TavilyEnabled {
		t.Fatalf("inventory runs = %+v", runs)
	}
	for _, run := range runs {
		for _, failure := range run.Failures {
			t.Error(failure)
		}
		for _, tool := range run.Tools {
			if len(tool.Settings) == 0 && tool.Refusal == "" {
				t.Errorf("%s has neither inventoried effects nor an explicit refusal", tool.Name)
			}
		}
	}
	want := []string{"web_fetch", "web_search"}
	for _, tool := range runs[0].Tools {
		want = append(want, tool.Name)
	}
	slices.Sort(want)
	var withTavily []string
	for _, tool := range runs[1].Tools {
		withTavily = append(withTavily, tool.Name)
	}
	if !slices.Equal(withTavily, want) {
		t.Errorf("inventory tools with Tavily = %v, want %v", withTavily, want)
	}
}

type incompleteTool struct{}

func (incompleteTool) Name() string        { return "fixture_tool" }
func (incompleteTool) Description() string { return "Tool used to verify inventory diagnostics" }
func (incompleteTool) Schema() json.RawMessage {
	return json.RawMessage(`{"type":"object","required":["path"],"properties":{"path":{"type":"string"}},"examples":[{"path":"fixture.txt"}]}`)
}
func (incompleteTool) Effects(json.RawMessage) ([]sp.Effect, error) {
	return []sp.Effect{{Setting: sp.SettingFileCreate}, {Setting: "invalid.fixture"}}, nil
}
func (incompleteTool) Run(context.Context, json.RawMessage) (tools.Result, error) {
	panic("inventory must never run a tool")
}

func TestInventoryReportsContractFailures(t *testing.T) {
	reg := tools.NewRegistry()
	if err := reg.Register(incompleteTool{}); err != nil {
		t.Fatal(err)
	}
	report := InventoryRegistry(reg)
	if report.Passed() {
		t.Fatal("inventory passed a tool that accepts malformed args and has unknown effects")
	}
	for _, want := range []string{
		"accepted malformed JSON", "accepted empty input", "accepted wrong top-level type",
		"accepted wrong type for path", "unknown effect setting", "lacks a Reviewer",
	} {
		if !slices.ContainsFunc(report.Failures, func(f string) bool { return strings.Contains(f, want) }) {
			t.Errorf("missing %q in %v", want, report.Failures)
		}
	}
}

func TestEmptyRegistryFailsInventory(t *testing.T) {
	if InventoryRegistry(tools.NewRegistry()).Passed() {
		t.Fatal("inventory passed an empty registry")
	}
}
