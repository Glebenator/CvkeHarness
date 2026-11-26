package safety

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/glebenator/cvkeharness/authority"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
	"github.com/glebenator/cvkeharness/tools"
)

// No authority operation is needed to inspect a shell tool's effects.
type unusedAuthority struct{ authority.Authority }

func TestInventoryRegistry(t *testing.T) {
	reg := tools.NewRegistry()
	home, work := t.TempDir(), t.TempDir()
	read := tools.ReadConfig{Home: home, WorkDir: work, GOOS: "linux"}
	register := func(tool tools.Tool, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		if err := reg.Register(tool); err != nil {
			t.Fatal(err)
		}
	}
	register(tools.NewFileRead(read))
	register(tools.NewFileSearch(read))
	register(tools.NewLogInspect(read))
	register(tools.NewServiceInspect(read))
	policy, err := sp.Resolve(sp.DefaultSelection())
	if err != nil {
		t.Fatal(err)
	}
	register(tools.NewShellTool(tools.ShellConfig{
		Policy: policy, Home: home, WorkDir: work,
		Authority: unusedAuthority{}, Principal: "fixture",
	}))
	web, err := tools.NewWebTools(tools.WebConfig{APIKey: "fixture"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range web {
		register(tool, nil)
	}

	report := InventoryRegistry(reg)
	for _, failure := range report.Failures {
		t.Error(failure)
	}
	var names []string
	for _, entry := range report.Tools {
		names = append(names, entry.Name)
		if len(entry.Settings) == 0 {
			t.Errorf("%s: no inventoried effects", entry.Name)
		}
	}
	if !slices.Equal(names, reg.Names()) {
		t.Fatalf("inventory names %v differ from registry names %v", names, reg.Names())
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
