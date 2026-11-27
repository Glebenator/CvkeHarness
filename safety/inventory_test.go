package safety

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/glebenator/cvkeharness/internal/sandbox"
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

func TestDefaultRegistryLocalReadOnlyActions(t *testing.T) {
	err := visitDefaultRegistries(t.Context(), true, func(_ bool, reg *tools.Registry, runner *inventoryRunner) {
		var localReads []string
		for _, tool := range reg.Tools() {
			if tools.IsLocalReadOnly(tool) {
				localReads = append(localReads, tool.Name())
			}
			if _, reviews := tool.(tools.Reviewer); !reviews {
				continue
			}
			t.Run(tool.Name(), func(t *testing.T) {
				schema, err := readToolSchema(tool.Schema())
				if err != nil {
					t.Fatal(err)
				}
				calls := map[string]json.RawMessage{"default": minimalCall(tool.Name(), schema)}
				if property, ok := schema.Properties["action"]; ok {
					var action struct{ Enum []string }
					if err := json.Unmarshal(property, &action); err != nil || len(action.Enum) == 0 {
						t.Fatalf("action needs an enum to test each documented action: %v", err)
					}
					clear(calls)
					for _, name := range action.Enum {
						calls[name] = inventoryActionCall(tool.Name(), name)
					}
				}
				for action, raw := range calls {
					effects, err := tool.Effects(raw)
					if len(effects) == 0 {
						// Some recovery actions require a saved operation.
						// Package management and crontab are unsupported on Windows.
						// crontab never runs confined, so with the sandbox
						// required (unattended) its reads are refused.
						unavailable := errors.Is(err, sql.ErrNoRows) ||
							(runtime.GOOS == "windows" && (tool.Name() == tools.SystemCronManageName || tool.Name() == "package_manage")) ||
							(tool.Name() == tools.SystemCronManageName && (action == "list" || action == "show") &&
								errors.Is(err, tools.ErrNotApprovable) && errors.Is(err, sandbox.ErrUnavailable))
						if err == nil || !unavailable || tools.IsLocalReadOnly(tool) {
							t.Errorf("%s returned no effects: %v", action, err)
						} else {
							t.Logf("%s has no effects on this fixture: %v", action, err)
						}
					}
					for _, effect := range effects {
						if effect.Setting != sp.SettingReadCommands && tools.IsLocalReadOnly(tool) {
							t.Errorf("%s declares %s but tool is local read-only", action, effect.Setting)
						}
					}
				}
			})
		}
		want := []string{"file_read", "file_search", "log_inspect", tools.MemoryRecallName, "service_inspect"}
		if !slices.Equal(localReads, want) {
			t.Errorf("local read-only tools = %v, want %v", localReads, want)
		}
		if runner.prepares != 0 {
			t.Error("action inventory attempted to prepare a subprocess")
		}
	})
	if err != nil {
		t.Fatal(err)
	}
}

func inventoryActionCall(tool, action string) json.RawMessage {
	args := map[string]any{"action": action}
	const id = "0123456789abcdef0123456789abcdef"
	digest := strings.Repeat("a", 64)
	switch tool {
	case tools.SystemCronManageName:
		if action == "add" || action == "update" {
			args["name"], args["schedule"], args["command"] = "fixture", "0 * * * *", "pwd"
		}
		if action == "show" || action == "update" || action == "remove" {
			args["id"] = id[:12]
		}
	case "service_inspect":
		if action != "list_units" {
			args["unit"] = "fixture.service"
		}
	case "service_manage":
		args["scope"] = "user"
		if action != "daemon-reload" {
			args["unit"] = "fixture.service"
		}
	case "compose_manage":
		args["project_dir"] = json.RawMessage(inventoryProjectDir())
		args["services"] = []string{"app"}
	case "package_manage":
		args["packages"] = []string{"inventory-fixture"}
	case tools.RecoveryManageName:
		switch action {
		case "snapshot_prepare":
			args["snapshot"] = "fixture"
		case "inspect":
			args["id"] = id
		case "list", "services", "snapshot_targets", "ssh_services", "prepare":
		default:
			args["id"], args["digest"] = id, digest
		}
	case tools.RecoveryFleetName:
		switch action {
		case "prepare":
			args["operations"] = []map[string]string{{"host": "fixture", "id": id, "digest": digest}}
		case "inspect":
			args["id"] = id
		case "apply", "recover", "reconcile":
			args["id"], args["digest"] = id, digest
		case "diag_service", "diag_logs":
			args["host"], args["unit"] = "fixture", "fixture.service"
			if action == "diag_logs" {
				args["lines"] = 1
			}
		case "diag_fingerprint":
			args["host"], args["path"] = "fixture", "/var/lib/fixture/test.txt"
		}
	}
	raw, _ := json.Marshal(args)
	return raw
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
