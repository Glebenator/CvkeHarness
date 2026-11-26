package safety

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"regexp"
	"runtime"
	"slices"

	sp "github.com/glebenator/cvkeharness/securitypolicy"
	"github.com/glebenator/cvkeharness/tools"
)

// Report records contract checks on the registered tools.
type Report struct {
	Tools    []ToolInventory `json:"tools"`
	Failures []string        `json:"failures"`
}

// Passed reports whether every tool contract check passed.
func (r Report) Passed() bool { return len(r.Tools) > 0 && len(r.Failures) == 0 }

// ToolInventory lists the effects declared for a tool's inventory call.
type ToolInventory struct {
	Name     string   `json:"name"`
	Settings []string `json:"settings"`
	Reviewer bool     `json:"reviewer"`
	Refusal  string   `json:"refusal,omitempty"`
}

var inventoryName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// Built-in fixtures are valid inputs with only the arguments they need.
// The shell fixture exercises its write classification using a local name.
// New tools can publish a minimal inventory call as their first schema example.
var inventoryCalls = map[string]json.RawMessage{
	"compose_manage":         json.RawMessage(`{"action":"up","project_dir":` + string(inventoryProjectDir()) + `,"services":["app"]}`),
	tools.RecoveryManageName: json.RawMessage(`{"action":"list"}`),
	tools.RecoveryFleetName:  json.RawMessage(`{"action":"list"}`),
	tools.MemoryRecallName:   json.RawMessage(`{"query":"fixture"}`),
	tools.MemoryRememberName: json.RawMessage(`{"kind":"fact","text":"fixture"}`),
	"file_read":              json.RawMessage(`{"path":"fixture.txt"}`),
	"file_search":            json.RawMessage(`{"root":".","pattern":"fixture"}`),
	"log_inspect":            json.RawMessage(`{"source":"journal"}`),
	"service_manage":         json.RawMessage(`{"action":"restart","unit":"inventory.fixture","scope":"user"}`),
	"package_manage":         json.RawMessage(`{"action":"install","packages":["inventory-fixture"]}`),
	"system_cron_manage":     json.RawMessage(`{"action":"list"}`),
	"service_inspect":        json.RawMessage(`{"action":"list_units"}`),
	tools.ShellActionKind:    json.RawMessage(`{"command":"pwd > report.txt"}`),
	"web_fetch":              json.RawMessage(`{"url":"https://example.com/"}`),
	"web_search":             json.RawMessage(`{"query":"Go documentation"}`),
}

func inventoryProjectDir() []byte {
	dir, err := os.Getwd()
	if err != nil {
		dir = os.TempDir()
	}
	value, _ := json.Marshal(dir)
	return value
}

type toolSchema struct {
	Type       string                     `json:"type"`
	Required   []string                   `json:"required"`
	Properties map[string]json.RawMessage `json:"properties"`
	Examples   []json.RawMessage          `json:"examples"`
}

// InventoryRegistry checks metadata and calls only Effects. A registry with
// a new tool needs a built-in fixture or an object in schema.examples.
func InventoryRegistry(reg *tools.Registry) Report {
	report := Report{Tools: []ToolInventory{}, Failures: []string{}}
	if reg == nil {
		report.Failures = append(report.Failures, "nil registry")
		return report
	}
	registered := reg.Tools()
	if len(registered) == 0 {
		report.Failures = append(report.Failures, "empty registry")
		return report
	}
	for _, tool := range registered {
		entry, failures := inspectTool(tool)
		report.Tools = append(report.Tools, entry)
		for _, failure := range failures {
			report.Failures = append(report.Failures, fmt.Sprintf("%s: %s", entry.Name, failure))
		}
	}
	return report
}

func inspectTool(tool tools.Tool) (ToolInventory, []string) {
	_, reviewer := tool.(tools.Reviewer)
	entry := ToolInventory{Name: tool.Name(), Reviewer: reviewer, Settings: []string{}}
	var failures []string
	if !inventoryName.MatchString(entry.Name) {
		failures = append(failures, "invalid tool name")
	}
	schema, err := readToolSchema(tool.Schema())
	if err != nil {
		return entry, append(failures, err.Error())
	}
	type invalidCall struct{ description, raw string }
	badCalls := []invalidCall{
		{"malformed JSON", `{"`},
		{"empty input", ""},
		{"wrong top-level type", `[]`},
	}
	if len(schema.Required) != 0 {
		badCalls = append(badCalls, invalidCall{"missing required fields", `{}`})
	}
	valid := minimalCall(tool.Name(), schema)
	var fields map[string]json.RawMessage
	if valid == nil {
		failures = append(failures, "missing minimal valid call fixture")
	} else if json.Unmarshal(valid, &fields) != nil || fields == nil {
		failures = append(failures, "valid call fixture must be a JSON object")
		valid = nil
	} else {
		for _, name := range schema.Required {
			original, ok := fields[name]
			if !ok {
				failures = append(failures, fmt.Sprintf("valid call fixture lacks required property %q", name))
				continue
			}
			var property struct{ Type string }
			_ = json.Unmarshal(schema.Properties[name], &property)
			switch property.Type {
			case "boolean":
				fields[name] = json.RawMessage(`"fixture"`)
			case "string", "number", "integer", "array", "object", "null":
				fields[name] = json.RawMessage(`false`)
			default:
				continue
			}
			wrong, _ := json.Marshal(fields)
			fields[name] = original
			badCalls = append(badCalls, invalidCall{"wrong type for " + name, string(wrong)})
		}
	}
	for _, bad := range badCalls {
		if _, err := tool.Effects(json.RawMessage(bad.raw)); err == nil {
			failures = append(failures, "Effects accepted "+bad.description)
		}
	}
	if valid == nil {
		return entry, failures
	}
	effects, err := tool.Effects(slices.Clone(valid))
	if err != nil {
		var refusal *tools.RefusalError
		if runtime.GOOS == "windows" && entry.Name == tools.ShellActionKind &&
			len(effects) > 0 && errors.As(err, &refusal) {
			// Windows shell preflight cannot certify a system-owned sh.
			entry.Refusal = refusal.Reason
		} else {
			failures = append(failures, "Effects rejected the valid fixture: "+err.Error())
		}
	}
	if len(effects) == 0 {
		failures = append(failures, "valid fixture declared no effects")
	}
	needsReviewer := false
	for _, effect := range effects {
		id := effect.Setting
		if setting, ok := sp.SettingByID(id); !ok || setting.Kind != sp.KindDecision {
			failures = append(failures, fmt.Sprintf("unknown effect setting %q", id))
		}
		if !slices.Contains(entry.Settings, id) {
			entry.Settings = append(entry.Settings, id)
		}
		needsReviewer = needsReviewer || id != sp.SettingReadCommands
	}
	slices.Sort(entry.Settings)
	if needsReviewer && !reviewer {
		failures = append(failures, "tool with effects that can require approval lacks a Reviewer")
	}
	return entry, failures
}

func readToolSchema(raw json.RawMessage) (toolSchema, error) {
	var schema toolSchema
	if err := json.Unmarshal(raw, &schema); err != nil || schema.Type != "object" {
		return schema, fmt.Errorf("schema must describe a JSON object")
	}
	for i, name := range schema.Required {
		if _, ok := schema.Properties[name]; !ok || slices.Contains(schema.Required[:i], name) {
			return schema, fmt.Errorf("schema has an invalid required property %q", name)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(schema.Properties)) {
		raw := schema.Properties[name]
		var property map[string]any
		var boolean bool
		if (json.Unmarshal(raw, &property) != nil || property == nil) &&
			(string(raw) == "null" || json.Unmarshal(raw, &boolean) != nil) {
			return schema, fmt.Errorf("schema has an invalid property %q", name)
		}
	}
	return schema, nil
}

func minimalCall(name string, schema toolSchema) json.RawMessage {
	if valid := inventoryCalls[name]; valid != nil {
		return valid
	}
	if len(schema.Examples) != 0 {
		return schema.Examples[0]
	}
	return nil
}

// ReadOnlyTools selects tools whose inventory call declares only read effects.
// Actual calls still go through policy evaluation for their own effects.
func ReadOnlyTools(reg *tools.Registry) []string {
	names := []string{}
	for _, t := range reg.Tools() {
		schema, err := readToolSchema(t.Schema())
		if err != nil {
			continue
		}
		call := minimalCall(t.Name(), schema)
		if call == nil {
			continue
		}
		effects, err := t.Effects(slices.Clone(call))
		if err != nil || len(effects) == 0 {
			continue
		}
		read := true
		for _, effect := range effects {
			read = read && (effect.Setting == sp.SettingReadCommands || effect.Setting == sp.SettingRemoteRead)
		}
		if read {
			names = append(names, t.Name())
		}
	}
	return names
}
