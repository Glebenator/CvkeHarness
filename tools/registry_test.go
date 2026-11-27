// Tests tool registration, sorted lookup, and rejection of invalid names, schemas, or duplicates.

package tools

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/glebenator/cvkeharness/securitypolicy"
)

type fakeTool struct {
	name   string
	schema string
}

func (f fakeTool) Name() string            { return f.name }
func (f fakeTool) Description() string     { return "fake" }
func (f fakeTool) Schema() json.RawMessage { return json.RawMessage(f.schema) }
func (f fakeTool) Effects(json.RawMessage) ([]securitypolicy.Effect, error) {
	return []securitypolicy.Effect{{Setting: securitypolicy.SettingReadCommands}}, nil
}
func (f fakeTool) Run(context.Context, json.RawMessage) (Result, error) {
	return Result{Output: f.name}, nil
}

func TestRegistryRegisterAndList(t *testing.T) {
	r := NewRegistry()
	for _, name := range []string{"zeta", "alpha", "file_read"} {
		if err := r.Register(fakeTool{name: name, schema: `{"type":"object"}`}); err != nil {
			t.Fatalf("register %s: %v", name, err)
		}
	}
	if got, want := r.Names(), []string{"alpha", "file_read", "zeta"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("Names() = %v, want %v", got, want)
	}
	tools := r.Tools()
	if len(tools) != 3 || tools[0].Name() != "alpha" || tools[2].Name() != "zeta" {
		t.Fatalf("Tools() not sorted: %v", tools)
	}
	if tool, ok := r.Get("file_read"); !ok || tool.Name() != "file_read" {
		t.Fatalf("Get(file_read) = %v, %v", tool, ok)
	}
	if _, ok := r.Get("missing"); ok {
		t.Fatal("Get(missing) unexpectedly found a tool")
	}
}

func TestRegistryRejectsInvalidTools(t *testing.T) {
	r := NewRegistry()
	if err := r.Register(fakeTool{name: "shell", schema: `{}`}); err != nil {
		t.Fatalf("register shell: %v", err)
	}
	cases := map[string]Tool{
		"nil tool":        nil,
		"duplicate name":  fakeTool{name: "shell", schema: `{}`},
		"empty name":      fakeTool{name: "", schema: `{}`},
		"uppercase name":  fakeTool{name: "Shell", schema: `{}`},
		"name with space": fakeTool{name: "file read", schema: `{}`},
		"overlong name":   fakeTool{name: strings.Repeat("a", 65), schema: `{}`},
		"invalid schema":  fakeTool{name: "bad_schema", schema: `{`},
		"non-object":      fakeTool{name: "array_schema", schema: `[]`},
		"missing schema":  fakeTool{name: "nil_schema", schema: ``},
	}
	for label, tool := range cases {
		if err := r.Register(tool); err == nil {
			t.Errorf("%s: Register succeeded, want error", label)
		}
	}
	if got := r.Names(); !reflect.DeepEqual(got, []string{"shell"}) {
		t.Fatalf("rejected tools leaked into registry: %v", got)
	}
}
