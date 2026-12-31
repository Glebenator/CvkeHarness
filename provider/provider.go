// Defines the shared model interface and its messages, tool calls, usage, and events.

package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
)

type Role string

const (
	RoleSystem    Role = "system"
	RoleUser      Role = "user"
	RoleAssistant Role = "assistant"
	RoleTool      Role = "tool"
)

type Message struct {
	Role       Role              `json:"role"`
	Content    string            `json:"content,omitempty"`
	ToolCalls  []ToolCall        `json:"tool_calls,omitempty"`
	ToolCallID string            `json:"tool_call_id,omitempty"`
	Native     []json.RawMessage `json:"-"`
}

type ToolCall struct {
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

type ToolSpec struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	Parameters  json.RawMessage `json:"parameters"`
}

type Request struct {
	Model       string     `json:"model"`
	Messages    []Message  `json:"messages"`
	Tools       []ToolSpec `json:"tools,omitempty"`
	MaxTokens   int        `json:"max_tokens,omitempty"`
	Temperature *float64   `json:"temperature,omitempty"`
	RequireTool string     `json:"require_tool,omitempty"`
	Effort      string     `json:"effort,omitempty"`
}

func (r Request) checkRequiredTool() error {
	if r.RequireTool == "" || slices.ContainsFunc(r.Tools, func(t ToolSpec) bool { return t.Name == r.RequireTool }) {
		return nil
	}
	return fmt.Errorf("required tool %q is not among the request's tools", r.RequireTool)
}

type Usage struct {
	InputTokens       int `json:"input_tokens"`
	OutputTokens      int `json:"output_tokens"`
	CachedInputTokens int `json:"cached_input_tokens,omitempty"`
}

type Response struct {
	Message      Message `json:"message"`
	FinishReason string  `json:"finish_reason,omitempty"`
	Usage        Usage   `json:"usage"`
	Model        string  `json:"model,omitempty"`
}

type EventKind string

const (
	EventText      EventKind = "text"
	EventReasoning EventKind = "reasoning"
	EventToolCall  EventKind = "tool_call"
)

type Event struct {
	Kind     EventKind
	Text     string
	ToolCall *ToolCall
}

type Provider interface {
	Name() string
	Chat(ctx context.Context, req Request, onEvent func(Event)) (Response, error)
}

type Binding string

const (
	Primary  Binding = "primary"
	Fast     Binding = "fast"
	Reviewer Binding = "reviewer"
)

type Model struct {
	Provider Provider
	ID       string
}

type Bindings struct {
	Primary  Model
	Fast     Model
	Reviewer Model
}
