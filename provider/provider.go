package provider

import (
	"context"
	"encoding/json"
)

// Role is a conversation participant.
type Role string

const (
	RoleSystem    Role = "system"
	RoleUser      Role = "user"
	RoleAssistant Role = "assistant"
	RoleTool      Role = "tool"
)

// Message is one conversation turn.
type Message struct {
	Role    Role   `json:"role"`
	Content string `json:"content,omitempty"`
	// ToolCalls are populated on assistant messages that request tools.
	ToolCalls []ToolCall `json:"tool_calls,omitempty"`
	// ToolCallID links a RoleTool message to the call it answers.
	ToolCallID string `json:"tool_call_id,omitempty"`
	// Native preserves provider-specific response items (for example
	// encrypted reasoning state) that must be echoed back verbatim on the
	// next request. Never persisted or shown.
	Native []json.RawMessage `json:"-"`
}

// ToolCall is one tool invocation requested by the model.
type ToolCall struct {
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

// ToolSpec advertises a tool to the model.
type ToolSpec struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	Parameters  json.RawMessage `json:"parameters"`
}

// Request is one chat completion request.
type Request struct {
	Model    string     `json:"model"`
	Messages []Message  `json:"messages"`
	Tools    []ToolSpec `json:"tools,omitempty"`
	// MaxTokens caps the completion; 0 uses the provider default.
	MaxTokens int `json:"max_tokens,omitempty"`
	// Temperature is optional; nil uses the provider default.
	Temperature *float64 `json:"temperature,omitempty"`
}

// Usage reports token accounting for one response.
type Usage struct {
	InputTokens       int `json:"input_tokens"`
	OutputTokens      int `json:"output_tokens"`
	CachedInputTokens int `json:"cached_input_tokens,omitempty"`
}

// Response is the fully assembled result of a chat request.
type Response struct {
	// Message is the assistant message, including complete ToolCalls.
	Message      Message `json:"message"`
	FinishReason string  `json:"finish_reason,omitempty"`
	Usage        Usage   `json:"usage"`
	// Model is the model that actually served the request.
	Model string `json:"model,omitempty"`
}

// EventKind identifies a streaming event.
type EventKind string

const (
	// EventText carries an assistant text delta in Event.Text.
	EventText EventKind = "text"
	// EventReasoning carries a displayable reasoning-summary delta.
	EventReasoning EventKind = "reasoning"
	// EventToolCall announces one fully assembled tool call in
	// Event.ToolCall (argument fragments are never surfaced).
	EventToolCall EventKind = "tool_call"
)

// Event is one streaming update. Text is untrusted model output.
type Event struct {
	Kind     EventKind
	Text     string
	ToolCall *ToolCall
}

// Provider is an LLM chat backend.
type Provider interface {
	// Name identifies the backend for logs and doctor output.
	Name() string
	// Chat sends req and returns the assembled response. When onEvent is
	// non-nil the provider streams and calls it synchronously, in order,
	// from the calling goroutine's perspective (no concurrent calls).
	// Providers must bound response reads (plan 2.4: 16 MiB) and honour ctx.
	Chat(ctx context.Context, req Request, onEvent func(Event)) (Response, error)
}

// Binding names one of the two model slots.
type Binding string

const (
	// Primary runs the agent loop.
	Primary Binding = "primary"
	// Fast is the cheap model, also used as the approval Advisor.
	Fast Binding = "fast"
)

// Model is a provider plus the model ID to request from it.
type Model struct {
	Provider Provider
	ID       string
}

// Bindings holds the resolved models for a session. Whether an unset Fast
// falls back to Primary is decided by config (S1-04).
type Bindings struct {
	Primary Model
	Fast    Model
}
