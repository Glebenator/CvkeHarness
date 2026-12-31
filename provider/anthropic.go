// Implements Anthropic message requests and decodes streamed and complete responses.

package provider

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"

	"github.com/glebenator/cvkeharness/internal/httputil"
)

const (
	DefaultAnthropicBaseURL   = "https://api.anthropic.com/v1"
	anthropicVersion          = "2023-06-01"
	defaultAnthropicMaxTokens = 8192
)

type AnthropicConfig struct {
	BaseURL string
	APIKey  string
	Client  *httputil.Client
}

type Anthropic struct{ ep endpoint }

func NewAnthropic(cfg AnthropicConfig) *Anthropic {
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if base == "" {
		base = DefaultAnthropicBaseURL
	}
	client := cfg.Client
	if client == nil {
		client = newClient()
	}
	headers := map[string]string{"anthropic-version": anthropicVersion}
	if cfg.APIKey != "" {
		headers["x-api-key"] = cfg.APIKey
	}
	return &Anthropic{ep: endpoint{name: "anthropic", url: base + "/messages", apiKey: cfg.APIKey, headers: headers, client: client}}
}

func (p *Anthropic) Name() string { return p.ep.name }

type anBlock struct {
	Type      string          `json:"type"`
	Text      string          `json:"text,omitempty"`
	ID        string          `json:"id,omitempty"`
	Name      string          `json:"name,omitempty"`
	Input     json.RawMessage `json:"input,omitempty"`
	ToolUseID string          `json:"tool_use_id,omitempty"`
	Content   string          `json:"content,omitempty"`
}

type anMessage struct {
	Role    string    `json:"role"`
	Content []anBlock `json:"content"`
}

type anTool struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"input_schema"`
}

type anToolChoice struct {
	Type string `json:"type"`
	Name string `json:"name"`
}

type anOutputConfig struct {
	Effort string `json:"effort"`
}

type anRequest struct {
	Model        string          `json:"model"`
	System       string          `json:"system,omitempty"`
	Messages     []anMessage     `json:"messages"`
	Tools        []anTool        `json:"tools,omitempty"`
	ToolChoice   *anToolChoice   `json:"tool_choice,omitempty"`
	OutputConfig *anOutputConfig `json:"output_config,omitempty"`
	MaxTokens    int             `json:"max_tokens"`
	Temperature  *float64        `json:"temperature,omitempty"`
	Stream       bool            `json:"stream,omitempty"`
}

type anModelSupport struct {
	forcedTool bool
	effort     bool
}

var anModels = map[string]anModelSupport{
	"claude-opus-4":         {forcedTool: true},
	"claude-opus-4-1":       {forcedTool: true},
	"claude-opus-4-5":       {forcedTool: true, effort: true},
	"claude-opus-4-6":       {forcedTool: true, effort: true},
	"claude-opus-4-7":       {forcedTool: true, effort: true},
	"claude-opus-4-8":       {forcedTool: true, effort: true},
	"claude-opus-5":         {forcedTool: true, effort: true},
	"claude-opus-5-5":       {effort: true},
	"claude-opus-5-6":       {effort: true},
	"claude-sonnet-4":       {forcedTool: true},
	"claude-sonnet-4-5":     {forcedTool: true},
	"claude-sonnet-4-6":     {forcedTool: true, effort: true},
	"claude-sonnet-5":       {forcedTool: true, effort: true},
	"claude-sonnet-5-5":     {effort: true},
	"claude-sonnet-5-6":     {effort: true},
	"claude-haiku-4-5":      {forcedTool: true},
	"claude-haiku-5-5":      {forcedTool: true, effort: true},
	"claude-fable-5":        {forcedTool: true, effort: true},
	"claude-fable-5-1":      {effort: true},
	"claude-fable-5-2":      {effort: true},
	"claude-mythos-preview": {forcedTool: true, effort: true},
	"claude-mythos-5":       {forcedTool: true, effort: true},
	"claude-mythos-5-1":     {effort: true},
	"claude-mythos-5-2":     {effort: true},
}

var anModelDate = regexp.MustCompile(`-\d{8}$`)

type anUsage struct {
	InputTokens              int `json:"input_tokens"`
	OutputTokens             int `json:"output_tokens"`
	CacheCreationInputTokens int `json:"cache_creation_input_tokens"`
	CacheReadInputTokens     int `json:"cache_read_input_tokens"`
}

func (a *anUsage) merge(u *anUsage) {
	if u == nil {
		return
	}
	a.InputTokens = cmp.Or(u.InputTokens, a.InputTokens)
	a.OutputTokens = cmp.Or(u.OutputTokens, a.OutputTokens)
	a.CacheCreationInputTokens = cmp.Or(u.CacheCreationInputTokens, a.CacheCreationInputTokens)
	a.CacheReadInputTokens = cmp.Or(u.CacheReadInputTokens, a.CacheReadInputTokens)
}

func (a anUsage) usage() Usage {
	return Usage{
		InputTokens:       a.InputTokens + a.CacheCreationInputTokens + a.CacheReadInputTokens,
		OutputTokens:      a.OutputTokens,
		CachedInputTokens: a.CacheReadInputTokens,
	}
}

type anResponse struct {
	Model      string    `json:"model"`
	Content    []anBlock `json:"content"`
	StopReason string    `json:"stop_reason"`
	Usage      *anUsage  `json:"usage"`
}

func (p *Anthropic) Chat(ctx context.Context, req Request, onEvent func(Event)) (Response, error) {
	wire, err := p.request(req, onEvent != nil)
	if err != nil {
		return Response{}, err
	}
	body, err := p.ep.post(ctx, wire)
	if err != nil {
		return Response{}, err
	}
	defer body.Close()
	if onEvent == nil {
		var resp anResponse
		if err := p.ep.decodeJSON(body, &resp); err != nil {
			return Response{}, err
		}
		out := Response{Message: Message{Role: RoleAssistant}, FinishReason: stopReason(resp.StopReason), Model: resp.Model}
		if resp.Usage != nil {
			out.Usage = resp.Usage.usage()
		}
		var text strings.Builder
		for _, b := range resp.Content {
			switch b.Type {
			case "text":
				text.WriteString(b.Text)
			case "tool_use":
				out.Message.ToolCalls = append(out.Message.ToolCalls, ToolCall{ID: b.ID, Name: b.Name, Arguments: toolArguments(string(b.Input))})
			}
		}
		out.Message.Content = text.String()
		return out, nil
	}
	return p.stream(body, onEvent)
}

func (p *Anthropic) request(req Request, stream bool) (anRequest, error) {
	if err := req.checkRequiredTool(); err != nil {
		return anRequest{}, fmt.Errorf("%s: %w", p.ep.name, err)
	}
	out := anRequest{Model: req.Model, MaxTokens: req.MaxTokens, Temperature: req.Temperature, Stream: stream}
	support := anModels[anModelDate.ReplaceAllString(req.Model, "")]
	if req.Effort != "" && support.effort {
		out.OutputConfig = &anOutputConfig{Effort: req.Effort}
	}
	messages := req.Messages
	switch {
	case req.RequireTool == "":
	case support.forcedTool:
		out.ToolChoice = &anToolChoice{Type: "tool", Name: req.RequireTool}
	default:
		messages = append(slices.Clone(messages), Message{Role: RoleUser, Content: "Answer by calling the " + req.RequireTool + " tool exactly once."})
	}
	if out.MaxTokens <= 0 {
		out.MaxTokens = defaultAnthropicMaxTokens
	}
	var system []string
	for _, m := range messages {
		var role string
		var blocks []anBlock
		switch m.Role {
		case RoleSystem:
			if m.Content != "" {
				system = append(system, m.Content)
			}
			continue
		case RoleUser:
			role = "user"
			if m.Content != "" {
				blocks = append(blocks, anBlock{Type: "text", Text: m.Content})
			}
		case RoleAssistant:
			role = "assistant"
			if m.Content != "" {
				blocks = append(blocks, anBlock{Type: "text", Text: m.Content})
			}
			for _, tc := range m.ToolCalls {
				blocks = append(blocks, anBlock{Type: "tool_use", ID: tc.ID, Name: tc.Name, Input: objectOrEmpty(tc.Arguments)})
			}
		case RoleTool:
			if m.ToolCallID == "" {
				return anRequest{}, fmt.Errorf("%s: tool message without tool_call_id", p.ep.name)
			}
			role = "user"
			blocks = append(blocks, anBlock{Type: "tool_result", ToolUseID: m.ToolCallID, Content: m.Content})
		default:
			return anRequest{}, fmt.Errorf("%s: unsupported role %q", p.ep.name, m.Role)
		}
		if len(blocks) == 0 {
			continue
		}
		if n := len(out.Messages); n > 0 && out.Messages[n-1].Role == role {
			out.Messages[n-1].Content = append(out.Messages[n-1].Content, blocks...)
			continue
		}
		out.Messages = append(out.Messages, anMessage{Role: role, Content: blocks})
	}
	out.System = strings.Join(system, "\n\n")
	for _, t := range req.Tools {
		out.Tools = append(out.Tools, anTool{Name: t.Name, Description: t.Description, InputSchema: schemaOrEmpty(t.Parameters)})
	}
	return out, nil
}

type anStreamEvent struct {
	Type         string          `json:"type"`
	Index        int             `json:"index"`
	Message      *anResponse     `json:"message"`
	ContentBlock *anBlock        `json:"content_block"`
	Delta        json.RawMessage `json:"delta"`
	Usage        *anUsage        `json:"usage"`
	Error        json.RawMessage `json:"error"`
}

type anDelta struct {
	Type        string `json:"type"`
	Text        string `json:"text"`
	Thinking    string `json:"thinking"`
	PartialJSON string `json:"partial_json"`
	StopReason  string `json:"stop_reason"`
}

func (p *Anthropic) stream(body io.Reader, onEvent func(Event)) (Response, error) {
	type block struct {
		kind, id, name string
		start          json.RawMessage
		args           strings.Builder
		done           bool
	}
	var (
		out    = Response{Message: Message{Role: RoleAssistant}}
		text   strings.Builder
		blocks = map[int]*block{}
		usage  anUsage
		done   bool
	)
	finish := func(b *block) {
		if b == nil || b.kind != "tool_use" || b.done {
			return
		}
		b.done = true
		args := b.args.String()
		if strings.TrimSpace(args) == "" {
			args = string(b.start)
		}
		tc := ToolCall{ID: b.id, Name: b.name, Arguments: toolArguments(args)}
		out.Message.ToolCalls = append(out.Message.ToolCalls, tc)
		onEvent(Event{Kind: EventToolCall, ToolCall: &tc})
	}
	err := readSSE(body, func(_, data string) error {
		var ev anStreamEvent
		if err := json.Unmarshal([]byte(data), &ev); err != nil {
			return fmt.Errorf("decode event: %w", err)
		}
		switch ev.Type {
		case "message_start":
			if ev.Message != nil {
				out.Model = ev.Message.Model
				usage.merge(ev.Message.Usage)
			}
		case "content_block_start":
			if ev.ContentBlock != nil {
				blocks[ev.Index] = &block{kind: ev.ContentBlock.Type, id: ev.ContentBlock.ID, name: ev.ContentBlock.Name, start: ev.ContentBlock.Input}
			}
		case "content_block_delta":
			var d anDelta
			if err := json.Unmarshal(ev.Delta, &d); err != nil {
				return fmt.Errorf("decode delta: %w", err)
			}
			switch d.Type {
			case "text_delta":
				text.WriteString(d.Text)
				onEvent(Event{Kind: EventText, Text: d.Text})
			case "thinking_delta":
				onEvent(Event{Kind: EventReasoning, Text: d.Thinking})
			case "input_json_delta":
				if b := blocks[ev.Index]; b != nil {
					b.args.WriteString(d.PartialJSON)
				}
			}
		case "content_block_stop":
			finish(blocks[ev.Index])
		case "message_delta":
			var d anDelta
			_ = json.Unmarshal(ev.Delta, &d)
			if d.StopReason != "" {
				out.FinishReason = stopReason(d.StopReason)
			}
			usage.merge(ev.Usage)
		case "message_stop":
			done = true
			return errStopSSE
		case "error":
			return &APIError{Provider: p.ep.name, Message: p.ep.errorMessage([]byte(`{"error":` + string(ev.Error) + `}`))}
		}
		return nil
	})
	if err != nil && err != errStopSSE {
		return Response{}, streamErr(p.ep.name, err)
	}
	if !done {
		return Response{}, fmt.Errorf("%s: stream ended before message_stop: %w", p.ep.name, io.ErrUnexpectedEOF)
	}
	out.Message.Content = text.String()
	out.Usage = usage.usage()
	return out, nil
}

func stopReason(s string) string {
	switch s {
	case "end_turn", "stop_sequence":
		return "stop"
	case "tool_use":
		return "tool_calls"
	case "max_tokens":
		return "length"
	}
	return s
}

func objectOrEmpty(raw json.RawMessage) json.RawMessage {
	if t := bytes.TrimSpace(raw); len(t) > 0 && t[0] == '{' && json.Valid(t) {
		return t
	}
	return json.RawMessage(`{}`)
}
