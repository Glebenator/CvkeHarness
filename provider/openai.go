package provider

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"

	"github.com/glebenator/cvkeharness/internal/httputil"
)

// DefaultOpenAIBaseURL is used when OpenAIConfig.BaseURL is empty.
const DefaultOpenAIBaseURL = "https://api.openai.com/v1"

// OpenAIConfig configures an OpenAI-compatible chat-completions backend
// (OpenAI, OpenRouter, LM Studio, vLLM, llama.cpp, Ollama, ...).
type OpenAIConfig struct {
	// Name labels the backend in errors and doctor output; default "openai".
	Name string
	// BaseURL is the API root that /chat/completions is appended to.
	BaseURL string
	// APIKey is the resolved bearer token; empty sends no Authorization
	// header (local servers).
	APIKey string
	// Headers are extra request headers (for example OpenRouter's
	// HTTP-Referer / X-Title).
	Headers map[string]string
	// Client overrides the HTTP client; nil uses a default httputil.Client.
	Client *httputil.Client
	// AllowMissingDone accepts a stream that ends right after a chunk with
	// finish_reason but without the "data: [DONE]" terminator. Some local
	// servers omit it; leave it false for hosted APIs, where a missing
	// terminator means a truncated stream (and usually lost usage).
	AllowMissingDone bool
}

// OpenAI is a chat-completions Provider.
type OpenAI struct {
	ep endpoint
	// completionTokensField is true for api.openai.com, whose current
	// models reject max_tokens in favour of max_completion_tokens.
	completionTokensField bool
	allowMissingDone      bool
}

// NewOpenAI returns a chat-completions provider.
func NewOpenAI(cfg OpenAIConfig) *OpenAI {
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if base == "" {
		base = DefaultOpenAIBaseURL
	}
	name := cfg.Name
	if name == "" {
		name = "openai"
	}
	headers := map[string]string{}
	for k, v := range cfg.Headers {
		headers[k] = v
	}
	if cfg.APIKey != "" {
		headers["Authorization"] = "Bearer " + cfg.APIKey
	}
	client := cfg.Client
	if client == nil {
		client = newClient()
	}
	u, _ := url.Parse(base)
	return &OpenAI{
		ep:                    endpoint{name: name, url: base + "/chat/completions", apiKey: cfg.APIKey, headers: headers, client: client},
		completionTokensField: u != nil && strings.EqualFold(u.Hostname(), "api.openai.com"),
		allowMissingDone:      cfg.AllowMissingDone,
	}
}

// Name implements Provider.
func (p *OpenAI) Name() string { return p.ep.name }

type oaMessage struct {
	Role       string       `json:"role"`
	Content    *string      `json:"content"`
	ToolCalls  []oaToolCall `json:"tool_calls,omitempty"`
	ToolCallID string       `json:"tool_call_id,omitempty"`
}

type oaToolCall struct {
	Index    *int   `json:"index,omitempty"`
	ID       string `json:"id,omitempty"`
	Type     string `json:"type,omitempty"`
	Function struct {
		Name      string `json:"name,omitempty"`
		Arguments string `json:"arguments,omitempty"`
	} `json:"function"`
}

type oaTool struct {
	Type     string `json:"type"`
	Function struct {
		Name        string          `json:"name"`
		Description string          `json:"description,omitempty"`
		Parameters  json.RawMessage `json:"parameters"`
	} `json:"function"`
}

type oaRequest struct {
	Model               string         `json:"model"`
	Messages            []oaMessage    `json:"messages"`
	Tools               []oaTool       `json:"tools,omitempty"`
	MaxTokens           int            `json:"max_tokens,omitempty"`
	MaxCompletionTokens int            `json:"max_completion_tokens,omitempty"`
	Temperature         *float64       `json:"temperature,omitempty"`
	Stream              bool           `json:"stream,omitempty"`
	StreamOptions       map[string]any `json:"stream_options,omitempty"`
}

type oaUsage struct {
	PromptTokens        int `json:"prompt_tokens"`
	CompletionTokens    int `json:"completion_tokens"`
	PromptTokensDetails *struct {
		CachedTokens int `json:"cached_tokens"`
	} `json:"prompt_tokens_details"`
}

func (u *oaUsage) usage() Usage {
	if u == nil {
		return Usage{}
	}
	out := Usage{InputTokens: u.PromptTokens, OutputTokens: u.CompletionTokens}
	if u.PromptTokensDetails != nil {
		out.CachedInputTokens = u.PromptTokensDetails.CachedTokens
	}
	return out
}

type oaChoiceMessage struct {
	Content          string       `json:"content"`
	ReasoningContent string       `json:"reasoning_content"`
	Reasoning        string       `json:"reasoning"`
	ToolCalls        []oaToolCall `json:"tool_calls"`
}

type oaResponse struct {
	Model   string `json:"model"`
	Choices []struct {
		Message      oaChoiceMessage `json:"message"`
		Delta        oaChoiceMessage `json:"delta"`
		FinishReason string          `json:"finish_reason"`
	} `json:"choices"`
	Usage *oaUsage        `json:"usage"`
	Error json.RawMessage `json:"error"`
}

// Chat implements Provider.
func (p *OpenAI) Chat(ctx context.Context, req Request, onEvent func(Event)) (Response, error) {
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
		return p.decode(body)
	}
	return p.stream(body, onEvent)
}

func (p *OpenAI) request(req Request, stream bool) (oaRequest, error) {
	out := oaRequest{Model: req.Model, Temperature: req.Temperature, Stream: stream}
	if p.completionTokensField {
		out.MaxCompletionTokens = req.MaxTokens
	} else {
		out.MaxTokens = req.MaxTokens
	}
	if stream {
		out.StreamOptions = map[string]any{"include_usage": true}
	}
	for _, m := range req.Messages {
		content := m.Content
		wm := oaMessage{Role: string(m.Role), Content: &content}
		switch m.Role {
		case RoleSystem, RoleUser:
		case RoleAssistant:
			for _, tc := range m.ToolCalls {
				call := oaToolCall{ID: tc.ID, Type: "function"}
				call.Function.Name = tc.Name
				call.Function.Arguments = argumentsText(tc.Arguments)
				wm.ToolCalls = append(wm.ToolCalls, call)
			}
			if content == "" && len(wm.ToolCalls) > 0 {
				wm.Content = nil
			}
		case RoleTool:
			if m.ToolCallID == "" {
				return oaRequest{}, fmt.Errorf("%s: tool message without tool_call_id", p.ep.name)
			}
			wm.ToolCallID = m.ToolCallID
		default:
			return oaRequest{}, fmt.Errorf("%s: unsupported role %q", p.ep.name, m.Role)
		}
		out.Messages = append(out.Messages, wm)
	}
	for _, t := range req.Tools {
		var wt oaTool
		wt.Type = "function"
		wt.Function.Name = t.Name
		wt.Function.Description = t.Description
		wt.Function.Parameters = schemaOrEmpty(t.Parameters)
		out.Tools = append(out.Tools, wt)
	}
	return out, nil
}

func (p *OpenAI) decode(body io.Reader) (Response, error) {
	var resp oaResponse
	if err := p.ep.decodeJSON(body, &resp); err != nil {
		return Response{}, err
	}
	if len(resp.Error) > 0 && string(resp.Error) != "null" {
		return Response{}, &APIError{Provider: p.ep.name, Status: 200, Message: p.ep.errorMessage([]byte(`{"error":` + string(resp.Error) + `}`))}
	}
	if len(resp.Choices) == 0 {
		return Response{}, fmt.Errorf("%s: response has no choices", p.ep.name)
	}
	c := resp.Choices[0]
	msg := Message{Role: RoleAssistant, Content: c.Message.Content}
	for i, tc := range c.Message.ToolCalls {
		msg.ToolCalls = append(msg.ToolCalls, ToolCall{ID: callID(tc.ID, i), Name: tc.Function.Name, Arguments: toolArguments(tc.Function.Arguments)})
	}
	return Response{Message: msg, FinishReason: c.FinishReason, Usage: resp.Usage.usage(), Model: resp.Model}, nil
}

type callAcc struct {
	id, name string
	args     strings.Builder
}

func (p *OpenAI) stream(body io.Reader, onEvent func(Event)) (Response, error) {
	var (
		out      = Response{Message: Message{Role: RoleAssistant}}
		text     strings.Builder
		calls    []*callAcc
		byIndex  = map[int]*callAcc{}
		done     bool
		finished bool
	)
	err := readSSE(body, func(_, data string) error {
		if strings.TrimSpace(data) == "[DONE]" {
			done = true
			return errStopSSE
		}
		var chunk oaResponse
		if err := json.Unmarshal([]byte(data), &chunk); err != nil {
			return fmt.Errorf("decode chunk: %w", err)
		}
		if len(chunk.Error) > 0 && string(chunk.Error) != "null" {
			return &APIError{Provider: p.ep.name, Message: p.ep.errorMessage([]byte(`{"error":` + string(chunk.Error) + `}`))}
		}
		if chunk.Model != "" {
			out.Model = chunk.Model
		}
		if chunk.Usage != nil {
			out.Usage = chunk.Usage.usage()
		}
		for _, c := range chunk.Choices {
			d := c.Delta
			// Servers use one of two field names; some send both copies.
			if r := cmp.Or(d.ReasoningContent, d.Reasoning); r != "" {
				onEvent(Event{Kind: EventReasoning, Text: r})
			}
			if d.Content != "" {
				text.WriteString(d.Content)
				onEvent(Event{Kind: EventText, Text: d.Content})
			}
			for _, tc := range d.ToolCalls {
				acc := accumulator(&calls, byIndex, tc)
				if n := tc.Function.Name; n != "" && n != acc.name {
					acc.name += n
				}
				acc.args.WriteString(tc.Function.Arguments)
			}
			if c.FinishReason != "" {
				out.FinishReason = c.FinishReason
				finished = true
			}
		}
		return nil
	})
	if err != nil && err != errStopSSE {
		return Response{}, streamErr(p.ep.name, err)
	}
	if !done && !(finished && p.allowMissingDone) {
		return Response{}, fmt.Errorf("%s: stream ended before [DONE]: %w", p.ep.name, io.ErrUnexpectedEOF)
	}
	out.Message.Content = text.String()
	for i, acc := range calls {
		tc := ToolCall{ID: callID(acc.id, i), Name: acc.name, Arguments: toolArguments(acc.args.String())}
		out.Message.ToolCalls = append(out.Message.ToolCalls, tc)
		onEvent(Event{Kind: EventToolCall, ToolCall: &tc})
	}
	return out, nil
}

// accumulator finds the call a streamed fragment belongs to. Fragments are
// keyed by index; a fragment with a new id at a used index, or an unindexed
// fragment with an id, starts a new call (seen from some compatible servers).
func accumulator(calls *[]*callAcc, byIndex map[int]*callAcc, tc oaToolCall) *callAcc {
	var acc *callAcc
	if tc.Index != nil {
		acc = byIndex[*tc.Index]
		if acc != nil && tc.ID != "" && acc.id != "" && tc.ID != acc.id {
			acc = nil
		}
	} else if tc.ID == "" && len(*calls) > 0 {
		acc = (*calls)[len(*calls)-1]
	}
	if acc == nil {
		acc = &callAcc{id: tc.ID}
		*calls = append(*calls, acc)
		if tc.Index != nil {
			byIndex[*tc.Index] = acc
		}
	}
	if acc.id == "" {
		acc.id = tc.ID
	}
	return acc
}

func callID(id string, i int) string {
	if id != "" {
		return id
	}
	return "call_" + strconv.Itoa(i)
}

func schemaOrEmpty(s json.RawMessage) json.RawMessage {
	if len(s) == 0 {
		return json.RawMessage(`{"type":"object","properties":{}}`)
	}
	return s
}

// streamErr prefixes a stream failure with the provider name; *APIError
// already carries it.
func streamErr(name string, err error) error {
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return err
	}
	return fmt.Errorf("%s: stream: %w", name, err)
}
