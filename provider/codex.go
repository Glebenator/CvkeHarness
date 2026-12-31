// Implements the ChatGPT Codex backend Responses client that signs in with the Codex CLI login.

package provider

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"strings"
	"time"

	"github.com/glebenator/cvkeharness/internal/httputil"
	"github.com/glebenator/cvkeharness/internal/secrets"
)

const (
	codexBaseURL        = "https://chatgpt.com/backend-api/codex"
	codexOriginator     = "codex_cli_rs"
	codexInstructions   = "Follow the conversation and available tool contracts."
	codexReasoningExtra = "reasoning.encrypted_content"
)

const (
	CodexLoginCommand   = "codex login"
	CodexRefreshCommand = "codex"
)

var (
	ErrCodexLogin       = errors.New("codex login unusable")
	ErrCodexNotSignedIn = errors.New("codex is not signed in")
	ErrCodexAPIKeyMode  = errors.New("codex login is an API key")
)

type CodexLoginError struct {
	Message string
	Reason  error
}

func (e *CodexLoginError) Error() string { return e.Message }

func (e *CodexLoginError) Unwrap() error { return ErrCodexLogin }

func (e *CodexLoginError) Is(target error) bool { return e.Reason != nil && target == e.Reason }

func codexLoginErr(format string, args ...any) error {
	return &CodexLoginError{Message: fmt.Sprintf(format, args...)}
}

type CodexAuth struct {
	Path        string
	AccessToken string
	AccountID   string
	Expires     time.Time
}

func (a CodexAuth) ExpiredAt(now time.Time) bool {
	return !a.Expires.IsZero() && !now.Before(a.Expires)
}

func CodexExpiredError(path string, expires time.Time) error {
	return codexLoginErr("The Codex CLI login at %s expired at %s; run `%s` once to refresh it (or `%s`) and try again.", path, expires.UTC().Format(time.RFC3339), CodexRefreshCommand, CodexLoginCommand)
}

func ParseCodexAuth(path string, data []byte) (CodexAuth, error) {
	var raw struct {
		AuthMode          string  `json:"auth_mode"`
		OpenAIAPIKey      *string `json:"openai_api_key"`
		UpperOpenAIAPIKey *string `json:"OPENAI_API_KEY"`
		Tokens            *struct {
			AccessToken  string          `json:"access_token"`
			RefreshToken string          `json:"refresh_token"`
			AccountID    string          `json:"account_id"`
			IDToken      json.RawMessage `json:"id_token"`
		} `json:"tokens"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return CodexAuth{}, codexLoginErr("The Codex CLI login at %s is not valid JSON; run `%s` to sign in again and try again.", path, CodexLoginCommand)
	}
	if raw.Tokens != nil {
		registerCodexSecret(raw.Tokens.AccessToken)
		registerCodexSecret(raw.Tokens.RefreshToken)
		var idToken string
		if json.Unmarshal(raw.Tokens.IDToken, &idToken) == nil {
			registerCodexSecret(idToken)
		}
	}
	for _, key := range []*string{raw.OpenAIAPIKey, raw.UpperOpenAIAPIKey} {
		if key != nil {
			registerCodexSecret(*key)
		}
	}
	if strings.EqualFold(strings.TrimSpace(raw.AuthMode), "apikey") || nonEmpty(raw.OpenAIAPIKey) || nonEmpty(raw.UpperOpenAIAPIKey) {
		return CodexAuth{}, &CodexLoginError{Reason: ErrCodexAPIKeyMode, Message: fmt.Sprintf("Codex CLI auth at %s is API-key mode; run `codex logout` then `codex login` and choose Sign in with ChatGPT", path)}
	}
	if raw.Tokens == nil || strings.TrimSpace(raw.Tokens.AccessToken) == "" {
		return CodexAuth{}, &CodexLoginError{Reason: ErrCodexNotSignedIn, Message: fmt.Sprintf("Codex CLI auth at %s does not contain a ChatGPT access token; run `%s` and choose Sign in with ChatGPT, then try again.", path, CodexLoginCommand)}
	}
	token := strings.TrimSpace(raw.Tokens.AccessToken)
	if !secrets.RegisterLiteral(token) {
		return CodexAuth{}, codexLoginErr("The access token in the Codex CLI login at %s is too short to be a ChatGPT token; run `%s` and try again.", path, CodexLoginCommand)
	}
	account := strings.TrimSpace(raw.Tokens.AccountID)
	if account == "" {
		account = accountFromIDToken(raw.Tokens.IDToken)
	}
	auth := CodexAuth{Path: path, AccessToken: token, AccountID: account}
	var claims struct {
		Exp json.Number `json:"exp"`
	}
	if jwtClaims(token, &claims) {
		if exp, err := claims.Exp.Int64(); err == nil && exp > 0 {
			auth.Expires = time.Unix(exp, 0)
		}
	}
	return auth, nil
}

func registerCodexSecret(v string) {
	if v = strings.TrimSpace(v); v != "" {
		secrets.RegisterLiteral(v)
	}
}

func nonEmpty(s *string) bool { return s != nil && strings.TrimSpace(*s) != "" }

func accountFromIDToken(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var object struct {
		ChatGPTAccountID string `json:"chatgpt_account_id"`
	}
	if json.Unmarshal(raw, &object) == nil && strings.TrimSpace(object.ChatGPTAccountID) != "" {
		return strings.TrimSpace(object.ChatGPTAccountID)
	}
	var token string
	if json.Unmarshal(raw, &token) != nil {
		return ""
	}
	var claims struct {
		ChatGPTAccountID string `json:"chatgpt_account_id"`
		Auth             struct {
			ChatGPTAccountID string `json:"chatgpt_account_id"`
		} `json:"https://api.openai.com/auth"`
	}
	if !jwtClaims(token, &claims) {
		return ""
	}
	if id := strings.TrimSpace(claims.ChatGPTAccountID); id != "" {
		return id
	}
	return strings.TrimSpace(claims.Auth.ChatGPTAccountID)
}

func jwtClaims(token string, v any) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return false
	}
	dec := json.NewDecoder(strings.NewReader(string(payload)))
	dec.UseNumber()
	return dec.Decode(v) == nil
}

type CodexConfig struct {
	Name     string
	LoadAuth func() (CodexAuth, error)
	Client   *httputil.Client
	Now      func() time.Time
}

type Codex struct {
	name    string
	baseURL string
	load    func() (CodexAuth, error)
	client  *httputil.Client
	now     func() time.Time
}

func NewCodex(cfg CodexConfig) *Codex {
	name := cfg.Name
	if name == "" {
		name = "codex"
	}
	client := cfg.Client
	if client == nil {
		client = httputil.New(httputil.Options{})
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	load := cfg.LoadAuth
	if load == nil {
		load = func() (CodexAuth, error) {
			return CodexAuth{}, codexLoginErr("No Codex CLI login is configured; run `%s` and try again.", CodexLoginCommand)
		}
	}
	return &Codex{name: name, baseURL: codexBaseURL, load: load, client: client, now: now}
}

func (p *Codex) Name() string { return p.name }

type cxRequest struct {
	Model        string            `json:"model"`
	Instructions string            `json:"instructions"`
	Input        []json.RawMessage `json:"input"`
	Tools        []cxTool          `json:"tools,omitempty"`
	ToolChoice   *cxToolChoice     `json:"tool_choice,omitempty"`
	Reasoning    *cxReasoning      `json:"reasoning,omitempty"`
	Store        bool              `json:"store"`
	Stream       bool              `json:"stream"`
	Include      []string          `json:"include,omitempty"`
}

type cxToolChoice struct {
	Type string `json:"type"`
	Name string `json:"name"`
}

type cxReasoning struct {
	Effort string `json:"effort"`
}

type cxTool struct {
	Type        string          `json:"type"`
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	Parameters  json.RawMessage `json:"parameters"`
}

type cxItem struct {
	Type      string `json:"type"`
	ID        string `json:"id,omitempty"`
	CallID    string `json:"call_id,omitempty"`
	Name      string `json:"name,omitempty"`
	Arguments string `json:"arguments,omitempty"`
	Content   []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content,omitempty"`
	EncryptedContent string `json:"encrypted_content,omitempty"`
}

type cxUsage struct {
	InputTokens        int `json:"input_tokens"`
	OutputTokens       int `json:"output_tokens"`
	InputTokensDetails *struct {
		CachedTokens int `json:"cached_tokens"`
	} `json:"input_tokens_details"`
}

type cxError struct {
	Message string `json:"message"`
	Code    string `json:"code"`
}

type cxResponse struct {
	Model             string            `json:"model"`
	Status            string            `json:"status"`
	Output            []json.RawMessage `json:"output"`
	Usage             *cxUsage          `json:"usage"`
	Error             *cxError          `json:"error"`
	IncompleteDetails *struct {
		Reason string `json:"reason"`
	} `json:"incomplete_details"`
}

type cxEvent struct {
	Type     string          `json:"type"`
	Delta    string          `json:"delta"`
	Item     json.RawMessage `json:"item"`
	ItemID   string          `json:"item_id"`
	CallID   string          `json:"call_id"`
	Name     string          `json:"name"`
	Args     string          `json:"arguments"`
	Message  string          `json:"message"`
	Error    *cxError        `json:"error"`
	Response *cxResponse     `json:"response"`
}

func (p *Codex) Chat(ctx context.Context, req Request, onEvent func(Event)) (Response, error) {
	wire, err := p.request(req)
	if err != nil {
		return Response{}, err
	}
	auth, err := p.load()
	if err != nil {
		return Response{}, err
	}
	if auth.ExpiredAt(p.now()) {
		return Response{}, CodexExpiredError(auth.Path, auth.Expires)
	}
	headers := map[string]string{
		"Authorization": "Bearer " + auth.AccessToken,
		"Accept":        "text/event-stream",
		"Originator":    codexOriginator,
		"User-Agent":    fmt.Sprintf("%s/0.0.1 (%s; %s) CvkeHarness", codexOriginator, runtime.GOOS, runtime.GOARCH),
	}
	if auth.AccountID != "" {
		headers["ChatGPT-Account-ID"] = auth.AccountID
	}
	ep := endpoint{name: p.name, url: strings.TrimRight(p.baseURL, "/") + "/responses", apiKey: auth.AccessToken, headers: headers, client: p.client}
	body, err := ep.post(ctx, wire)
	if err != nil {
		var apiErr *APIError
		if errors.As(err, &apiErr) && apiErr.Status == http.StatusUnauthorized {
			return Response{}, codexLoginErr("ChatGPT rejected the Codex CLI login at %s; run `%s` once to refresh it (or `%s`) and try again.", auth.Path, CodexRefreshCommand, CodexLoginCommand)
		}
		if ctx.Err() != nil {
			return Response{}, fmt.Errorf("%s: %w", p.name, ctx.Err())
		}
		return Response{}, err
	}
	defer body.Close()
	resp, err := p.stream(ep, body, onEvent)
	if err != nil && ctx.Err() != nil {
		return Response{}, fmt.Errorf("%s: %w", p.name, ctx.Err())
	}
	return resp, err
}

func (p *Codex) request(req Request) (cxRequest, error) {
	if err := req.checkRequiredTool(); err != nil {
		return cxRequest{}, fmt.Errorf("%s: %w", p.name, err)
	}
	out := cxRequest{Model: req.Model, Store: false, Stream: true, Include: []string{codexReasoningExtra}, Input: []json.RawMessage{}}
	if req.RequireTool != "" {
		out.ToolChoice = &cxToolChoice{Type: "function", Name: req.RequireTool}
	}
	if req.Effort != "" {
		out.Reasoning = &cxReasoning{Effort: req.Effort}
	}
	var instructions []string
	add := func(v any) {
		raw, _ := json.Marshal(v)
		out.Input = append(out.Input, raw)
	}
	for _, m := range req.Messages {
		switch m.Role {
		case RoleSystem:
			if s := strings.TrimSpace(m.Content); s != "" {
				instructions = append(instructions, s)
			}
		case RoleUser:
			add(map[string]any{"type": "message", "role": "user", "content": m.Content})
		case RoleAssistant:
			for _, raw := range m.Native {
				out.Input = append(out.Input, raw)
			}
			if m.Content != "" {
				add(map[string]any{"type": "message", "role": "assistant", "content": m.Content})
			}
			for _, tc := range m.ToolCalls {
				add(map[string]any{"type": "function_call", "call_id": tc.ID, "name": tc.Name, "arguments": argumentsText(tc.Arguments)})
			}
		case RoleTool:
			if m.ToolCallID == "" {
				return cxRequest{}, fmt.Errorf("%s: tool message without tool_call_id", p.name)
			}
			add(map[string]any{"type": "function_call_output", "call_id": m.ToolCallID, "output": m.Content})
		default:
			return cxRequest{}, fmt.Errorf("%s: unsupported role %q", p.name, m.Role)
		}
	}
	out.Instructions = codexInstructions
	if len(instructions) > 0 {
		out.Instructions = strings.Join(instructions, "\n\n")
	}
	for _, t := range req.Tools {
		out.Tools = append(out.Tools, cxTool{Type: "function", Name: t.Name, Description: t.Description, Parameters: schemaOrEmpty(t.Parameters)})
	}
	return out, nil
}

func (p *Codex) stream(ep endpoint, body io.Reader, onEvent func(Event)) (Response, error) {
	var (
		out       = Response{Message: Message{Role: RoleAssistant}}
		deltas    strings.Builder
		items     []json.RawMessage
		argsDone  []cxEvent
		completed *cxResponse
	)
	err := readSSE(body, func(event, data string) error {
		data = strings.TrimSpace(data)
		if data == "" || data == "[DONE]" {
			return nil
		}
		var ev cxEvent
		if err := json.Unmarshal([]byte(data), &ev); err != nil {
			return fmt.Errorf("decode event: %w", err)
		}
		if ev.Type == "" {
			ev.Type = event
		}
		switch ev.Type {
		case "response.created", "response.in_progress":
			if ev.Response != nil && ev.Response.Model != "" {
				out.Model = ev.Response.Model
			}
		case "response.output_text.delta":
			deltas.WriteString(ev.Delta)
			if ev.Delta != "" {
				emit(onEvent, Event{Kind: EventText, Text: ev.Delta})
			}
		case "response.reasoning_summary_text.delta", "response.reasoning_text.delta":
			if ev.Delta != "" {
				emit(onEvent, Event{Kind: EventReasoning, Text: ev.Delta})
			}
		case "response.output_item.done":
			if len(ev.Item) > 0 && string(ev.Item) != "null" {
				items = append(items, append(json.RawMessage(nil), ev.Item...))
			}
		case "response.function_call_arguments.done":
			argsDone = append(argsDone, ev)
		case "response.completed", "response.incomplete":
			if ev.Response == nil {
				return fmt.Errorf("%s event without a response", ev.Type)
			}
			completed = ev.Response
			if ev.Type == "response.incomplete" && completed.Status == "" {
				completed.Status = "incomplete"
			}
			return errStopSSE
		case "response.failed", "error":
			msg := ev.Message
			switch {
			case ev.Error != nil && ev.Error.Message != "":
				msg = ev.Error.Message
			case ev.Response != nil && ev.Response.Error != nil && ev.Response.Error.Message != "":
				msg = ev.Response.Error.Message
			}
			if msg == "" {
				msg = "the backend reported a failure without a message"
			}
			return &APIError{Provider: p.name, Message: ep.redact(msg)}
		}
		return nil
	})
	if err != nil && err != errStopSSE {
		return Response{}, streamErr(p.name, err)
	}
	if completed == nil {
		return Response{}, fmt.Errorf("%s: stream ended before response.completed: %w", p.name, io.ErrUnexpectedEOF)
	}
	if completed.Model != "" {
		out.Model = completed.Model
	}
	if len(items) == 0 {
		items = completed.Output
	}
	if u := completed.Usage; u != nil {
		out.Usage = Usage{InputTokens: u.InputTokens, OutputTokens: u.OutputTokens}
		if u.InputTokensDetails != nil {
			out.Usage.CachedInputTokens = u.InputTokensDetails.CachedTokens
		}
	}
	var text []string
	seen := map[string]bool{}
	for _, raw := range items {
		var it cxItem
		if err := json.Unmarshal(raw, &it); err != nil {
			return Response{}, fmt.Errorf("%s: decode output item: %w", p.name, err)
		}
		switch it.Type {
		case "message":
			for _, part := range it.Content {
				if part.Type == "output_text" {
					text = append(text, part.Text)
				}
			}
		case "function_call":
			id := it.CallID
			if id == "" {
				id = it.ID
			}
			id = callID(id, len(out.Message.ToolCalls))
			seen[id] = true
			out.Message.ToolCalls = append(out.Message.ToolCalls, ToolCall{ID: id, Name: it.Name, Arguments: toolArguments(it.Arguments)})
		case "reasoning":
			if it.EncryptedContent != "" {
				out.Message.Native = append(out.Message.Native, stripItemID(raw))
			}
		}
	}
	for _, ev := range argsDone {
		id := ev.CallID
		if id == "" {
			id = ev.ItemID
		}
		if id == "" || ev.Name == "" || seen[id] {
			continue
		}
		seen[id] = true
		out.Message.ToolCalls = append(out.Message.ToolCalls, ToolCall{ID: id, Name: ev.Name, Arguments: toolArguments(ev.Args)})
	}
	if len(text) > 0 {
		out.Message.Content = strings.Join(text, "")
	} else {
		out.Message.Content = deltas.String()
	}
	switch {
	case completed.Status == "incomplete":
		reason := "incomplete"
		if completed.IncompleteDetails != nil && completed.IncompleteDetails.Reason != "" {
			reason = completed.IncompleteDetails.Reason
		}
		if reason == "max_output_tokens" {
			reason = "length"
		}
		out.FinishReason = reason
	case len(out.Message.ToolCalls) > 0:
		out.FinishReason = "tool_calls"
	default:
		out.FinishReason = "stop"
	}
	for i := range out.Message.ToolCalls {
		tc := out.Message.ToolCalls[i]
		emit(onEvent, Event{Kind: EventToolCall, ToolCall: &tc})
	}
	return out, nil
}

func stripItemID(raw json.RawMessage) json.RawMessage {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return raw
	}
	delete(fields, "id")
	delete(fields, "status")
	out, err := json.Marshal(fields)
	if err != nil {
		return raw
	}
	return out
}
