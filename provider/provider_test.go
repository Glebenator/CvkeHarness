// Tests provider requests and response decoding against local HTTP fixtures.

package provider

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glebenator/cvkeharness/internal/httputil"
)

const testKey = "sk-test-SECRET-0123456789"

func noRetry() *httputil.Client {
	return httputil.New(httputil.Options{Retry: httputil.RetryPolicy{MaxAttempts: 1}})
}

type recorder struct {
	mu      sync.Mutex
	header  http.Header
	body    map[string]any
	handler func(w http.ResponseWriter)
}

func (rc *recorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	rc.mu.Lock()
	rc.header = r.Header.Clone()
	rc.body = nil
	_ = json.Unmarshal(raw, &rc.body)
	rc.mu.Unlock()
	rc.handler(w)
}

func (rc *recorder) last() (http.Header, map[string]any) {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return rc.header, rc.body
}

func serveFile(t *testing.T, path string) func(w http.ResponseWriter) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write(data)
	}
}

func serveString(status int, body string) func(w http.ResponseWriter) {
	return func(w http.ResponseWriter) {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}
}

func newServer(t *testing.T, h func(w http.ResponseWriter)) (*httptest.Server, *recorder) {
	rc := &recorder{handler: h}
	srv := httptest.NewServer(rc)
	t.Cleanup(srv.Close)
	return srv, rc
}

func collect() (*[]Event, func(Event)) {
	var evs []Event
	return &evs, func(e Event) { evs = append(evs, e) }
}

func toolReq() Request {
	return Request{
		Model: "m",
		Messages: []Message{
			{Role: RoleSystem, Content: "be careful"},
			{Role: RoleUser, Content: "check the box"},
			{Role: RoleAssistant, ToolCalls: []ToolCall{
				{ID: "c1", Name: "shell", Arguments: json.RawMessage(`{"command":"df"}`)},
				{ID: "c2", Name: "shell", Arguments: json.RawMessage(`{"command":"uptime"}`)},
			}},
			{Role: RoleTool, ToolCallID: "c1", Content: "/ 40%"},
			{Role: RoleTool, ToolCallID: "c2", Content: "up 3 days"},
		},
		Tools: []ToolSpec{{Name: "shell", Description: "run", Parameters: json.RawMessage(`{"type":"object"}`)}},
	}
}

func TestOpenAIStreamToolCallAssembly(t *testing.T) {
	srv, rc := newServer(t, serveFile(t, "testdata/openai_tool_calls.sse"))
	p := NewOpenAI(OpenAIConfig{BaseURL: srv.URL, APIKey: testKey, Client: noRetry()})
	evs, on := collect()
	resp, err := p.Chat(context.Background(), toolReq(), on)
	if err != nil {
		t.Fatalf("Chat: %v", err)
	}

	wantCalls := []ToolCall{
		{ID: "call_disk", Name: "shell", Arguments: json.RawMessage(`{"command":"df -h"}`)},
		{ID: "call_up", Name: "shell", Arguments: json.RawMessage(`{"command":"uptime"}`)},
	}
	if !reflect.DeepEqual(resp.Message.ToolCalls, wantCalls) {
		t.Fatalf("tool calls = %+v", resp.Message.ToolCalls)
	}
	if resp.Message.Content != "Let me check." || resp.FinishReason != "tool_calls" || resp.Model != "gpt-test-2026" {
		t.Fatalf("resp = %+v", resp)
	}
	if want := (Usage{InputTokens: 120, OutputTokens: 34, CachedInputTokens: 64}); resp.Usage != want {
		t.Fatalf("usage = %+v, want %+v", resp.Usage, want)
	}
	var kinds []EventKind
	for _, e := range *evs {
		kinds = append(kinds, e.Kind)
	}
	wantKinds := []EventKind{EventReasoning, EventText, EventText, EventToolCall, EventToolCall}
	if !reflect.DeepEqual(kinds, wantKinds) {
		t.Fatalf("event kinds = %v, want %v", kinds, wantKinds)
	}
	if (*evs)[4].ToolCall.ID != "call_up" {
		t.Fatalf("last event = %+v", (*evs)[4].ToolCall)
	}

	hdr, body := rc.last()
	if hdr.Get("Authorization") != "Bearer "+testKey {
		t.Fatalf("Authorization header = %q", hdr.Get("Authorization"))
	}
	if body["stream"] != true || body["stream_options"] == nil {
		t.Fatalf("stream flags missing: %v", body)
	}
	msgs := body["messages"].([]any)
	asst := msgs[2].(map[string]any)
	if asst["content"] != nil {
		t.Fatalf("assistant tool-call message content = %v, want null", asst["content"])
	}
	call := asst["tool_calls"].([]any)[0].(map[string]any)["function"].(map[string]any)
	if call["arguments"] != `{"command":"df"}` {
		t.Fatalf("arguments must be sent as a JSON string, got %#v", call["arguments"])
	}
	if tool := msgs[3].(map[string]any); tool["role"] != "tool" || tool["tool_call_id"] != "c1" {
		t.Fatalf("tool message = %v", tool)
	}
}

func TestOpenAIStreamQuirks(t *testing.T) {
	cases := []struct {
		name    string
		stream  string
		want    []ToolCall
		wantErr bool
	}{
		{
			name: "missing ids and index, bad json kept as string",
			stream: "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"function\":{\"name\":\"a\",\"arguments\":\"{\\\"x\\\":\"}}]}}]}\n\n" +
				"data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"function\":{\"arguments\":\"1\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n" +
				"data: [DONE]\n\n",
			want: []ToolCall{{ID: "call_0", Name: "a", Arguments: json.RawMessage(`"{\"x\":1"`)}},
		},
		{
			name: "new id at reused index starts a new call",
			stream: "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"A\",\"function\":{\"name\":\"a\",\"arguments\":\"{}\"}}]}}]}\n\n" +
				"data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"B\",\"function\":{\"name\":\"b\"}}]}}]}\n\n" +
				"data: [DONE]\n\n",
			want: []ToolCall{{ID: "A", Name: "a", Arguments: json.RawMessage(`{}`)}, {ID: "B", Name: "b", Arguments: json.RawMessage(`{}`)}},
		},
		{
			name:    "truncated stream",
			stream:  "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n",
			wantErr: true,
		},
		{
			name:    "error event",
			stream:  "data: {\"error\":{\"message\":\"overloaded\"}}\n\n",
			wantErr: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, _ := newServer(t, serveString(200, tc.stream))
			p := NewOpenAI(OpenAIConfig{BaseURL: srv.URL, Client: noRetry()})
			resp, err := p.Chat(context.Background(), Request{Model: "m"}, func(Event) {})
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected error")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(resp.Message.ToolCalls, tc.want) {
				t.Fatalf("calls = %s", mustJSON(resp.Message.ToolCalls))
			}
		})
	}
}

func TestOpenAINonStreaming(t *testing.T) {
	srv, rc := newServer(t, serveString(200, `{"model":"m1","choices":[{"message":{"role":"assistant","content":"done","tool_calls":[{"id":"x","type":"function","function":{"name":"f","arguments":"{\"a\":1}"}}]},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":3,"completion_tokens":2}}`))
	p := NewOpenAI(OpenAIConfig{BaseURL: srv.URL, Client: noRetry()})
	resp, err := p.Chat(context.Background(), Request{Model: "m", MaxTokens: 10}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Message.Content != "done" || len(resp.Message.ToolCalls) != 1 || string(resp.Message.ToolCalls[0].Arguments) != `{"a":1}` || resp.Usage.InputTokens != 3 {
		t.Fatalf("resp = %+v", resp)
	}
	hdr, body := rc.last()
	if hdr.Get("Authorization") != "" {
		t.Fatal("empty API key must not send Authorization")
	}
	if _, ok := body["stream"]; ok || body["max_tokens"] != float64(10) {
		t.Fatalf("body = %v", body)
	}
}

func TestAnthropicStreamToolCallAssembly(t *testing.T) {
	srv, rc := newServer(t, serveFile(t, "testdata/anthropic_tool_calls.sse"))
	p := NewAnthropic(AnthropicConfig{BaseURL: srv.URL, APIKey: testKey, Client: noRetry()})
	evs, on := collect()
	resp, err := p.Chat(context.Background(), toolReq(), on)
	if err != nil {
		t.Fatalf("Chat: %v", err)
	}
	wantCalls := []ToolCall{
		{ID: "toolu_disk", Name: "shell", Arguments: json.RawMessage(`{"command": "df -h"}`)},
		{ID: "toolu_noargs", Name: "system_info", Arguments: json.RawMessage(`{}`)},
	}
	if !reflect.DeepEqual(resp.Message.ToolCalls, wantCalls) {
		t.Fatalf("tool calls = %s", mustJSON(resp.Message.ToolCalls))
	}
	if resp.Message.Content != "Checking the disk." || resp.FinishReason != "tool_calls" || resp.Model != "claude-test-5" {
		t.Fatalf("resp = %+v", resp)
	}
	if want := (Usage{InputTokens: 260, OutputTokens: 42, CachedInputTokens: 200}); resp.Usage != want {
		t.Fatalf("usage = %+v, want %+v", resp.Usage, want)
	}
	var kinds []EventKind
	for _, e := range *evs {
		kinds = append(kinds, e.Kind)
	}
	if want := []EventKind{EventText, EventText, EventToolCall, EventToolCall}; !reflect.DeepEqual(kinds, want) {
		t.Fatalf("event kinds = %v", kinds)
	}

	hdr, body := rc.last()
	if hdr.Get("x-api-key") != testKey || hdr.Get("anthropic-version") == "" || hdr.Get("Authorization") != "" {
		t.Fatalf("headers = %v", hdr)
	}
	if body["system"] != "be careful" || body["max_tokens"] != float64(defaultAnthropicMaxTokens) {
		t.Fatalf("body = %v", body)
	}
	msgs := body["messages"].([]any)
	if len(msgs) != 3 {
		t.Fatalf("want user/assistant/user, got %s", mustJSON(msgs))
	}
	results := msgs[2].(map[string]any)["content"].([]any)
	if len(results) != 2 || results[1].(map[string]any)["tool_use_id"] != "c2" {
		t.Fatalf("tool results must merge into one user turn: %s", mustJSON(msgs[2]))
	}
	use := msgs[1].(map[string]any)["content"].([]any)[0].(map[string]any)
	if use["type"] != "tool_use" || use["input"].(map[string]any)["command"] != "df" {
		t.Fatalf("tool_use block = %v", use)
	}
}

func TestAnthropicStreamErrors(t *testing.T) {
	cases := map[string]string{
		"error event": "event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"Overloaded\"}}\n\n",
		"truncated":   "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"m\"}}\n\n",
	}
	for name, stream := range cases {
		t.Run(name, func(t *testing.T) {
			srv, _ := newServer(t, serveString(200, stream))
			_, err := NewAnthropic(AnthropicConfig{BaseURL: srv.URL, Client: noRetry()}).Chat(context.Background(), Request{Model: "m"}, func(Event) {})
			if err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestAnthropicNonStreaming(t *testing.T) {
	srv, _ := newServer(t, serveString(200, `{"model":"c","content":[{"type":"text","text":"hi"},{"type":"tool_use","id":"t1","name":"f","input":{"a":1}}],"stop_reason":"end_turn","usage":{"input_tokens":5,"output_tokens":7}}`))
	resp, err := NewAnthropic(AnthropicConfig{BaseURL: srv.URL, Client: noRetry()}).Chat(context.Background(), Request{Model: "c"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Message.Content != "hi" || resp.FinishReason != "stop" || string(resp.Message.ToolCalls[0].Arguments) != `{"a":1}` || resp.Usage.OutputTokens != 7 {
		t.Fatalf("resp = %+v", resp)
	}
}

func TestAPIErrorRedactsKey(t *testing.T) {
	body := `{"error":{"type":"authentication_error","message":"invalid x-api-key ` + testKey + `"}}`
	for name, p := range map[string]func(url string) Provider{
		"openai": func(u string) Provider {
			return NewOpenAI(OpenAIConfig{BaseURL: u, APIKey: testKey, Client: noRetry()})
		},
		"anthropic": func(u string) Provider {
			return NewAnthropic(AnthropicConfig{BaseURL: u, APIKey: testKey, Client: noRetry()})
		},
	} {
		t.Run(name, func(t *testing.T) {
			srv, _ := newServer(t, serveString(401, body))
			_, err := p(srv.URL).Chat(context.Background(), Request{Model: "m"}, nil)
			var apiErr *APIError
			if !errors.As(err, &apiErr) || apiErr.Status != 401 {
				t.Fatalf("err = %v, want *APIError 401", err)
			}
			if strings.Contains(err.Error(), testKey) || !strings.Contains(err.Error(), "invalid x-api-key") {
				t.Fatalf("error leaks key or lost message: %v", err)
			}
		})
	}
}

func oversized(prefix, line string) func(w http.ResponseWriter) {
	return func(w http.ResponseWriter) {
		_, _ = io.WriteString(w, prefix)
		writePadding(w, line)
	}
}

func writePadding(w io.Writer, line string) {
	chunk := strings.Repeat(line, 4096)
	for written := 0; written <= httputil.MaxProviderResponseBytes+len(chunk); written += len(chunk) {
		if _, err := io.WriteString(w, chunk); err != nil {
			return
		}
	}
}

func gzipOversized(status int, prefix, line string) func(w http.ResponseWriter) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = io.WriteString(zw, prefix)
	writePadding(zw, line)
	_ = zw.Close()
	return func(w http.ResponseWriter) {
		w.Header().Set("Content-Encoding", "gzip")
		w.WriteHeader(status)
		_, _ = w.Write(buf.Bytes())
	}
}

func openaiP(u string) Provider { return NewOpenAI(OpenAIConfig{BaseURL: u, Client: noRetry()}) }
func anthropicP(u string) Provider {
	return NewAnthropic(AnthropicConfig{BaseURL: u, Client: noRetry()})
}

func TestProviderResponseCap(t *testing.T) {
	openaiLine := "data: {\"choices\":[{\"delta\":{\"content\":\"xxxxxxxxxxxxxxxx\"}}]}\n\n"
	anthropicLine := "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"xxxxxxxx\"}}\n\n"
	openaiJSON := `{"choices":[{"message":{"content":"ok"},"finish_reason":"stop"}]}`
	anthropicJSON := `{"content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn"}`
	cases := []struct {
		name   string
		handle func(w http.ResponseWriter)
		mk     func(string) Provider
		stream bool
	}{
		{"openai stream", oversized("", openaiLine), openaiP, true},
		{"openai json", oversized(`{"choices":[{"message":{"content":"`, "aaaaaaaaaaaaaaaa"), openaiP, false},
		{"anthropic stream", oversized("", anthropicLine), anthropicP, true},
		{"anthropic json", oversized(`{"content":[{"type":"text","text":"`, "aaaaaaaaaaaaaaaa"), anthropicP, false},
		{"openai valid json then padding", oversized(openaiJSON, "                "), openaiP, false},
		{"anthropic valid json then padding", oversized(anthropicJSON, "                "), anthropicP, false},
		{"openai gzip valid json then padding", gzipOversized(200, openaiJSON, "                "), openaiP, false},
		{"anthropic gzip valid json then padding", gzipOversized(200, anthropicJSON, "                "), anthropicP, false},
		{"openai gzip stream", gzipOversized(200, "", openaiLine), openaiP, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, _ := newServer(t, tc.handle)
			var on func(Event)
			if tc.stream {
				on = func(Event) {}
			}
			_, err := tc.mk(srv.URL).Chat(context.Background(), Request{Model: "m"}, on)
			if !errors.Is(err, httputil.ErrResponseTooLarge) {
				t.Fatalf("err = %v, want ErrResponseTooLarge", err)
			}
		})
	}
}

func TestProviderErrorBodyCap(t *testing.T) {
	for name, h := range map[string]func(w http.ResponseWriter){
		"plain": func(w http.ResponseWriter) { w.WriteHeader(500); oversized("", "e")(w) },
		"gzip":  gzipOversized(500, `{"error":{"message":"boom"}}`, " "),
	} {
		for pname, mk := range map[string]func(string) Provider{"openai": openaiP, "anthropic": anthropicP} {
			t.Run(name+"/"+pname, func(t *testing.T) {
				srv, _ := newServer(t, h)
				_, err := mk(srv.URL).Chat(context.Background(), Request{Model: "m"}, nil)
				var apiErr *APIError
				if !errors.As(err, &apiErr) || apiErr.Status != 500 || len(apiErr.Message) > maxErrorMessage+8 {
					t.Fatalf("err = %v, want bounded *APIError 500", err)
				}
				if !errors.Is(err, httputil.ErrResponseTooLarge) {
					t.Fatalf("err = %v, must keep ErrResponseTooLarge", err)
				}
			})
		}
	}
}

type countingTransport struct{ n atomic.Int64 }

func (c *countingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := http.DefaultTransport.RoundTrip(r)
	if err == nil {
		resp.Body = &countingBody{ReadCloser: resp.Body, n: &c.n}
	}
	return resp, err
}

type countingBody struct {
	io.ReadCloser
	n *atomic.Int64
}

func (b *countingBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.n.Add(int64(n))
	return n, err
}

func TestStreamStopsReadingAtTerminator(t *testing.T) {
	cases := map[string]struct {
		stream string
		mk     func(string, *httputil.Client) Provider
	}{
		"openai": {"data: {\"choices\":[{\"delta\":{\"content\":\"hi\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
			func(u string, c *httputil.Client) Provider { return NewOpenAI(OpenAIConfig{BaseURL: u, Client: c}) }},
		"anthropic": {"data: {\"type\":\"message_start\",\"message\":{\"model\":\"m\"}}\n\ndata: {\"type\":\"message_stop\"}\n\n",
			func(u string, c *httputil.Client) Provider {
				return NewAnthropic(AnthropicConfig{BaseURL: u, Client: c})
			}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			srv, _ := newServer(t, func(w http.ResponseWriter) {
				_, _ = io.WriteString(w, tc.stream)
				w.(http.Flusher).Flush()
				writePadding(w, ": padding after the terminator\n")
			})
			ct := &countingTransport{}
			client := httputil.New(httputil.Options{Retry: httputil.RetryPolicy{MaxAttempts: 1}, Transport: ct})
			if _, err := tc.mk(srv.URL, client).Chat(context.Background(), Request{Model: "m"}, func(Event) {}); err != nil {
				t.Fatalf("Chat: %v", err)
			}
			if n := ct.n.Load(); n > 1<<20 {
				t.Fatalf("read %d bytes; the stream must stop at its terminator instead of draining", n)
			}
		})
	}
}

func TestReadSSE(t *testing.T) {
	cases := map[string]struct {
		in   string
		want []string
	}{
		"crlf and comments":  {": comment\r\nevent: a\r\ndata: one\r\ndata:two\r\n\r\n", []string{"a|one\ntwo"}},
		"lf":                 {"data: one\n\ndata: two\n\n", []string{"|one", "|two"}},
		"cr only":            {"data: one\r\rdata: two\r\r", []string{"|one", "|two"}},
		"mixed":              {"data: a\r\n\rdata: b\n\r\n", []string{"|a", "|b"}},
		"unterminated tail":  {"data: one\n\ndata: [DONE]", []string{"|one"}},
		"tail without blank": {"data: one\n\ndata: [DONE]\n", []string{"|one"}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			var got []string
			err := readSSE(strings.NewReader(tc.in), func(ev, data string) error {
				got = append(got, ev+"|"+data)
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestOpenAIRequiresDone(t *testing.T) {
	finishOnly := "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"},\"finish_reason\":\"stop\"}]}\n\n"
	srv, _ := newServer(t, serveString(200, finishOnly))
	_, err := NewOpenAI(OpenAIConfig{BaseURL: srv.URL, Client: noRetry()}).Chat(context.Background(), Request{Model: "m"}, func(Event) {})
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("err = %v; EOF after finish_reason without [DONE] must fail by default", err)
	}
	resp, err := NewOpenAI(OpenAIConfig{BaseURL: srv.URL, Client: noRetry(), AllowMissingDone: true}).Chat(context.Background(), Request{Model: "m"}, func(Event) {})
	if err != nil || resp.Message.Content != "hi" || resp.FinishReason != "stop" {
		t.Fatalf("compat mode: resp = %+v, err = %v", resp, err)
	}
	srv2, _ := newServer(t, serveString(200, finishOnly+"data: [DONE]"))
	if _, err := NewOpenAI(OpenAIConfig{BaseURL: srv2.URL, Client: noRetry()}).Chat(context.Background(), Request{Model: "m"}, func(Event) {}); err == nil {
		t.Fatal("unterminated [DONE] at EOF must not complete the stream")
	}
}

func TestProviderRefusesCrossOriginRedirect(t *testing.T) {
	var leaked atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leaked.Add(1)
	}))
	t.Cleanup(other.Close)
	srv, _ := newServer(t, func(w http.ResponseWriter) {
		w.Header().Set("Location", other.URL+"/v1/messages")
		w.WriteHeader(http.StatusTemporaryRedirect)
	})
	for name, p := range map[string]Provider{
		"openai":    NewOpenAI(OpenAIConfig{BaseURL: srv.URL, APIKey: testKey}),
		"anthropic": NewAnthropic(AnthropicConfig{BaseURL: srv.URL, APIKey: testKey}),
	} {
		_, err := p.Chat(context.Background(), Request{Model: "m"}, nil)
		if !errors.Is(err, httputil.ErrRedirectRefused) || strings.Contains(err.Error(), testKey) {
			t.Errorf("%s: err = %v, want ErrRedirectRefused", name, err)
		}
	}
	if leaked.Load() != 0 {
		t.Fatalf("redirect target received %d request(s)", leaked.Load())
	}
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestOpenAIReasoningNotDuplicated(t *testing.T) {
	stream := "data: {\"choices\":[{\"delta\":{\"reasoning\":\"think\",\"reasoning_content\":\"think\"}}]}\n\ndata: [DONE]\n\n"
	srv, _ := newServer(t, serveString(200, stream))
	evs, on := collect()
	if _, err := NewOpenAI(OpenAIConfig{BaseURL: srv.URL, Client: noRetry()}).Chat(context.Background(), Request{Model: "m"}, on); err != nil {
		t.Fatal(err)
	}
	if len(*evs) != 1 || (*evs)[0].Text != "think" {
		t.Fatalf("events = %+v", *evs)
	}
}

func verdictReq(model string) Request {
	return Request{
		Model:       model,
		Messages:    []Message{{Role: RoleSystem, Content: "policy"}, {Role: RoleUser, Content: "pending call"}},
		Tools:       []ToolSpec{{Name: "verdict", Parameters: json.RawMessage(`{"type":"object"}`)}},
		RequireTool: "verdict",
		Effort:      "low",
	}
}

func sentBody(t *testing.T, newProvider func(url string) Provider, req Request) map[string]any {
	t.Helper()
	srv, rc := newServer(t, serveString(400, `{"error":{"message":"recorded"}}`))
	_, _ = newProvider(srv.URL).Chat(context.Background(), req, nil)
	_, body := rc.last()
	if body == nil {
		t.Fatal("no request was sent")
	}
	return body
}

func codexP(t *testing.T) func(string) Provider {
	return func(u string) Provider { return newTestCodex(t, u, codexToken(time.Now().Add(time.Hour))) }
}

func TestRequiredToolAndEffortBodies(t *testing.T) {
	cases := map[string]struct {
		provider func(string) Provider
		model    string
		want     map[string]any
	}{
		"chat completions": {openaiP, "m", map[string]any{"tool_choice": "required", "reasoning_effort": "low"}},
		"codex": {codexP(t), "m", map[string]any{
			"tool_choice": map[string]any{"type": "function", "name": "verdict"}, "reasoning": map[string]any{"effort": "low"},
		}},
		"anthropic": {anthropicP, "claude-opus-5", map[string]any{
			"tool_choice": map[string]any{"type": "tool", "name": "verdict"}, "output_config": map[string]any{"effort": "low"},
		}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			req := verdictReq(tc.model)
			body := sentBody(t, tc.provider, req)
			for field, want := range tc.want {
				if !reflect.DeepEqual(body[field], want) {
					t.Errorf("%s = %#v, want %#v", field, body[field], want)
				}
				delete(body, field)
			}
			req.RequireTool, req.Effort = "", ""
			if plain := sentBody(t, tc.provider, req); !reflect.DeepEqual(body, plain) {
				t.Errorf("empty fields changed the body:\n with: %v\n plain: %v", body, plain)
			}
		})
	}
}

func TestAnthropicSendsOnlyWhatTheModelAccepts(t *testing.T) {
	cases := []struct {
		model          string
		forced, effort bool
	}{
		{"claude-haiku-4-5", true, false},
		{"claude-haiku-4-5-20251001", true, false},
		{"claude-sonnet-4-20250514", true, false},
		{"claude-opus-4-5-20251101", true, true},
		{"claude-sonnet-5", true, true},
		{"claude-haiku-5-5", true, true},
		{"claude-opus-5-5", false, true},
		{"claude-opus-5-6", false, true},
		{"claude-sonnet-5-6", false, true},
		{"claude-fable-5-2", false, true},
		{"unlisted-model", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.model, func(t *testing.T) {
			body := sentBody(t, anthropicP, verdictReq(tc.model))
			if _, got := body["tool_choice"]; got != tc.forced {
				t.Errorf("tool_choice sent = %v, want %v", got, tc.forced)
			}
			if _, got := body["output_config"]; got != tc.effort {
				t.Errorf("output_config sent = %v, want %v", got, tc.effort)
			}
			if _, got := body["thinking"]; got {
				t.Error("thinking must not be sent")
			}
			msgs := body["messages"].([]any)
			content := msgs[len(msgs)-1].(map[string]any)["content"].([]any)
			if len(msgs) != 1 || content[0].(map[string]any)["text"] != "pending call" {
				t.Fatalf("messages = %v", msgs)
			}
			asked := len(content) == 2 && strings.Contains(content[1].(map[string]any)["text"].(string), "verdict")
			if asked == tc.forced {
				t.Errorf("asked for the tool in the message = %v, forced = %v", asked, tc.forced)
			}
		})
	}
}

func TestRequiredToolMustBeOffered(t *testing.T) {
	for name, newProvider := range map[string]func(string) Provider{"openai": openaiP, "anthropic": anthropicP, "codex": codexP(t)} {
		t.Run(name, func(t *testing.T) {
			srv, rc := newServer(t, serveString(200, `{}`))
			req := verdictReq("m")
			req.Tools = nil
			_, err := newProvider(srv.URL).Chat(context.Background(), req, nil)
			if err == nil || !strings.Contains(err.Error(), `"verdict"`) {
				t.Fatalf("err = %v", err)
			}
			if hdr, _ := rc.last(); hdr != nil {
				t.Fatal("an invalid request was sent")
			}
		})
	}
}
