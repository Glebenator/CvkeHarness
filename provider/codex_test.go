// Tests the Codex backend client and Codex CLI login parsing against a local stand-in server.

package provider

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glebenator/cvkeharness/internal/secrets"
)

const codexSig = "CVKE-FAKE-CODEX-SIGNATURE-q8Zr2"

func fakeJWT(claims map[string]any) string {
	head := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
	body, _ := json.Marshal(claims)
	return head + "." + base64.RawURLEncoding.EncodeToString(body) + "." + codexSig
}

func codexToken(exp time.Time) string {
	return fakeJWT(map[string]any{"exp": exp.Unix(), "sub": "fixture-user-cvke"})
}

func codexAuthJSON(token string) string {
	return `{"auth_mode":"chatgpt","OPENAI_API_KEY":null,"tokens":{"access_token":"` + token + `","refresh_token":"rt-CVKE-FAKE-REFRESH-91xk","account_id":"acct-fixture-1"}}`
}

func newTestCodex(t *testing.T, url string, token string) *Codex {
	t.Helper()
	p := NewCodex(CodexConfig{Client: noRetry(), LoadAuth: func() (CodexAuth, error) {
		return ParseCodexAuth("/home/op/.codex/auth.json", []byte(codexAuthJSON(token)))
	}})
	p.baseURL = url
	return p
}

func sse(events ...string) string {
	var b strings.Builder
	for _, e := range events {
		var probe struct {
			Type string `json:"type"`
		}
		_ = json.Unmarshal([]byte(e), &probe)
		fmt.Fprintf(&b, "event: %s\ndata: %s\n\n", probe.Type, e)
	}
	return b.String()
}

func TestCodexStreamsTextAndUsage(t *testing.T) {
	token := codexToken(time.Now().Add(time.Hour))
	stream := sse(
		`{"type":"response.created","response":{"model":"gpt-fixture"}}`,
		`{"type":"response.reasoning_summary_text.delta","delta":"thinking"}`,
		`{"type":"response.output_text.delta","delta":"Disk is "}`,
		`{"type":"response.output_text.delta","delta":"fine."}`,
		`{"type":"response.output_item.done","item":{"type":"message","id":"msg_1","role":"assistant","content":[{"type":"output_text","text":"Disk is fine."}]}}`,
		`{"type":"response.completed","response":{"model":"gpt-fixture-2","status":"completed","usage":{"input_tokens":120,"output_tokens":30,"input_tokens_details":{"cached_tokens":64}}}}`,
	)
	srv, rc := newServer(t, serveString(200, stream))
	evs, on := collect()
	req := Request{Model: "gpt-fixture", MaxTokens: 512, Messages: []Message{
		{Role: RoleSystem, Content: "be careful"},
		{Role: RoleUser, Content: "check the disk"},
	}}
	temp := 0.2
	req.Temperature = &temp
	resp, err := newTestCodex(t, srv.URL, token).Chat(context.Background(), req, on)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Message.Content != "Disk is fine." || resp.FinishReason != "stop" || resp.Model != "gpt-fixture-2" {
		t.Fatalf("resp = %+v", resp)
	}
	if want := (Usage{InputTokens: 120, OutputTokens: 30, CachedInputTokens: 64}); resp.Usage != want {
		t.Fatalf("usage = %+v", resp.Usage)
	}
	var kinds []EventKind
	for _, e := range *evs {
		kinds = append(kinds, e.Kind)
	}
	if want := []EventKind{EventReasoning, EventText, EventText}; !reflect.DeepEqual(kinds, want) {
		t.Fatalf("events = %v", kinds)
	}
	hdr, body := rc.last()
	for k, want := range map[string]string{
		"Authorization":      "Bearer " + token,
		"Chatgpt-Account-Id": "acct-fixture-1",
		"Originator":         "codex_cli_rs",
		"Accept":             "text/event-stream",
	} {
		if got := hdr.Get(k); got != want {
			t.Fatalf("header %s = %q, want %q", k, got, want)
		}
	}
	if !strings.HasPrefix(hdr.Get("User-Agent"), "codex_cli_rs/") {
		t.Fatalf("User-Agent = %q", hdr.Get("User-Agent"))
	}
	if body["store"] != false || body["stream"] != true || body["instructions"] != "be careful" || body["model"] != "gpt-fixture" {
		t.Fatalf("body = %v", body)
	}
	for _, field := range []string{"max_output_tokens", "max_tokens", "temperature"} {
		if _, ok := body[field]; ok {
			t.Fatalf("%s must be omitted because the Codex backend rejects it: %v", field, body)
		}
	}
	if inc := body["include"].([]any); len(inc) != 1 || inc[0] != "reasoning.encrypted_content" {
		t.Fatalf("include = %v", inc)
	}
	input := body["input"].([]any)
	if len(input) != 1 || input[0].(map[string]any)["role"] != "user" || input[0].(map[string]any)["content"] != "check the disk" {
		t.Fatalf("input = %s", mustJSON(input))
	}
}

func TestCodexToolCallRoundTrip(t *testing.T) {
	token := codexToken(time.Now().Add(time.Hour))
	first := sse(
		`{"type":"response.output_item.done","item":{"type":"reasoning","id":"rs_1","summary":[],"encrypted_content":"ENC-BLOB"}}`,
		`{"type":"response.output_item.done","item":{"type":"reasoning","id":"rs_2","summary":[]}}`,
		`{"type":"response.output_item.done","item":{"type":"message","id":"msg_1","role":"assistant","content":[{"type":"output_text","text":"Checking."}]}}`,
		`{"type":"response.output_item.done","item":{"type":"function_call","id":"fc_1","call_id":"call_df","name":"shell","arguments":"{\"command\":\"df -h\"}","status":"completed"}}`,
		`{"type":"response.function_call_arguments.done","item_id":"fc_2","call_id":"call_up","name":"shell","arguments":"{\"command\":\"uptime\"}"}`,
		`{"type":"response.completed","response":{"status":"completed","usage":{"input_tokens":10,"output_tokens":5}}}`,
	)
	srv, rc := newServer(t, serveString(200, first))
	p := newTestCodex(t, srv.URL, token)
	evs, on := collect()
	req := Request{Model: "m", Messages: []Message{{Role: RoleSystem, Content: "sys"}, {Role: RoleUser, Content: "check"}},
		Tools: []ToolSpec{{Name: "shell", Description: "run", Parameters: json.RawMessage(`{"type":"object"}`)}}}
	resp, err := p.Chat(context.Background(), req, on)
	if err != nil {
		t.Fatal(err)
	}
	wantCalls := []ToolCall{
		{ID: "call_df", Name: "shell", Arguments: json.RawMessage(`{"command":"df -h"}`)},
		{ID: "call_up", Name: "shell", Arguments: json.RawMessage(`{"command":"uptime"}`)},
	}
	if !reflect.DeepEqual(resp.Message.ToolCalls, wantCalls) || resp.FinishReason != "tool_calls" || resp.Message.Content != "Checking." {
		t.Fatalf("resp = %s", mustJSON(resp))
	}
	if len(resp.Message.Native) != 1 || strings.Contains(string(resp.Message.Native[0]), "rs_1") || !strings.Contains(string(resp.Message.Native[0]), "ENC-BLOB") {
		t.Fatalf("native = %s", resp.Message.Native)
	}
	if n := len(*evs); n != 2 || (*evs)[1].ToolCall.ID != "call_up" {
		t.Fatalf("events = %+v", *evs)
	}
	_, body := rc.last()
	tools := body["tools"].([]any)
	if tool := tools[0].(map[string]any); tool["type"] != "function" || tool["name"] != "shell" || tool["parameters"] == nil {
		t.Fatalf("tools = %v", tools)
	}

	req.Messages = append(req.Messages, resp.Message,
		Message{Role: RoleTool, ToolCallID: "call_df", Content: "/ 40%"},
		Message{Role: RoleTool, ToolCallID: "call_up", Content: "up 3 days"})
	if _, err := p.Chat(context.Background(), req, nil); err != nil {
		t.Fatal(err)
	}
	_, body = rc.last()
	var types []string
	for _, raw := range body["input"].([]any) {
		types = append(types, raw.(map[string]any)["type"].(string))
	}
	if want := []string{"message", "reasoning", "message", "function_call", "function_call", "function_call_output", "function_call_output"}; !reflect.DeepEqual(types, want) {
		t.Fatalf("input types = %v", types)
	}
	input := body["input"].([]any)
	if r := input[1].(map[string]any); r["id"] != nil || r["encrypted_content"] != "ENC-BLOB" {
		t.Fatalf("reasoning replay = %v", r)
	}
	if fc := input[3].(map[string]any); fc["call_id"] != "call_df" || fc["arguments"] != `{"command":"df -h"}` {
		t.Fatalf("function_call = %v", fc)
	}
	if out := input[6].(map[string]any); out["call_id"] != "call_up" || out["output"] != "up 3 days" {
		t.Fatalf("function_call_output = %v", out)
	}
}

func TestCodexStopReasonsAndMissingUsage(t *testing.T) {
	cases := map[string]struct {
		stream string
		want   string
	}{
		"completed": {sse(`{"type":"response.output_text.delta","delta":"hi"}`, `{"type":"response.completed","response":{"status":"completed"}}`), "stop"},
		"cut off":   {sse(`{"type":"response.output_text.delta","delta":"hi"}`, `{"type":"response.incomplete","response":{"status":"incomplete","incomplete_details":{"reason":"max_output_tokens"}}}`), "length"},
		"filtered":  {sse(`{"type":"response.incomplete","response":{"status":"incomplete","incomplete_details":{"reason":"content_filter"}}}`), "content_filter"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			srv, _ := newServer(t, serveString(200, tc.stream))
			resp, err := newTestCodex(t, srv.URL, codexToken(time.Now().Add(time.Hour))).Chat(context.Background(), Request{Model: "m"}, nil)
			if err != nil {
				t.Fatal(err)
			}
			if resp.FinishReason != tc.want || resp.Usage != (Usage{}) {
				t.Fatalf("resp = %+v", resp)
			}
		})
	}
}

func TestCodexStreamFailures(t *testing.T) {
	cases := map[string]string{
		"malformed json":  "data: {not json\n\n",
		"truncated":       sse(`{"type":"response.output_text.delta","delta":"hi"}`),
		"failed":          sse(`{"type":"response.failed","response":{"status":"failed","error":{"message":"model overloaded"}}}`),
		"error event":     sse(`{"type":"error","message":"rate limited"}`),
		"bad output item": sse(`{"type":"response.output_item.done","item":"oops"}`, `{"type":"response.completed","response":{}}`),
	}
	for name, stream := range cases {
		t.Run(name, func(t *testing.T) {
			srv, _ := newServer(t, serveString(200, stream))
			_, err := newTestCodex(t, srv.URL, codexToken(time.Now().Add(time.Hour))).Chat(context.Background(), Request{Model: "m"}, func(Event) {})
			if err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestCodexUnauthorizedAsksForLogin(t *testing.T) {
	token := codexToken(time.Now().Add(time.Hour))
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"detail":"token `+token+` is invalid"}`)
	}))
	t.Cleanup(srv.Close)
	_, err := newTestCodex(t, srv.URL, token).Chat(context.Background(), Request{Model: "m"}, nil)
	var loginErr *CodexLoginError
	if !errors.As(err, &loginErr) || !errors.Is(err, ErrCodexLogin) || !strings.Contains(err.Error(), "`codex login`") || !strings.Contains(err.Error(), "`codex` once") {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(err.Error(), codexSig) {
		t.Fatalf("error leaks the token: %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("401 was retried %d times", hits.Load())
	}
}

func TestCodexNeverReplaysProcessedPost(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusBadGateway)
		_, _ = io.WriteString(w, `{"detail":"upstream"}`)
	}))
	t.Cleanup(srv.Close)
	p := NewCodex(CodexConfig{LoadAuth: func() (CodexAuth, error) {
		return ParseCodexAuth("/x/.codex/auth.json", []byte(codexAuthJSON(codexToken(time.Now().Add(time.Hour)))))
	}})
	p.baseURL = srv.URL
	_, err := p.Chat(context.Background(), Request{Model: "m"}, nil)
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusBadGateway || apiErr.Message != "upstream" {
		t.Fatalf("err = %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("POST sent %d times; a 5xx may have been processed and must not be replayed", hits.Load())
	}
}

func TestCodexRefusesRedirect(t *testing.T) {
	var leaked atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { leaked.Add(1) }))
	t.Cleanup(other.Close)
	srv, _ := newServer(t, func(w http.ResponseWriter) {
		w.Header().Set("Location", other.URL+"/responses")
		w.WriteHeader(http.StatusTemporaryRedirect)
	})
	_, err := newTestCodex(t, srv.URL, codexToken(time.Now().Add(time.Hour))).Chat(context.Background(), Request{Model: "m"}, nil)
	if err == nil || strings.Contains(err.Error(), codexSig) || leaked.Load() != 0 {
		t.Fatalf("err = %v, leaked = %d", err, leaked.Load())
	}
}

func TestCodexExpiredTokenSendsNothing(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	t.Cleanup(srv.Close)
	_, err := newTestCodex(t, srv.URL, codexToken(time.Now().Add(-time.Minute))).Chat(context.Background(), Request{Model: "m"}, nil)
	if !errors.Is(err, ErrCodexLogin) || !strings.Contains(err.Error(), "expired") || !strings.Contains(err.Error(), "`codex` once") {
		t.Fatalf("err = %v", err)
	}
	if hits.Load() != 0 {
		t.Fatal("an expired token was sent to the backend")
	}
}

func TestCodexCancelledContext(t *testing.T) {
	release := make(chan struct{})
	srv, _ := newServer(t, func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, sse(`{"type":"response.output_text.delta","delta":"partial"}`))
		w.(http.Flusher).Flush()
		<-release
	})
	t.Cleanup(func() { close(release) })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := newTestCodex(t, srv.URL, codexToken(time.Now().Add(time.Hour))).Chat(ctx, Request{Model: "m"}, func(e Event) {
			if e.Kind == EventText {
				cancel()
			}
		})
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Chat did not return after cancellation")
	}
}

func TestCodexTokenNeverLeaks(t *testing.T) {
	token := codexToken(time.Now().Add(time.Hour))
	echo := sse(
		`{"type":"response.output_text.delta","delta":"your token is `+token+`"}`,
		`{"type":"response.completed","response":{"status":"completed"}}`,
	)
	srv, _ := newServer(t, serveString(200, echo))
	p := newTestCodex(t, srv.URL, token)
	resp, err := p.Chat(context.Background(), Request{Model: "m", Messages: []Message{{Role: RoleUser, Content: "hi"}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	dump, _ := json.Marshal(struct {
		Request  Request  `json:"request"`
		Response Response `json:"response"`
	}{Request{Model: "m"}, resp})
	var masked strings.Builder
	if err := secrets.WriteMasked(&masked, append(dump, '\n')); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(masked.String(), codexSig) || strings.Contains(secrets.Mask(resp.Message.Content), codexSig) {
		t.Fatalf("token survives masking: %s", masked.String())
	}
	for _, rt := range []string{"rt-CVKE-FAKE-REFRESH-91xk"} {
		if strings.Contains(secrets.Mask("x "+rt+" y"), rt) {
			t.Fatalf("refresh token not registered: %q", secrets.Mask(rt))
		}
	}

	failing := []func(w http.ResponseWriter){
		serveString(400, `{"error":{"message":"bad token `+token+`"}}`),
		serveString(200, sse(`{"type":"error","message":"bad token `+token+`"}`)),
		serveString(200, sse(`{"type":"response.failed","response":{"error":{"message":"bad `+token+`"}}}`)),
	}
	for i, h := range failing {
		srv, _ := newServer(t, h)
		_, err := newTestCodex(t, srv.URL, token).Chat(context.Background(), Request{Model: "m"}, nil)
		if err == nil || strings.Contains(err.Error(), codexSig) {
			t.Fatalf("case %d: err = %v", i, err)
		}
	}
}

func TestParseCodexAuth(t *testing.T) {
	exp := time.Now().Add(2 * time.Hour).Truncate(time.Second)
	token := codexToken(exp)
	idObject := `{"chatgpt_account_id":"acct-from-id-object"}`
	idTop := `"` + fakeJWT(map[string]any{"chatgpt_account_id": "acct-from-jwt-top"}) + `"`
	idNested := `"` + fakeJWT(map[string]any{"https://api.openai.com/auth": map[string]any{"chatgpt_account_id": "acct-from-jwt-claim"}}) + `"`
	cases := []struct {
		name, body, account, err string
	}{
		{"account id field", `{"tokens":{"access_token":"` + token + `","account_id":"acct-direct","id_token":` + idObject + `}}`, "acct-direct", ""},
		{"id token object", `{"tokens":{"access_token":"` + token + `","id_token":` + idObject + `}}`, "acct-from-id-object", ""},
		{"id token jwt claim", `{"tokens":{"access_token":"` + token + `","id_token":` + idTop + `}}`, "acct-from-jwt-top", ""},
		{"id token jwt auth claim", `{"OPENAI_API_KEY":null,"tokens":{"access_token":"` + token + `","id_token":` + idNested + `}}`, "acct-from-jwt-claim", ""},
		{"no account", `{"tokens":{"access_token":"` + token + `"}}`, "", ""},
		{"api key mode", `{"auth_mode":"apikey","OPENAI_API_KEY":"sk-CVKE-FAKE-APIKEY-55aa"}`, "", "is API-key mode; run `codex logout` then `codex login` and choose Sign in with ChatGPT"},
		{"api key lowercase", `{"openai_api_key":"sk-CVKE-FAKE-APIKEY-66bb","tokens":{"access_token":"` + token + `"}}`, "", "API-key mode"},
		{"no access token", `{"auth_mode":"chatgpt","tokens":{"refresh_token":"rt-CVKE-ONLY-REFRESH-77"}}`, "", "does not contain a ChatGPT access token; run `codex login`"},
		{"no tokens", `{"auth_mode":"chatgpt"}`, "", "does not contain a ChatGPT access token"},
		{"not json", `{"tokens":`, "", "is not valid JSON"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			auth, err := ParseCodexAuth("/p/.codex/auth.json", []byte(tc.body))
			if tc.err != "" {
				if !errors.Is(err, ErrCodexLogin) || !strings.Contains(err.Error(), tc.err) || strings.Contains(err.Error(), codexSig) || strings.Contains(err.Error(), "CVKE-FAKE-APIKEY") {
					t.Fatalf("err = %v, want %q", err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if auth.AccessToken != token || auth.AccountID != tc.account || !auth.Expires.Equal(exp) {
				t.Fatalf("auth = %+v", auth)
			}
			if auth.ExpiredAt(time.Now()) || !auth.ExpiredAt(exp) {
				t.Fatal("ExpiredAt is wrong")
			}
		})
	}
	if secrets.Mask("k sk-CVKE-FAKE-APIKEY-55aa") == "k sk-CVKE-FAKE-APIKEY-55aa" {
		t.Fatal("API key from an API-key-mode login is not masked")
	}
	opaque, err := ParseCodexAuth("/p", []byte(`{"tokens":{"access_token":"opaque-CVKE-access-token-x1"}}`))
	if err != nil || !opaque.Expires.IsZero() || opaque.ExpiredAt(time.Now()) {
		t.Fatalf("opaque token: %+v, %v", opaque, err)
	}
}
