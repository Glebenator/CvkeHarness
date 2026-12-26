package cmd

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/provider"
)

// Exercise the real provider factory and streamed tool request without a
// listener, an installed model or an API key.
func TestOllamaLocalToolStream(t *testing.T) {
	old := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = old })
	tr := old.(*http.Transport).Clone()
	tr.Proxy = nil
	tr.DisableKeepAlives = true
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != "localhost:11434" {
			return nil, &net.AddrError{Err: "unexpected model endpoint", Addr: addr}
		}
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			req, err := http.ReadRequest(bufio.NewReader(server))
			if err != nil {
				return
			}
			defer req.Body.Close()
			body, _ := io.ReadAll(req.Body)
			w := httptest.NewRecorder()
			if req.Method != http.MethodPost || req.URL.Path != "/v1/chat/completions" || req.Header.Get("Authorization") != "" || !strings.Contains(string(body), `"model":"lab:latest"`) {
				http.Error(w, "bad request", http.StatusBadRequest)
			} else {
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = io.WriteString(w, sseToolCall("call1", "host_info", "{}"))
			}
			_ = w.Result().Write(server)
		}()
		return client, nil
	}
	http.DefaultTransport = tr
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	p, err := providerFactory(nil)(ctx, "local", config.Connection{Provider: "ollama"})
	if err != nil {
		t.Fatal(err)
	}
	got, err := p.Chat(ctx, provider.Request{Model: "lab:latest", Messages: []provider.Message{{Role: provider.RoleUser, Content: "Check this host"}}}, func(provider.Event) {})
	if err != nil || len(got.Message.ToolCalls) != 1 || got.Message.ToolCalls[0].Name != "host_info" {
		t.Fatalf("Ollama stream: %+v, %v", got, err)
	}
}
