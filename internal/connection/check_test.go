// Tests provider key checks, model filtering, redirect blocking, bounds, and secret masking.

package connection

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/glebenator/cvkeharness/internal/httputil"
	"github.com/glebenator/cvkeharness/internal/secrets"
)

func setTestEndpoint(t *testing.T, providerID, endpoint string) {
	t.Helper()
	prev, had := checkEndpoints[providerID]
	checkEndpoints[providerID] = endpoint
	t.Cleanup(func() {
		if had {
			checkEndpoints[providerID] = prev
		} else {
			delete(checkEndpoints, providerID)
		}
	})
}

func mustProvider(t *testing.T, id string) Provider {
	t.Helper()
	p, ok := ProviderByID(id)
	if !ok {
		t.Fatalf("ProviderByID(%q) not found", id)
	}
	return p
}

type ollamaTransport struct{ t *testing.T }

func (r ollamaTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method != http.MethodGet || req.URL.String() != "http://localhost:11434/v1/models" || req.Header.Get("Authorization") != "" {
		r.t.Errorf("unexpected Ollama request to %s or authorization leaked", req.URL)
	}
	return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"data":[{"id":"lab:latest"}]}`))}, nil
}

func TestOllamaModelList(t *testing.T) {
	old := checkClient
	t.Cleanup(func() { checkClient = old })
	checkClient = httputil.New(httputil.Options{Transport: ollamaTransport{t}})
	got := Check(context.Background(), mustProvider(t, "ollama"), "", "unused")
	if got.State != KeyWorks || !slices.Equal(got.Models, []string{"lab:latest"}) {
		t.Fatalf("Ollama models = %+v", got)
	}
}

func TestCheckOpenAIWorks(t *testing.T) {
	const testKey = "sk-test-openai-works-123456"
	var gotPath, gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[{"id":"gpt-4o-mini"},{"id":"text-embedding-3-small"},{"id":"gpt-4o"}]}`))
	}))
	defer srv.Close()
	setTestEndpoint(t, "openai", srv.URL+"/v1")

	res := Check(context.Background(), mustProvider(t, "openai"), "", testKey)
	if res.State != KeyWorks {
		t.Fatalf("State = %v (%q), want KeyWorks", res.State, res.Detail)
	}
	if gotPath != "/v1/models" {
		t.Errorf("request path = %q, want /v1/models", gotPath)
	}
	if gotAuth != "Bearer "+testKey {
		t.Errorf("Authorization = %q, want %q", gotAuth, "Bearer "+testKey)
	}
	wantModels := []string{"gpt-4o", "gpt-4o-mini"}
	if !slices.Equal(res.Models, wantModels) {
		t.Errorf("Models = %v, want %v", res.Models, wantModels)
	}
	filtered := ChatModels("openai", []string{"gpt-4o-mini", "text-embedding-3-small", "gpt-4o"})
	if !slices.Equal(filtered, wantModels) {
		t.Errorf("ChatModels = %v, want %v", filtered, wantModels)
	}
}

func TestCheckAnthropicRejected(t *testing.T) {
	const testKey = "sk-ant-test-rejected-123456"
	var gotPath, gotKey, gotVersion string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotKey = r.Header.Get("x-api-key")
		gotVersion = r.Header.Get("anthropic-version")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"type":"error","error":{"type":"authentication_error","message":"invalid x-api-key"}}`))
	}))
	defer srv.Close()
	setTestEndpoint(t, "anthropic", srv.URL+"/v1")

	res := Check(context.Background(), mustProvider(t, "anthropic"), "", testKey)
	if res.State != Rejected {
		t.Fatalf("State = %v, want Rejected", res.State)
	}
	if res.Detail != "401 invalid x-api-key" {
		t.Errorf("Detail = %q, want %q", res.Detail, "401 invalid x-api-key")
	}
	if gotPath != "/v1/models" {
		t.Errorf("request path = %q, want /v1/models", gotPath)
	}
	if gotKey != testKey {
		t.Errorf("x-api-key = %q, want %q", gotKey, testKey)
	}
	if gotVersion != "2023-06-01" {
		t.Errorf("anthropic-version = %q, want 2023-06-01", gotVersion)
	}
}

func TestCheckOpenRouterUsesKeyEndpoint(t *testing.T) {
	const testKey = "sk-or-v1-test-openrouter-123456"
	var paths []string
	var keyAuth, modelsAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/key":
			keyAuth = r.Header.Get("Authorization")
			_, _ = w.Write([]byte(`{"data":{"label":"test"}}`))
		case "/api/v1/models":
			modelsAuth = r.Header.Get("Authorization")
			_, _ = w.Write([]byte(`{"data":[{"id":"openai/gpt-4o"},{"id":"anthropic/claude-sonnet-4.6"},{"id":"openai/text-embedding-3-small"}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	setTestEndpoint(t, "openrouter", srv.URL+"/api/v1")

	res := Check(context.Background(), mustProvider(t, "openrouter"), "", testKey)
	if res.State != KeyWorks {
		t.Fatalf("State = %v (%q), want KeyWorks", res.State, res.Detail)
	}
	wantPaths := []string{"/api/v1/key", "/api/v1/models"}
	if !slices.Equal(paths, wantPaths) {
		t.Errorf("paths = %v, want %v", paths, wantPaths)
	}
	if keyAuth != "Bearer "+testKey {
		t.Errorf("/api/v1/key Authorization = %q, want %q", keyAuth, "Bearer "+testKey)
	}
	if modelsAuth != "" {
		t.Errorf("/api/v1/models Authorization = %q, want empty", modelsAuth)
	}
	wantModels := []string{"anthropic/claude-sonnet-4.6", "openai/gpt-4o", "openai/text-embedding-3-small"}
	if !slices.Equal(res.Models, wantModels) {
		t.Errorf("Models = %v, want %v", res.Models, wantModels)
	}
}

func TestCheckUnreachable(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	res := Check(context.Background(), mustProvider(t, "openai"), "http://"+addr+"/v1", "sk-test-unreachable-123456")
	if res.State != Unreachable {
		t.Fatalf("State = %v (%q), want Unreachable", res.State, res.Detail)
	}
	if !strings.Contains(res.Detail, addr) {
		t.Errorf("Detail = %q, want host %q", res.Detail, addr)
	}
}

func TestCheckCustomBase404(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	res := Check(context.Background(), mustProvider(t, "openai"), srv.URL+"/v1", "sk-test-custom404-123456")
	if res.State != SavedNotChecked {
		t.Fatalf("State = %v (%q), want SavedNotChecked", res.State, res.Detail)
	}
}

func TestCheckNeverLeaksKey(t *testing.T) {
	const longKey = "custom-long-secret-key-987654321"
	const shortKey = "k9x2"
	if secrets.ValidLiteral(shortKey) {
		t.Fatalf("expected %q to be rejected by secrets.RegisterLiteral", shortKey)
	}

	for _, tc := range []struct {
		name string
		key  string
	}{
		{name: "registered_literal", key: longKey},
		{name: "rejected_short_literal", key: shortKey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnauthorized)
				msg := fmt.Sprintf("invalid api key %s provided", tc.key)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"error": map[string]string{"message": msg},
				})
			}))
			defer srv.Close()

			res := Check(context.Background(), mustProvider(t, "openai"), srv.URL+"/v1", tc.key)
			if res.State != Rejected {
				t.Fatalf("State = %v (%q), want Rejected", res.State, res.Detail)
			}
			if strings.Contains(res.Detail, tc.key) {
				t.Fatalf("Detail leaked key %q: %q", tc.key, res.Detail)
			}
			if !strings.Contains(res.Detail, "REDACTED") {
				t.Errorf("Detail = %q, want REDACTED", res.Detail)
			}
		})
	}
}

func TestCheckLMStudio(t *testing.T) {
	var gotAuth, gotAPIKey, gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		gotAPIKey = r.Header.Get("x-api-key")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[{"id":"qwen2.5-coder"},{"id":"llama-3.2"}]}`))
	}))
	defer srv.Close()

	res := Check(context.Background(), mustProvider(t, "lmstudio"), srv.URL+"/v1", "should-not-be-sent")
	if res.State != KeyWorks {
		t.Fatalf("State = %v (%q), want KeyWorks", res.State, res.Detail)
	}
	if gotPath != "/v1/models" {
		t.Errorf("request path = %q, want /v1/models", gotPath)
	}
	if gotAuth != "" {
		t.Errorf("Authorization = %q, want empty", gotAuth)
	}
	if gotAPIKey != "" {
		t.Errorf("x-api-key = %q, want empty", gotAPIKey)
	}
	wantModels := []string{"llama-3.2", "qwen2.5-coder"}
	if !slices.Equal(res.Models, wantModels) {
		t.Errorf("Models = %v, want %v", res.Models, wantModels)
	}
}

func TestCheckNoRedirectsWithCredentials(t *testing.T) {
	var targetHits atomic.Int32
	var targetSawKey atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		if r.Header.Get("x-api-key") != "" || r.Header.Get("Authorization") != "" {
			targetSawKey.Store(true)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/v1/models", http.StatusFound)
	}))
	defer redirector.Close()

	setTestEndpoint(t, "anthropic", redirector.URL+"/v1")
	res := Check(context.Background(), mustProvider(t, "anthropic"), "", "sk-ant-redirect-secret-123456")
	if res.State != Unreachable {
		t.Fatalf("anthropic redirect State = %v (%q), want Unreachable", res.State, res.Detail)
	}
	wantDetail := redirector.Listener.Addr().String() + " (redirected; check the base URL)"
	if res.Detail != wantDetail {
		t.Errorf("Detail = %q, want %q", res.Detail, wantDetail)
	}
	if hits := targetHits.Load(); hits != 0 {
		t.Fatalf("redirect target received %d requests, want 0", hits)
	}

	resOpenAI := Check(context.Background(), mustProvider(t, "openai"), redirector.URL+"/v1", "sk-openai-redirect-secret-123456")
	if resOpenAI.State != Unreachable {
		t.Fatalf("openai redirect State = %v (%q), want Unreachable", resOpenAI.State, resOpenAI.Detail)
	}
	if hits := targetHits.Load(); hits != 0 {
		t.Fatalf("redirect target received %d requests after openai check, want 0", hits)
	}
	if targetSawKey.Load() {
		t.Fatal("redirect target received a credential header")
	}
}

func TestCheckRedirectStatusWithoutLocation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusMultipleChoices)
	}))
	defer srv.Close()

	res := Check(context.Background(), mustProvider(t, "openai"), srv.URL+"/v1", "sk-test-300-secret-123456")
	if res.State != Unreachable {
		t.Fatalf("State = %v (%q), want Unreachable", res.State, res.Detail)
	}
	want := srv.Listener.Addr().String() + " (redirected; check the base URL)"
	if res.Detail != want {
		t.Errorf("Detail = %q, want %q", res.Detail, want)
	}
}

func TestCheckNoRetries(t *testing.T) {
	for _, tc := range []struct {
		name      string
		status    int
		body      string
		wantState State
	}{
		{
			name:      "429",
			status:    http.StatusTooManyRequests,
			body:      `{"error":{"message":"insufficient_quota"}}`,
			wantState: KeyWorks,
		},
		{
			name:      "503",
			status:    http.StatusServiceUnavailable,
			body:      `{"error":{"message":"overloaded"}}`,
			wantState: Unreachable,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var hits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			res := Check(context.Background(), mustProvider(t, "openai"), srv.URL+"/v1", "sk-test-noretry-123456")
			if res.State != tc.wantState {
				t.Fatalf("State = %v (%q), want %v", res.State, res.Detail, tc.wantState)
			}
			if got := hits.Load(); got != 1 {
				t.Fatalf("request count = %d, want 1", got)
			}
		})
	}
}

func TestCheckRateLimited429(t *testing.T) {
	const testKey = "sk-test-quota-secret-123456"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":{"message":"insufficient_quota"}}`))
	}))
	defer srv.Close()

	res := Check(context.Background(), mustProvider(t, "openai"), srv.URL+"/v1", testKey)
	if res.State != KeyWorks {
		t.Fatalf("State = %v, want KeyWorks", res.State)
	}
	if len(res.Models) != 0 {
		t.Errorf("Models = %v, want empty", res.Models)
	}
	if res.Detail != "429 insufficient_quota" {
		t.Errorf("Detail = %q, want %q", res.Detail, "429 insufficient_quota")
	}
}

func TestCheckBoundedBodyReads(t *testing.T) {
	t.Run("oversized_model_list", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":[{"id":"gpt-4o","pad":"`))
			chunk := []byte(strings.Repeat("a", 64<<10))
			for written := 0; written <= 8<<20; written += len(chunk) {
				if _, err := w.Write(chunk); err != nil {
					return
				}
			}
			_, _ = w.Write([]byte(`"}]}`))
		}))
		defer srv.Close()

		res := Check(context.Background(), mustProvider(t, "openai"), srv.URL+"/v1", "sk-test-bigmodels-123456")
		if res.State != KeyWorks {
			t.Fatalf("State = %v (%q), want KeyWorks", res.State, res.Detail)
		}
		if len(res.Models) != 0 {
			t.Errorf("Models = %v, want empty", res.Models)
		}
		if !strings.Contains(strings.ToLower(res.Detail), "too large") {
			t.Errorf("Detail = %q, want mention of too large", res.Detail)
		}
	})

	t.Run("oversized_error_body", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"message":"`))
			chunk := []byte(strings.Repeat("x", 16<<10))
			for written := 0; written <= 128<<10; written += len(chunk) {
				if _, err := w.Write(chunk); err != nil {
					return
				}
			}
			_, _ = w.Write([]byte(`"}}`))
		}))
		defer srv.Close()

		res := Check(context.Background(), mustProvider(t, "openai"), srv.URL+"/v1", "sk-test-bigerr-123456")
		if res.State != Rejected {
			t.Fatalf("State = %v (%q), want Rejected", res.State, res.Detail)
		}
		if res.Detail != "401 Unauthorized" {
			t.Errorf("Detail = %q, want %q", res.Detail, "401 Unauthorized")
		}
	})
}

func TestCheckDetailHygiene(t *testing.T) {
	t.Run("control_chars_and_length_cap", func(t *testing.T) {
		longMsg := "bad\nkey\r\n\twith\x00ctrl\x1b[31m " + strings.Repeat("abcdefghij", 20)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error": map[string]string{"message": longMsg},
			})
		}))
		defer srv.Close()

		res := Check(context.Background(), mustProvider(t, "openai"), srv.URL+"/v1", "sk-test-hygiene-123456")
		if res.State != Rejected {
			t.Fatalf("State = %v, want Rejected", res.State)
		}
		if strings.ContainsAny(res.Detail, "\r\n\t\x00\x1b") {
			t.Errorf("Detail contains control characters: %q", res.Detail)
		}
		if n := utf8.RuneCountInString(res.Detail); n > 120 {
			t.Errorf("Detail rune length = %d, want <= 120 (%q)", n, res.Detail)
		}
	})

	t.Run("string_error_field", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid token"}`))
		}))
		defer srv.Close()

		res := Check(context.Background(), mustProvider(t, "openai"), srv.URL+"/v1", "sk-test-strerr-123456")
		if res.State != Rejected {
			t.Fatalf("State = %v, want Rejected", res.State)
		}
		if res.Detail != "401 invalid token" {
			t.Errorf("Detail = %q, want %q", res.Detail, "401 invalid token")
		}
	})

	t.Run("non_json_fallback_status_text", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(`<html>bad gateway</html>`))
		}))
		defer srv.Close()

		res := Check(context.Background(), mustProvider(t, "openai"), srv.URL+"/v1", "sk-test-htmlerr-123456")
		if res.State != Unreachable {
			t.Fatalf("State = %v, want Unreachable", res.State)
		}
		want := srv.Listener.Addr().String() + " (502 Bad Gateway)"
		if res.Detail != want {
			t.Errorf("Detail = %q, want %q", res.Detail, want)
		}
	})
}

func TestCheckBaseURLHandling(t *testing.T) {
	t.Run("trailing_slash_no_double_slash", func(t *testing.T) {
		var gotPaths []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotPaths = append(gotPaths, r.URL.Path)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":[{"id":"gpt-4o"}]}`))
		}))
		defer srv.Close()

		for _, base := range []string{srv.URL + "/v1/", srv.URL + "/v1", srv.URL + "/v1///"} {
			res := Check(context.Background(), mustProvider(t, "openai"), base, "sk-test-base-123456")
			if res.State != KeyWorks {
				t.Fatalf("base %q: State = %v (%q), want KeyWorks", base, res.State, res.Detail)
			}
		}
		want := []string{"/v1/models", "/v1/models", "/v1/models"}
		if !slices.Equal(gotPaths, want) {
			t.Errorf("paths = %v, want %v", gotPaths, want)
		}
	})

	t.Run("invalid_base_urls", func(t *testing.T) {
		invalid := []string{
			"://not-a-url",
			"ftp://api.example.com/v1",
			"file:///etc/passwd",
			"api.example.com/v1",
			"http://",
			"https://:443/v1",
		}
		for _, base := range invalid {
			res := Check(context.Background(), mustProvider(t, "openai"), base, "sk-test-badbase-123456")
			if res.State != SavedNotChecked {
				t.Errorf("base %q: State = %v, want SavedNotChecked", base, res.State)
			}
			if res.Detail != "base URL is not valid" {
				t.Errorf("base %q: Detail = %q, want %q", base, res.Detail, "base URL is not valid")
			}
		}
	})
}

func TestCheckContextCancelled(t *testing.T) {
	t.Run("already_cancelled", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		res := Check(ctx, mustProvider(t, "openai"), srv.URL+"/v1", "sk-test-cancel-123456")
		if res.State != Unreachable {
			t.Fatalf("State = %v (%q), want Unreachable", res.State, res.Detail)
		}
		if !strings.Contains(strings.ToLower(res.Detail), "cancelled") {
			t.Errorf("Detail = %q, want cancelled mention", res.Detail)
		}
		if hits.Load() != 0 {
			t.Errorf("server received %d requests on cancelled ctx, want 0", hits.Load())
		}
	})

	t.Run("cancelled_in_flight", func(t *testing.T) {
		started := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			close(started)
			<-r.Context().Done()
		}))
		defer srv.Close()

		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			<-started
			time.Sleep(10 * time.Millisecond)
			cancel()
		}()

		res := Check(ctx, mustProvider(t, "openai"), srv.URL+"/v1", "sk-test-cancel2-123456")
		if res.State != Unreachable {
			t.Fatalf("State = %v (%q), want Unreachable", res.State, res.Detail)
		}
		if !strings.Contains(strings.ToLower(res.Detail), "cancelled") {
			t.Errorf("Detail = %q, want cancelled mention", res.Detail)
		}
	})
}

func TestChatModels(t *testing.T) {
	raw := []string{
		"gpt-4o",
		"text-embedding-3-small",
		"whisper-1",
		"tts-1-hd",
		"dall-e-3",
		"omni-moderation-latest",
		"gpt-4o-audio-preview",
		"gpt-4o-realtime-preview",
		"gpt-4o-transcribe",
		"gpt-image-1",
		"o3-mini",
		"gpt-4.1",
		"gpt-4o",
	}
	orig := slices.Clone(raw)

	gotOpenAI := ChatModels("openai", raw)
	wantOpenAI := []string{"gpt-4.1", "gpt-4o", "o3-mini"}
	if !slices.Equal(gotOpenAI, wantOpenAI) {
		t.Errorf("ChatModels(openai) = %v, want %v", gotOpenAI, wantOpenAI)
	}
	if !slices.Equal(raw, orig) {
		t.Errorf("ChatModels mutated input slice")
	}

	gotOpenRouter := ChatModels("openrouter", []string{"openai/whisper-1", "anthropic/claude-sonnet-4.6", "openai/text-embedding-3-small"})
	wantOpenRouter := []string{"anthropic/claude-sonnet-4.6", "openai/text-embedding-3-small", "openai/whisper-1"}
	if !slices.Equal(gotOpenRouter, wantOpenRouter) {
		t.Errorf("ChatModels(openrouter) = %v, want %v", gotOpenRouter, wantOpenRouter)
	}
}

func TestCheckAnthropicWorks(t *testing.T) {
	var gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[{"id":"claude-sonnet-4-5"},{"id":"claude-haiku-4-5"}],"has_more":false}`))
	}))
	defer srv.Close()
	setTestEndpoint(t, "anthropic", srv.URL+"/v1")

	res := Check(context.Background(), mustProvider(t, "anthropic"), "https://ignored.example/v1", "sk-ant-test-works-123456")
	if res.State != KeyWorks {
		t.Fatalf("State = %v (%q), want KeyWorks", res.State, res.Detail)
	}
	if gotQuery != "limit=1000" {
		t.Errorf("query = %q, want limit=1000", gotQuery)
	}
	want := []string{"claude-haiku-4-5", "claude-sonnet-4-5"}
	if !slices.Equal(res.Models, want) {
		t.Errorf("Models = %v, want %v", res.Models, want)
	}
}

func TestCheckOpenRouterKeyOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name         string
		keyStatus    int
		keyBody      string
		modelsStatus int
		modelsBody   string
		wantState    State
		wantDetail   string
		wantPaths    []string
	}{
		{
			name:       "rejected",
			keyStatus:  http.StatusUnauthorized,
			keyBody:    `{"error":{"message":"No auth credentials found","code":401}}`,
			wantState:  Rejected,
			wantDetail: "401 No auth credentials found",
			wantPaths:  []string{"/api/v1/key"},
		},
		{
			name:       "rate_limited",
			keyStatus:  http.StatusTooManyRequests,
			keyBody:    `{"error":{"message":"rate limit exceeded"}}`,
			wantState:  KeyWorks,
			wantDetail: "429 rate limit exceeded",
			wantPaths:  []string{"/api/v1/key"},
		},
		{
			name:         "model_list_unavailable",
			keyStatus:    http.StatusOK,
			keyBody:      `{"data":{}}`,
			modelsStatus: http.StatusBadGateway,
			wantState:    KeyWorks,
			wantDetail:   "model list unavailable (502 Bad Gateway)",
			wantPaths:    []string{"/api/v1/key", "/api/v1/models"},
		},
		{
			name:         "model_list_unreadable",
			keyStatus:    http.StatusOK,
			keyBody:      `{"data":{}}`,
			modelsStatus: http.StatusOK,
			modelsBody:   `<html>models</html>`,
			wantState:    KeyWorks,
			wantDetail:   "model list unreadable",
			wantPaths:    []string{"/api/v1/key", "/api/v1/models"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var paths []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				paths = append(paths, r.URL.Path)
				if r.URL.Path == "/api/v1/key" {
					w.WriteHeader(tc.keyStatus)
					_, _ = w.Write([]byte(tc.keyBody))
					return
				}
				w.WriteHeader(tc.modelsStatus)
				_, _ = w.Write([]byte(tc.modelsBody))
			}))
			defer srv.Close()
			setTestEndpoint(t, "openrouter", srv.URL+"/api/v1")

			res := Check(context.Background(), mustProvider(t, "openrouter"), "", "sk-or-v1-test-outcomes-123456")
			if res.State != tc.wantState {
				t.Fatalf("State = %v (%q), want %v", res.State, res.Detail, tc.wantState)
			}
			if res.Detail != tc.wantDetail {
				t.Errorf("Detail = %q, want %q", res.Detail, tc.wantDetail)
			}
			if len(res.Models) != 0 {
				t.Errorf("Models = %v, want empty", res.Models)
			}
			if !slices.Equal(paths, tc.wantPaths) {
				t.Errorf("paths = %v, want %v", paths, tc.wantPaths)
			}
		})
	}
}

func TestCheckOtherStatusesAndBodies(t *testing.T) {
	for _, tc := range []struct {
		name       string
		status     int
		body       string
		wantState  State
		wantDetail string
	}{
		{name: "bad_request", status: http.StatusBadRequest, body: `{"error":{"message":"bad request"}}`, wantState: SavedNotChecked, wantDetail: "400 bad request"},
		{name: "not_a_model_list", status: http.StatusOK, body: `<html>welcome</html>`, wantState: KeyWorks, wantDetail: "model list unreadable"},
		{name: "json_without_data", status: http.StatusOK, body: `{"ok":true}`, wantState: KeyWorks, wantDetail: "model list unreadable"},
		{name: "empty_model_list", status: http.StatusOK, body: `{"data":[]}`, wantState: KeyWorks, wantDetail: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			res := Check(context.Background(), mustProvider(t, "openai"), srv.URL+"/v1", "sk-test-other-123456")
			if res.State != tc.wantState {
				t.Fatalf("State = %v (%q), want %v", res.State, res.Detail, tc.wantState)
			}
			if res.Detail != tc.wantDetail {
				t.Errorf("Detail = %q, want %q", res.Detail, tc.wantDetail)
			}
		})
	}
}

func TestCheckTimeout(t *testing.T) {
	prev := checkTimeout
	checkTimeout = 50 * time.Millisecond
	t.Cleanup(func() { checkTimeout = prev })

	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer srv.Close()
	defer close(release)

	res := Check(context.Background(), mustProvider(t, "openai"), srv.URL+"/v1", "sk-test-timeout-123456")
	if res.State != Unreachable {
		t.Fatalf("State = %v (%q), want Unreachable", res.State, res.Detail)
	}
	want := srv.Listener.Addr().String() + " (timed out after 50ms)"
	if res.Detail != want {
		t.Errorf("Detail = %q, want %q", res.Detail, want)
	}
}

func TestCheckWithoutRequest(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
	}))
	defer srv.Close()
	setTestEndpoint(t, "openai", srv.URL+"/v1")

	missing := Check(context.Background(), mustProvider(t, "openai"), "", "  ")
	if missing.State != NotSetUp || missing.Detail != "no key" {
		t.Errorf("empty key = %v %q, want NotSetUp %q", missing.State, missing.Detail, "no key")
	}
	codex := Check(context.Background(), mustProvider(t, "codex"), srv.URL+"/v1", "sk-test-codex-123456")
	if codex.State != SavedNotChecked || codex.Detail != "no key check for this provider" {
		t.Errorf("codex = %v %q, want SavedNotChecked %q", codex.State, codex.Detail, "no key check for this provider")
	}
	if hits.Load() != 0 {
		t.Errorf("server received %d requests, want 0", hits.Load())
	}
}

func TestChatModelsDropsUnprintableIDs(t *testing.T) {
	got := ChatModels("anthropic", []string{"claude-b", "", "  ", "bad\x1b[31mid", "claude-a", "claude-b", "claude-c\n", "\tclaude-d", " claude-a "})
	want := []string{"claude-a", "claude-b"}
	if !slices.Equal(got, want) {
		t.Errorf("ChatModels = %q, want %q", got, want)
	}
}

func TestCheckSingleRequestWhenServerDropsReusedConnection(t *testing.T) {
	var hits atomic.Int32
	var mu sync.Mutex
	seen := map[string]bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		mu.Lock()
		reused := seen[r.RemoteAddr]
		seen[r.RemoteAddr] = true
		mu.Unlock()
		if reused {
			if conn, _, err := http.NewResponseController(w).Hijack(); err == nil {
				_ = conn.Close()
			}
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[{"id":"gpt-4o"}]}`))
	}))
	defer srv.Close()

	for i := range 2 {
		res := Check(context.Background(), mustProvider(t, "openai"), srv.URL+"/v1", "sk-test-single-shot-123456")
		if res.State != KeyWorks {
			t.Errorf("check %d: State = %v (%q), want KeyWorks", i+1, res.State, res.Detail)
		}
	}
	if got := hits.Load(); got != 2 {
		t.Fatalf("server received %d requests for 2 checks, want 2", got)
	}
}

func TestCheckCancelledWhileReadingErrorBody(t *testing.T) {
	headersSent := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_ = http.NewResponseController(w).Flush()
		close(headersSent)
		<-r.Context().Done()
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		<-headersSent
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()

	res := Check(ctx, mustProvider(t, "openai"), srv.URL+"/v1", "sk-test-cancel-body-123456")
	if res.State != Unreachable {
		t.Fatalf("State = %v (%q), want Unreachable", res.State, res.Detail)
	}
	want := srv.Listener.Addr().String() + " (check was cancelled)"
	if res.Detail != want {
		t.Errorf("Detail = %q, want %q", res.Detail, want)
	}
}

func TestCheckDropsModelIDsThatExposeKey(t *testing.T) {
	const key = "sk-test-model-leak-abcdef123456"
	list := fmt.Sprintf(`{"data":[{"id":"gpt-4o"},{"id":"leak-%s"},{"id":"enc-%s"},{"id":"ghp_abcdefghijklmnopqrstuvwxyz0123456789"}]}`,
		key, base64.StdEncoding.EncodeToString([]byte(key)))

	t.Run("direct", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(list))
		}))
		defer srv.Close()

		res := Check(context.Background(), mustProvider(t, "openai"), srv.URL+"/v1", key)
		if res.State != KeyWorks {
			t.Fatalf("State = %v (%q), want KeyWorks", res.State, res.Detail)
		}
		if want := []string{"gpt-4o"}; !slices.Equal(res.Models, want) {
			t.Errorf("Models = %q, want %q", res.Models, want)
		}
	})

	t.Run("openrouter", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/v1/key" {
				_, _ = w.Write([]byte(`{"data":{}}`))
				return
			}
			_, _ = w.Write([]byte(list))
		}))
		defer srv.Close()
		setTestEndpoint(t, "openrouter", srv.URL+"/api/v1")

		res := Check(context.Background(), mustProvider(t, "openrouter"), "", key)
		if res.State != KeyWorks {
			t.Fatalf("State = %v (%q), want KeyWorks", res.State, res.Detail)
		}
		if want := []string{"gpt-4o"}; !slices.Equal(res.Models, want) {
			t.Errorf("Models = %q, want %q", res.Models, want)
		}
	})
}

func TestCheckRedirectsNeverEchoLocation(t *testing.T) {
	t.Run("openrouter_models_302", func(t *testing.T) {
		var modelsHits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/v1/key":
				_, _ = w.Write([]byte(`{"data":{}}`))
			case "/api/v1/models":
				modelsHits.Add(1)
				http.Redirect(w, r, "/elsewhere/models", http.StatusFound)
			default:
				t.Errorf("unexpected request to %s", r.URL.Path)
			}
		}))
		defer srv.Close()
		setTestEndpoint(t, "openrouter", srv.URL+"/api/v1")

		res := Check(context.Background(), mustProvider(t, "openrouter"), "", "sk-or-v1-test-redirect-123456")
		if res.State != Unreachable {
			t.Fatalf("State = %v (%q), want Unreachable", res.State, res.Detail)
		}
		want := srv.Listener.Addr().String() + " (redirected; check the base URL)"
		if res.Detail != want {
			t.Errorf("Detail = %q, want %q", res.Detail, want)
		}
		if modelsHits.Load() != 1 {
			t.Errorf("models requests = %d, want 1", modelsHits.Load())
		}
	})

	t.Run("malformed_location", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", "http://[evil.example/LOCATION-MARKER")
			w.WriteHeader(http.StatusFound)
		}))
		defer srv.Close()

		res := Check(context.Background(), mustProvider(t, "openai"), srv.URL+"/v1", "sk-test-badlocation-123456")
		if res.State != Unreachable {
			t.Fatalf("State = %v (%q), want Unreachable", res.State, res.Detail)
		}
		want := srv.Listener.Addr().String() + " (redirected; check the base URL)"
		if res.Detail != want {
			t.Errorf("Detail = %q, want %q", res.Detail, want)
		}
		if strings.Contains(res.Detail, "LOCATION-MARKER") {
			t.Errorf("Detail echoed the Location header: %q", res.Detail)
		}
	})
}

func TestCheckRejectsBaseURLWithUserinfo(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(`{"data":[{"id":"gpt-4o"}]}`))
	}))
	defer srv.Close()

	for _, base := range []string{
		strings.Replace(srv.URL, "http://", "http://user:pass@", 1) + "/v1",
		strings.Replace(srv.URL, "http://", "http://user@", 1) + "/v1",
	} {
		for _, id := range []string{"openai", "lmstudio"} {
			res := Check(context.Background(), mustProvider(t, id), base, "sk-test-userinfo-123456")
			if res.State != SavedNotChecked || res.Detail != "base URL is not valid" {
				t.Errorf("%s %q = %v %q, want SavedNotChecked %q", id, base, res.State, res.Detail, "base URL is not valid")
			}
		}
	}
	if hits.Load() != 0 {
		t.Errorf("server received %d requests, want 0", hits.Load())
	}
}

func TestCheckUsesHTTP1OverTLS(t *testing.T) {
	var mu sync.Mutex
	hits := map[string]int{}
	protos := map[string]bool{}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits[r.URL.Path]++
		protos[r.Proto] = true
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/key":
			_, _ = w.Write([]byte(`{"data":{}}`))
		default:
			_, _ = w.Write([]byte(`{"data":[{"id":"gpt-4o"}]}`))
		}
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	prev := checkClient
	checkClient = newCheckClient(roots)
	t.Cleanup(func() { checkClient = prev })
	setTestEndpoint(t, "openrouter", srv.URL+"/api/v1")

	if res := Check(context.Background(), mustProvider(t, "openai"), srv.URL+"/v1", "sk-test-http1-openai-123456"); res.State != KeyWorks {
		t.Fatalf("openai State = %v (%q), want KeyWorks", res.State, res.Detail)
	}
	if res := Check(context.Background(), mustProvider(t, "openrouter"), "", "sk-or-v1-test-http1-123456"); res.State != KeyWorks {
		t.Fatalf("openrouter State = %v (%q), want KeyWorks", res.State, res.Detail)
	}

	mu.Lock()
	defer mu.Unlock()
	for _, path := range []string{"/v1/models", "/api/v1/key", "/api/v1/models"} {
		if hits[path] != 1 {
			t.Errorf("%s requests = %d, want 1", path, hits[path])
		}
	}
	if len(protos) != 1 || !protos["HTTP/1.1"] {
		t.Errorf("server saw protocols %v, want only HTTP/1.1", protos)
	}
}

func TestCheckConstantDetailsMaskKey(t *testing.T) {
	const childEnv = "CONNECTION_CHECK_MASK_CHILD"
	if os.Getenv(childEnv) != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestCheckConstantDetailsMaskKey$", "-test.count=1", "-test.v")
		cmd.Env = append(os.Environ(), childEnv+"=1")
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "--- PASS: TestCheckConstantDetailsMaskKey") {
			t.Fatalf("isolated run failed: %v\n%s", err, out)
		}
		return
	}

	const key = "unreadable"
	t.Run("direct", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`<html>models</html>`))
		}))
		defer srv.Close()

		res := Check(context.Background(), mustProvider(t, "openai"), srv.URL+"/v1", key)
		if res.State != KeyWorks {
			t.Fatalf("State = %v (%q), want KeyWorks", res.State, res.Detail)
		}
		if strings.Contains(res.Detail, key) || res.Detail == "" {
			t.Errorf("Detail = %q, want it masked", res.Detail)
		}
	})

	t.Run("openrouter", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/v1/key" {
				_, _ = w.Write([]byte(`{"data":{}}`))
				return
			}
			_, _ = w.Write([]byte(`<html>models</html>`))
		}))
		defer srv.Close()
		setTestEndpoint(t, "openrouter", srv.URL+"/api/v1")

		res := Check(context.Background(), mustProvider(t, "openrouter"), "", key)
		if res.State != KeyWorks {
			t.Fatalf("State = %v (%q), want KeyWorks", res.State, res.Detail)
		}
		if strings.Contains(res.Detail, key) || res.Detail == "" {
			t.Errorf("Detail = %q, want it masked", res.Detail)
		}
	})

	t.Run("invalid_base_url", func(t *testing.T) {
		res := Check(context.Background(), mustProvider(t, "openai"), "ftp://example.com/v1", "valid")
		if res.State != SavedNotChecked {
			t.Fatalf("State = %v (%q), want SavedNotChecked", res.State, res.Detail)
		}
		if strings.Contains(res.Detail, "valid") || res.Detail == "" {
			t.Errorf("Detail = %q, want it masked", res.Detail)
		}
	})
}

func TestCheckRedactsEchoedKeyFragments(t *testing.T) {
	for _, tc := range []struct {
		name, key, msg, want string
		status               int
		leaks                []string
	}{
		{
			name:   "openai masked echo",
			key:    "sk-Ab12CdEfGhIjKlMnOpQrStUvWXYZ",
			status: http.StatusUnauthorized,
			msg:    "Incorrect API key provided: sk-Ab12C*******…***WXYZ. You can find your API key at https://platform.openai.com/account/api-keys.",
			want:   "401 Incorrect API key provided: REDACTED You can find your API key at https://platform.openai.com/account/api-keys.",
			leaks:  []string{"sk-Ab12C", "WXYZ", "***"},
		},
		{
			name:   "gateway ellipsis echo",
			key:    "abcdEFGH12345678ijklwxyz",
			status: http.StatusUnauthorized,
			msg:    "invalid key abcd…wxyz for this gateway",
			want:   "401 invalid key REDACTED for this gateway",
			leaks:  []string{"abcd", "wxyz"},
		},
		{
			name:   "gateway quoted suffix echo",
			key:    "abcdEFGH12345678ijklwxyz",
			status: http.StatusForbidden,
			msg:    `key ending in "…wxyz" is disabled`,
			want:   "403 key ending in REDACTED is disabled",
			leaks:  []string{"wxyz"},
		},
		{
			name:   "ordinary message",
			key:    "sk-test-ordinary-123456",
			status: http.StatusNotFound,
			msg:    "The model gpt-4o-mini does not exist or 2**10 requests ran out (code: model_not_found).",
			want:   "404 The model gpt-4o-mini does not exist or 2**10 requests ran out (code: model_not_found).",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"message": tc.msg}})
			}))
			defer srv.Close()

			res := Check(context.Background(), mustProvider(t, "openai"), srv.URL+"/v1", tc.key)
			if res.Detail != tc.want {
				t.Errorf("Detail = %q, want %q", res.Detail, tc.want)
			}
			for _, frag := range tc.leaks {
				if strings.Contains(res.Detail, frag) {
					t.Errorf("Detail %q leaks key fragment %q", res.Detail, frag)
				}
			}
		})
	}
}
