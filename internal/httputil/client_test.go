package httputil

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func fastRetry(attempts int) RetryPolicy {
	return RetryPolicy{MaxAttempts: attempts, BaseDelay: time.Millisecond, MaxDelay: 5 * time.Millisecond, MaxRetryAfter: 50 * time.Millisecond}
}

func TestPostRetryRewindsBody(t *testing.T) {
	const payload = `{"model":"m","messages":[{"role":"user","content":"hello world"}]}`
	var calls atomic.Int32
	var mu sync.Mutex
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, string(b))
		mu.Unlock()
		if calls.Add(1) == 1 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()

	c := New(Options{Retry: fastRetry(3)})
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, srv.URL, strings.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(bodies) != 2 {
		t.Fatalf("server saw %d requests, want 2", len(bodies))
	}
	for i, b := range bodies {
		if b != payload {
			t.Fatalf("attempt %d body = %q, want full payload", i+1, b)
		}
	}
}

func TestRetryStatusHandling(t *testing.T) {
	cases := []struct {
		name      string
		statuses  []int
		attempts  int
		wantCalls int32
		wantFinal int
	}{
		{"5xx then ok", []int{503, 502, 200}, 3, 3, 200},
		{"client error not retried", []int{400, 200}, 3, 1, 400},
		{"exhausted returns last response", []int{500, 500, 500, 500}, 3, 3, 500},
		{"single attempt", []int{429, 200}, 1, 1, 429},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n := calls.Add(1)
				w.WriteHeader(tc.statuses[n-1])
				_, _ = io.WriteString(w, "body")
			}))
			defer srv.Close()
			c := New(Options{Retry: fastRetry(tc.attempts)})
			req, _ := http.NewRequest(http.MethodPost, srv.URL, bytes.NewReader([]byte("x")))
			resp, err := c.Do(req)
			if err != nil {
				t.Fatalf("Do: %v", err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != tc.wantFinal || calls.Load() != tc.wantCalls {
				t.Fatalf("status=%d calls=%d, want %d/%d", resp.StatusCode, calls.Load(), tc.wantFinal, tc.wantCalls)
			}
			if b, _ := io.ReadAll(resp.Body); string(b) != "body" {
				t.Fatalf("final body = %q, want readable body", b)
			}
		})
	}
}

func TestBodyWithoutGetBodyIsNotRetried(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	req, _ := http.NewRequest(http.MethodPost, srv.URL, io.NopCloser(strings.NewReader("x")))
	req.GetBody = nil
	resp, err := New(Options{Retry: fastRetry(3)}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if calls.Load() != 1 {
		t.Fatalf("calls = %d, want 1 (unrewindable body must not be re-sent)", calls.Load())
	}
}

func TestRetryAfterBeyondCapIsNotWaited(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Retry-After", "3600")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()
	start := time.Now()
	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	resp, err := New(Options{Retry: fastRetry(3)}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests || calls.Load() != 1 {
		t.Fatalf("status=%d calls=%d, want immediate 429", resp.StatusCode, calls.Load())
	}
	if time.Since(start) > time.Second {
		t.Fatalf("waited %v for an over-cap Retry-After", time.Since(start))
	}
}

func TestRetryAfterParsing(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	cases := map[string]struct {
		in   string
		want time.Duration
		ok   bool
	}{
		"seconds":  {"7", 7 * time.Second, true},
		"zero":     {"0", 0, true},
		"date":     {now.Add(30 * time.Second).Format(http.TimeFormat), 30 * time.Second, true},
		"past":     {now.Add(-time.Minute).Format(http.TimeFormat), 0, true},
		"empty":    {"", 0, false},
		"garbage":  {"soon", 0, false},
		"negative": {"-5", 0, false},
	}
	for name, tc := range cases {
		got, ok := parseRetryAfter(tc.in, now)
		if got != tc.want || ok != tc.ok {
			t.Errorf("%s: parseRetryAfter(%q) = %v,%v want %v,%v", name, tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestContextCancelDuringBackoff(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	c := New(Options{Retry: RetryPolicy{MaxAttempts: 5, BaseDelay: time.Hour, MaxDelay: time.Hour}})
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL, strings.NewReader("x"))
	start := time.Now()
	resp, err := c.Do(req)
	if resp != nil {
		resp.Body.Close()
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("Do returned after %v; backoff ignored ctx", elapsed)
	}
}

func TestTransientNetworkErrorRetried(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			// Drop the connection without a response.
			hj, _ := w.(http.Hijacker)
			conn, _, _ := hj.Hijack()
			conn.Close()
			return
		}
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()
	req, _ := http.NewRequest(http.MethodPost, srv.URL, strings.NewReader("payload"))
	resp, err := New(Options{Retry: fastRetry(3)}).Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	resp.Body.Close()
	if calls.Load() != 2 {
		t.Fatalf("calls = %d, want 2", calls.Load())
	}
}

func TestLimitReader(t *testing.T) {
	cases := []struct {
		name    string
		size    int
		max     int64
		wantErr bool
	}{
		{"under", 10, 16, false},
		{"exact", 16, 16, false},
		{"over by one", 17, 16, true},
		{"far over", 1 << 20, 1024, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ReadAll(bytes.NewReader(bytes.Repeat([]byte("a"), tc.size)), tc.max)
			if tc.wantErr {
				if !errors.Is(err, ErrResponseTooLarge) {
					t.Fatalf("err = %v, want ErrResponseTooLarge", err)
				}
				return
			}
			if err != nil || len(got) != tc.size {
				t.Fatalf("got %d bytes, err %v", len(got), err)
			}
		})
	}
}

// infiniteReader streams 'x' forever, simulating a hostile endless response.
type infiniteReader struct{}

func (infiniteReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'x'
	}
	return len(p), nil
}

func TestProviderCapOnEndlessStream(t *testing.T) {
	r := LimitReader(infiniteReader{}, MaxProviderResponseBytes)
	n, err := io.Copy(io.Discard, r)
	if !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("err = %v, want ErrResponseTooLarge", err)
	}
	if n != MaxProviderResponseBytes {
		t.Fatalf("delivered %d bytes, want exactly the cap %d", n, MaxProviderResponseBytes)
	}
	if k, err := r.Read(make([]byte, 8)); k != 0 || !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("read after overflow = %d, %v; want 0, ErrResponseTooLarge", k, err)
	}
}
