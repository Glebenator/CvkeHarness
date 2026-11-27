package httputil

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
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
			c := New(Options{Retry: fastRetry(tc.attempts), ReplaySafe: true})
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
	c := New(Options{ReplaySafe: true, Retry: RetryPolicy{MaxAttempts: 5, BaseDelay: time.Hour, MaxDelay: time.Hour}})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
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
	resp, err := New(Options{Retry: fastRetry(3), ReplaySafe: true}).Do(req)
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

func TestRedirectsRefusedByDefault(t *testing.T) {
	var leaked atomic.Int32
	var gotKey atomic.Value
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leaked.Add(1)
		gotKey.Store(r.Header.Get("X-Api-Key"))
		_, _ = io.WriteString(w, "stolen")
	}))
	defer other.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/collect/path?token=attacker-chosen", http.StatusTemporaryRedirect)
	}))
	defer origin.Close()

	for name, opts := range map[string]Options{
		"default":     {Retry: fastRetry(1)},
		"same-origin": {Retry: fastRetry(1), Redirects: RedirectSameOrigin},
	} {
		t.Run(name, func(t *testing.T) {
			req, _ := http.NewRequest(http.MethodPost, origin.URL, strings.NewReader(`{"query":"secret search"}`))
			req.Header.Set("X-Api-Key", "sk-test-key")
			resp, err := New(opts).Do(req)
			if resp != nil {
				resp.Body.Close()
			}
			if !errors.Is(err, ErrRedirectRefused) {
				t.Fatalf("err = %v, want ErrRedirectRefused", err)
			}
			if leaked.Load() != 0 {
				t.Fatalf("redirect target received %d request(s) with X-Api-Key=%v", leaked.Load(), gotKey.Load())
			}
			if !strings.Contains(err.Error(), other.URL) || strings.Contains(err.Error(), "/collect") || strings.Contains(err.Error(), "attacker-chosen") {
				t.Fatalf("error must name only the refused origin %s: %v", other.URL, err)
			}
		})
	}
}

func TestRedirectSameOriginAllowed(t *testing.T) {
	var bodies []string
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, r.URL.Path+":"+string(b))
		mu.Unlock()
		if r.URL.Path == "/old" {
			http.Redirect(w, r, "/new", http.StatusTemporaryRedirect)
			return
		}
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/old", strings.NewReader("payload"))
	resp, err := New(Options{Retry: fastRetry(1), Redirects: RedirectSameOrigin}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	mu.Lock()
	defer mu.Unlock()
	if want := []string{"/old:payload", "/new:payload"}; strings.Join(bodies, ",") != strings.Join(want, ",") {
		t.Fatalf("requests = %q, want %q", bodies, want)
	}
}

// processThenDrop fully reads and "processes" the request, then closes the
// connection before any response header: the client cannot tell whether
// the work happened.
func processThenDrop(calls *atomic.Int32, failFirst int32) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		if calls.Add(1) <= failFirst {
			conn, _, _ := w.(http.Hijacker).Hijack()
			conn.Close()
			return
		}
		_, _ = io.WriteString(w, "ok")
	})
}

func TestAmbiguousPostFailureNotReplayedByDefault(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(processThenDrop(&calls, 1))
	defer srv.Close()
	req, _ := http.NewRequest(http.MethodPost, srv.URL, strings.NewReader("charge card"))
	resp, err := New(Options{Retry: fastRetry(3)}).Do(req)
	if resp != nil {
		resp.Body.Close()
	}
	if err == nil {
		t.Fatal("want the ambiguous transport error surfaced")
	}
	if calls.Load() != 1 {
		t.Fatalf("server processed the POST %d times, want 1", calls.Load())
	}
}

func TestReplaySafeOptIn(t *testing.T) {
	cases := map[string]func(*http.Request) (*Client, *http.Request){
		"per client": func(r *http.Request) (*Client, *http.Request) {
			return New(Options{Retry: fastRetry(3), ReplaySafe: true}), r
		},
		"per request": func(r *http.Request) (*Client, *http.Request) {
			return New(Options{Retry: fastRetry(3)}), r.WithContext(WithReplaySafe(r.Context(), true))
		},
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewServer(processThenDrop(&calls, 1))
			defer srv.Close()
			req, _ := http.NewRequest(http.MethodPost, srv.URL, strings.NewReader("read-only query"))
			c, req := mk(req)
			resp, err := c.Do(req)
			if err != nil {
				t.Fatalf("Do: %v", err)
			}
			resp.Body.Close()
			if calls.Load() != 2 {
				t.Fatalf("calls = %d, want 2", calls.Load())
			}
		})
	}
	// A per-request false overrides a replay-safe client.
	var calls atomic.Int32
	srv := httptest.NewServer(processThenDrop(&calls, 1))
	defer srv.Close()
	req, _ := http.NewRequestWithContext(WithReplaySafe(context.Background(), false), http.MethodPost, srv.URL, strings.NewReader("x"))
	if resp, err := New(Options{Retry: fastRetry(3), ReplaySafe: true}).Do(req); err == nil {
		resp.Body.Close()
		t.Fatal("per-request opt-out ignored")
	}
	if calls.Load() != 1 {
		t.Fatalf("calls = %d, want 1", calls.Load())
	}
}

// flakyDial fails the first n round trips with a dial error (the request
// never left the client) and then delegates.
type flakyDial struct {
	n     atomic.Int32
	fails int32
}

func (f *flakyDial) RoundTrip(r *http.Request) (*http.Response, error) {
	if f.n.Add(1) <= f.fails {
		if r.Body != nil {
			r.Body.Close()
		}
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
	}
	return http.DefaultTransport.RoundTrip(r)
}

func TestDialFailureRetriedWithoutReplaySafe(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(processThenDrop(&calls, 0))
	defer srv.Close()
	tr := &flakyDial{fails: 1}
	req, _ := http.NewRequest(http.MethodPost, srv.URL, strings.NewReader("x"))
	resp, err := New(Options{Retry: fastRetry(3), Transport: tr}).Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	resp.Body.Close()
	if tr.n.Load() != 2 || calls.Load() != 1 {
		t.Fatalf("round trips=%d processed=%d, want 2/1", tr.n.Load(), calls.Load())
	}
}

func TestStatusRetryNeedsReplaySafeUnlessRejected(t *testing.T) {
	cases := []struct {
		name       string
		method     string
		replaySafe bool
		status     int
		wantCalls  int32
	}{
		{"post 429 retried", http.MethodPost, false, 429, 2},
		{"post 503 not retried", http.MethodPost, false, 503, 1},
		{"replay-safe post 503 retried", http.MethodPost, true, 503, 2},
		{"post 502 not retried", http.MethodPost, false, 502, 1},
		{"post 500 not retried", http.MethodPost, false, 500, 1},
		{"replay-safe post 502 retried", http.MethodPost, true, 502, 2},
		{"get 502 retried", http.MethodGet, false, 502, 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if calls.Add(1) == 1 {
					w.WriteHeader(tc.status)
					return
				}
				_, _ = io.WriteString(w, "ok")
			}))
			defer srv.Close()
			var body io.Reader
			if tc.method == http.MethodPost {
				body = strings.NewReader("x")
			}
			req, _ := http.NewRequest(tc.method, srv.URL, body)
			resp, err := New(Options{Retry: fastRetry(3), ReplaySafe: tc.replaySafe}).Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if calls.Load() != tc.wantCalls {
				t.Fatalf("calls = %d, want %d", calls.Load(), tc.wantCalls)
			}
		})
	}
}

func TestRetryAfterOverflowIsOverCap(t *testing.T) {
	for _, v := range []string{"18446744074", "9223372037", "99999999999999999999999999"} {
		d, ok := parseRetryAfter(v, time.Now())
		if !ok || d < time.Hour {
			t.Errorf("parseRetryAfter(%q) = %v,%v; want a huge over-cap delay", v, d, ok)
		}
	}
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Retry-After", "18446744074")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()
	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	resp, err := New(Options{Retry: fastRetry(3)}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if calls.Load() != 1 {
		t.Fatalf("calls = %d; an overflowing Retry-After must count as over the cap", calls.Load())
	}
}
