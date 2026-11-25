package httputil

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// MaxProviderResponseBytes caps every LLM provider response read, streaming
// or not (plan 2.4). Exceeding it is an error, never silent truncation.
const MaxProviderResponseBytes = 16 << 20

// ErrResponseTooLarge is returned by readers from LimitReader once the
// underlying body yields more than the configured cap.
var ErrResponseTooLarge = errors.New("response exceeds size cap")

// RetryPolicy bounds how a Client retries a request.
type RetryPolicy struct {
	// MaxAttempts is the total number of attempts including the first;
	// values below 1 mean 1 (no retry).
	MaxAttempts int
	// BaseDelay is the first backoff delay; later delays double up to
	// MaxDelay. A small random jitter is added.
	BaseDelay time.Duration
	MaxDelay  time.Duration
	// MaxRetryAfter is the longest server-requested Retry-After the client
	// will wait. A longer request ends retrying and returns that response.
	MaxRetryAfter time.Duration
}

// DefaultRetryPolicy is three attempts with 1s/2s backoff and a 30s
// Retry-After cap.
func DefaultRetryPolicy() RetryPolicy {
	return RetryPolicy{MaxAttempts: 3, BaseDelay: time.Second, MaxDelay: 10 * time.Second, MaxRetryAfter: 30 * time.Second}
}

// Options configures a Client. The zero value is usable: default retry
// policy, no overall timeout and a 2 minute response-header timeout.
type Options struct {
	// Timeout bounds a whole attempt including reading the body. Leave it 0
	// for streaming callers and bound them with ctx instead.
	Timeout time.Duration
	// ResponseHeaderTimeout bounds the wait for response headers; 0 means
	// 2 minutes. Ignored when Transport is set.
	ResponseHeaderTimeout time.Duration
	// Retry is the retry policy; the zero value means DefaultRetryPolicy.
	Retry RetryPolicy
	// Transport overrides the default transport (tests, proxies).
	Transport http.RoundTripper
	// Redirects decides which redirects are followed; the zero value
	// RedirectNone refuses all of them, so credentials and request bodies
	// never leave the configured endpoint.
	Redirects RedirectPolicy
	// ReplaySafe marks every request sent by this client as safe to send
	// twice: after an ambiguous failure (the request may have been
	// processed but no response arrived) or a 5xx other than 503 the
	// request is retried. Leave it false unless a duplicate is harmless;
	// WithReplaySafe overrides it per request.
	ReplaySafe bool
}

// RedirectPolicy selects which HTTP redirects a Client follows.
type RedirectPolicy int

const (
	// RedirectNone refuses every redirect with ErrRedirectRefused.
	RedirectNone RedirectPolicy = iota
	// RedirectSameOrigin follows redirects whose scheme, host and port
	// match the original request (at most 10) and refuses the rest.
	RedirectSameOrigin
)

// ErrRedirectRefused is returned by Do when a response redirects somewhere
// the client's RedirectPolicy does not allow. The error names only the
// refused location's origin, never its path or query.
var ErrRedirectRefused = errors.New("redirect refused")

type replaySafeKey struct{}

// WithReplaySafe returns a context that marks requests made with it as
// replay-safe (or, with false, not replay-safe), overriding
// Options.ReplaySafe. See Options.ReplaySafe for what that permits.
func WithReplaySafe(ctx context.Context, safe bool) context.Context {
	return context.WithValue(ctx, replaySafeKey{}, safe)
}

// Client is an http.Client wrapper that retries explicit rejections (429,
// 503) and failed connection attempts with context-aware backoff; failures
// after which the server may already have processed the request are only
// retried for replay-safe requests (Options.ReplaySafe). It refuses
// redirects by default and never logs requests, so credentials in headers
// cannot leak through it.
type Client struct {
	http       *http.Client
	retry      RetryPolicy
	replaySafe bool
}

// New returns a Client configured by opts.
func New(opts Options) *Client {
	transport := opts.Transport
	if transport == nil {
		headerTimeout := opts.ResponseHeaderTimeout
		if headerTimeout <= 0 {
			headerTimeout = 2 * time.Minute
		}
		t := http.DefaultTransport.(*http.Transport).Clone()
		t.ResponseHeaderTimeout = headerTimeout
		transport = t
	}
	retry := opts.Retry
	if retry == (RetryPolicy{}) {
		retry = DefaultRetryPolicy()
	}
	if retry.MaxAttempts < 1 {
		retry.MaxAttempts = 1
	}
	hc := &http.Client{Timeout: opts.Timeout, Transport: transport, CheckRedirect: checkRedirect(opts.Redirects)}
	return &Client{http: hc, retry: retry, replaySafe: opts.ReplaySafe}
}

// redirectError is the CheckRedirect failure; Do unwraps it from the
// *url.Error net/http builds, which would otherwise carry the full
// attacker-chosen Location.
type redirectError struct{ origin string }

func (e *redirectError) Error() string {
	return fmt.Sprintf("%s: location %s is outside the allowed origin", ErrRedirectRefused, e.origin)
}

func (e *redirectError) Unwrap() error { return ErrRedirectRefused }

func checkRedirect(policy RedirectPolicy) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		target := origin(req.URL)
		if policy != RedirectSameOrigin || len(via) == 0 || target != origin(via[0].URL) {
			return &redirectError{origin: target}
		}
		if len(via) >= 10 {
			return fmt.Errorf("%w: stopped after 10 redirects", ErrRedirectRefused)
		}
		return nil
	}
}

// origin renders scheme://host[:port] with the default port omitted.
func origin(u *url.URL) string {
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if p := u.Port(); p != "" && !(scheme == "http" && p == "80") && !(scheme == "https" && p == "443") {
		host += ":" + p
	}
	return scheme + "://" + host
}

func (c *Client) isReplaySafe(req *http.Request) bool {
	if v, ok := req.Context().Value(replaySafeKey{}).(bool); ok {
		return v
	}
	switch req.Method {
	case "", http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
		return true // safe methods (RFC 9110 9.2.1) have no side effects to duplicate
	}
	return c.replaySafe
}

// Do sends req, retrying retryable failures. A request with a body is only
// retried when req.GetBody is set (http.NewRequest sets it for bytes,
// strings and bytes.Buffer readers); each retry sends a fresh copy so the
// full payload is re-sent.
//
// Every request is retried after a failed connection attempt and on 429 or
// 503, where the server did not process it. Other 5xx statuses and
// failures after the request was written (reset, EOF, timeouts) are
// ambiguous: the work may already be done, so they are retried only when
// the request is replay-safe — a GET/HEAD/OPTIONS/TRACE, a client with
// Options.ReplaySafe, or a context from WithReplaySafe.
//
// When retries are exhausted on a retryable status the last response is
// returned unread so the caller can surface its error body. Backoff waits
// end early with ctx.Err() when req's context is done. A refused redirect
// fails with an error wrapping ErrRedirectRefused.
func (c *Client) Do(req *http.Request) (*http.Response, error) {
	ctx := req.Context()
	rewindable := req.Body == nil || req.Body == http.NoBody || req.GetBody != nil
	replaySafe := c.isReplaySafe(req)
	for attempt := 1; ; attempt++ {
		attemptReq := req
		if attempt > 1 && req.GetBody != nil {
			body, err := req.GetBody()
			if err != nil {
				return nil, fmt.Errorf("rewind request body: %w", err)
			}
			attemptReq = req.Clone(ctx)
			attemptReq.Body = body
		}
		last := attempt >= c.retry.MaxAttempts || !rewindable

		resp, err := c.http.Do(attemptReq)
		var delay time.Duration
		switch {
		case err != nil:
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			var redirErr *redirectError
			if errors.As(err, &redirErr) {
				return nil, redirErr
			}
			if last || !retryableError(err, replaySafe) {
				return nil, err
			}
			delay = c.backoff(attempt)
		case retryableStatus(resp.StatusCode, replaySafe):
			if last {
				return resp, nil
			}
			delay = c.backoff(attempt)
			if ra, ok := parseRetryAfter(resp.Header.Get("Retry-After"), time.Now()); ok {
				if ra > c.retry.MaxRetryAfter {
					return resp, nil
				}
				delay = ra
			}
			drainAndClose(resp.Body)
		default:
			return resp, nil
		}

		if err := sleep(ctx, delay); err != nil {
			return nil, err
		}
	}
}

func (c *Client) backoff(attempt int) time.Duration {
	d := c.retry.BaseDelay << (attempt - 1)
	if d <= 0 || (c.retry.MaxDelay > 0 && d > c.retry.MaxDelay) {
		d = c.retry.MaxDelay
	}
	if d > 0 {
		d += rand.N(d/5 + 1)
	}
	return d
}

func sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// retryableStatus: 429 and 503 are explicit "not processed, try later"
// rejections; any other 5xx may follow partial or complete processing.
func retryableStatus(status int, replaySafe bool) bool {
	switch {
	case status == http.StatusTooManyRequests || status == http.StatusServiceUnavailable:
		return true
	case status >= 500:
		return replaySafe
	}
	return false
}

// retryableError reports whether a transport error is worth retrying.
// Failed connection attempts (refused, dial timeout, temporary DNS failure)
// never reached the server and are always retryable. Dropped connections
// and timeouts after the request was written are ambiguous and retried only
// when replaySafe. TLS, DNS-not-found and URL errors are never retried.
func retryableError(err error, replaySafe bool) bool {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return !dnsErr.IsNotFound
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && (opErr.Op == "dial" || opErr.Op == "proxyconnect") {
		return true
	}
	if !replaySafe {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.As(err, &opErr) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

// parseRetryAfter parses delay-seconds or an HTTP date. Dates in the past
// yield 0. A delay too large for time.Duration saturates to the maximum so
// it is always over any cap rather than wrapping around.
func parseRetryAfter(v string, now time.Time) (time.Duration, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, false
	}
	if strings.Trim(v, "0123456789") == "" {
		secs, err := strconv.ParseUint(v, 10, 64)
		if err != nil || secs > uint64(math.MaxInt64/int64(time.Second)) {
			return time.Duration(math.MaxInt64), true
		}
		return time.Duration(secs) * time.Second, true
	}
	when, err := http.ParseTime(v)
	if err != nil {
		return 0, false
	}
	return max(when.Sub(now), 0), true
}

func drainAndClose(body io.ReadCloser) {
	_, _ = io.Copy(io.Discard, io.LimitReader(body, 64<<10))
	_ = body.Close()
}

// LimitReader returns a reader that yields at most max bytes of r and then
// fails with ErrResponseTooLarge if r has more. It is built on io.LimitReader
// reading one byte past the cap to detect overflow.
func LimitReader(r io.Reader, max int64) io.Reader {
	return &cappedReader{r: io.LimitReader(r, max+1), max: max}
}

type cappedReader struct {
	r    io.Reader
	max  int64
	read int64
}

func (c *cappedReader) Read(p []byte) (int, error) {
	if c.read > c.max {
		return 0, fmt.Errorf("%w (%d bytes)", ErrResponseTooLarge, c.max)
	}
	n, err := c.r.Read(p)
	c.read += int64(n)
	if c.read > c.max {
		return max(n-int(c.read-c.max), 0), fmt.Errorf("%w (%d bytes)", ErrResponseTooLarge, c.max)
	}
	return n, err
}

// ReadAll reads r fully, failing with ErrResponseTooLarge beyond max bytes.
func ReadAll(r io.Reader, max int64) ([]byte, error) {
	return io.ReadAll(LimitReader(r, max))
}
