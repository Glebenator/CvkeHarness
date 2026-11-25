package httputil

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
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
}

// Client is an http.Client wrapper that retries 429, 5xx and transient
// network failures with context-aware backoff. It never logs requests, so
// credentials in headers cannot leak through it.
type Client struct {
	http  *http.Client
	retry RetryPolicy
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
	return &Client{http: &http.Client{Timeout: opts.Timeout, Transport: transport}, retry: retry}
}

// Do sends req, retrying retryable failures. A request with a body is only
// retried when req.GetBody is set (http.NewRequest sets it for bytes,
// strings and bytes.Buffer readers); each retry sends a fresh copy so the
// full payload is re-sent. When retries are exhausted on a retryable status
// the last response is returned unread so the caller can surface its error
// body. Backoff waits end early with ctx.Err() when req's context is done.
func (c *Client) Do(req *http.Request) (*http.Response, error) {
	ctx := req.Context()
	rewindable := req.Body == nil || req.Body == http.NoBody || req.GetBody != nil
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
			if last || !transient(err) {
				return nil, err
			}
			delay = c.backoff(attempt)
		case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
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

// transient reports whether a transport error is worth retrying: dropped or
// refused connections and timeouts, but not TLS, DNS-not-found or URL errors.
func transient(err error) bool {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return !dnsErr.IsNotFound
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

// parseRetryAfter parses delay-seconds or an HTTP date. Dates in the past
// yield 0.
func parseRetryAfter(v string, now time.Time) (time.Duration, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, false
	}
	if secs, err := strconv.Atoi(v); err == nil {
		if secs < 0 {
			return 0, false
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
