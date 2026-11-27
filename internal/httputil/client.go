// Implements the retrying HTTP client, redirect policy checks, Retry-After parsing, and size caps.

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

const MaxProviderResponseBytes = 16 << 20

var ErrResponseTooLarge = errors.New("response exceeds size cap")

type RetryPolicy struct {
	MaxAttempts   int
	BaseDelay     time.Duration
	MaxDelay      time.Duration
	MaxRetryAfter time.Duration
}

func DefaultRetryPolicy() RetryPolicy {
	return RetryPolicy{MaxAttempts: 3, BaseDelay: time.Second, MaxDelay: 10 * time.Second, MaxRetryAfter: 30 * time.Second}
}

type Options struct {
	Timeout               time.Duration
	ResponseHeaderTimeout time.Duration
	Retry                 RetryPolicy
	Transport             http.RoundTripper
	Redirects             RedirectPolicy
	ReplaySafe            bool
}

type RedirectPolicy int

const (
	RedirectNone RedirectPolicy = iota
	RedirectSameOrigin
)

var ErrRedirectRefused = errors.New("redirect refused")

type replaySafeKey struct{}

func WithReplaySafe(ctx context.Context, safe bool) context.Context {
	return context.WithValue(ctx, replaySafeKey{}, safe)
}

type Client struct {
	http       *http.Client
	retry      RetryPolicy
	replaySafe bool
}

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
		return true
	}
	return c.replaySafe
}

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

func retryableStatus(status int, replaySafe bool) bool {
	switch {
	case status == http.StatusTooManyRequests:
		return true
	case status >= 500:
		return replaySafe
	}
	return false
}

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

func ReadAll(r io.Reader, max int64) ([]byte, error) {
	return io.ReadAll(LimitReader(r, max))
}
