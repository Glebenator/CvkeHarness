// Checks provider API keys against provider-specific endpoints and reports a masked result.

package connection

import (
	"cmp"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/glebenator/cvkeharness/internal/httputil"
	"github.com/glebenator/cvkeharness/internal/secrets"
)

type CheckResult struct {
	State  State
	Models []string
	Detail string
}

const (
	maxModelListBytes = 8 << 20
	maxErrorBodyBytes = 64 << 10
	maxDetailRunes    = 120
	anthropicVersion  = "2023-06-01"
	redactedKey       = "REDACTED"
	modelListTooLarge = "model list too large (over 8 MiB)"
)

var checkTimeout = 10 * time.Second

var checkEndpoints = map[string]string{
	"openai":     "https://api.openai.com/v1",
	"anthropic":  "https://api.anthropic.com/v1",
	"openrouter": "https://openrouter.ai/api/v1",
}

var checkClient = httputil.New(httputil.Options{
	Retry:     httputil.RetryPolicy{MaxAttempts: 1},
	Redirects: httputil.RedirectNone,
})

type checker struct {
	parent context.Context
	ctx    context.Context
	key    string
}

type reply struct {
	status   int
	body     []byte
	tooLarge bool
}

func Check(ctx context.Context, p Provider, baseURL, key string) CheckResult {
	var rawBase string
	switch p.ID {
	case "openai":
		rawBase = cmp.Or(strings.TrimSpace(baseURL), checkEndpoints["openai"])
	case "anthropic", "openrouter":
		rawBase = checkEndpoints[p.ID]
	case "lmstudio":
		rawBase = cmp.Or(strings.TrimSpace(baseURL), p.DefaultBaseURL)
	default:
		return CheckResult{State: SavedNotChecked, Detail: "no key check for this provider"}
	}
	if p.Keyless {
		key = ""
	} else if strings.TrimSpace(key) == "" {
		return CheckResult{State: NotSetUp, Detail: "no key"}
	} else {
		secrets.RegisterLiteral(key)
	}
	base, ok := parseBase(rawBase)
	if !ok {
		return CheckResult{State: SavedNotChecked, Detail: "base URL is not valid"}
	}

	cctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	c := &checker{parent: ctx, ctx: cctx, key: key}
	if ctx.Err() != nil {
		return c.failure(base.Host, ctx.Err())
	}

	header := http.Header{}
	switch p.ID {
	case "openai":
		header.Set("Authorization", "Bearer "+key)
	case "anthropic":
		header.Set("x-api-key", key)
		header.Set("anthropic-version", anthropicVersion)
	case "openrouter":
		header.Set("Authorization", "Bearer "+key)
		return c.openRouter(base, header)
	}
	return c.modelList(p.ID, base, header)
}

func parseBase(raw string) (*url.URL, bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Opaque != "" || u.Hostname() == "" {
		return nil, false
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
	default:
		return nil, false
	}
	u.Fragment, u.RawFragment = "", ""
	return u, true
}

func endpoint(base *url.URL, elem string) *url.URL {
	u := *base
	u.Path = strings.TrimRight(u.Path, "/") + "/" + elem
	if u.RawPath != "" {
		u.RawPath = strings.TrimRight(u.RawPath, "/") + "/" + elem
	}
	return &u
}

func (c *checker) modelList(providerID string, base *url.URL, header http.Header) CheckResult {
	target := endpoint(base, "models")
	if providerID == "anthropic" {
		q := target.Query()
		q.Set("limit", "1000")
		target.RawQuery = q.Encode()
	}
	r, err := c.get(target, header, maxModelListBytes)
	if err != nil {
		return c.failure(target.Host, err)
	}
	if !success(r.status) {
		return c.statusResult(target.Host, r)
	}
	if r.tooLarge {
		return CheckResult{State: KeyWorks, Detail: modelListTooLarge}
	}
	ids, err := parseModelIDs(r.body)
	if err != nil {
		return CheckResult{State: SavedNotChecked, Detail: err.Error()}
	}
	return CheckResult{State: KeyWorks, Models: ChatModels(providerID, ids)}
}

func (c *checker) openRouter(base *url.URL, header http.Header) CheckResult {
	keyURL := endpoint(base, "key")
	r, err := c.get(keyURL, header, maxErrorBodyBytes)
	if err != nil {
		return c.failure(keyURL.Host, err)
	}
	if !success(r.status) {
		return c.statusResult(keyURL.Host, r)
	}

	modelsURL := endpoint(base, "models")
	r, err = c.get(modelsURL, nil, maxModelListBytes)
	switch {
	case err != nil && c.parent.Err() != nil:
		return c.failure(modelsURL.Host, err)
	case err != nil:
		return CheckResult{State: KeyWorks, Detail: c.wrap("model list unavailable", c.reason(err))}
	case !success(r.status):
		return CheckResult{State: KeyWorks, Detail: c.wrap("model list unavailable", c.statusText(r))}
	case r.tooLarge:
		return CheckResult{State: KeyWorks, Detail: modelListTooLarge}
	}
	ids, err := parseModelIDs(r.body)
	if err != nil {
		return CheckResult{State: KeyWorks, Detail: c.wrap("model list unavailable", err.Error())}
	}
	return CheckResult{State: KeyWorks, Models: ChatModels("openrouter", ids)}
}

func success(status int) bool {
	return status >= 200 && status <= 299
}

func (c *checker) get(target *url.URL, header http.Header, limit int64) (reply, error) {
	req, err := http.NewRequestWithContext(c.ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return reply{}, err
	}
	for name, values := range header {
		req.Header[name] = values
	}
	req.Header.Set("Accept", "application/json")
	resp, err := checkClient.Do(req)
	if err != nil {
		return reply{}, err
	}
	defer resp.Body.Close()

	r := reply{status: resp.StatusCode}
	ok := success(r.status)
	if !ok {
		limit = maxErrorBodyBytes
	}
	body, err := httputil.ReadAll(resp.Body, limit)
	switch {
	case errors.Is(err, httputil.ErrResponseTooLarge):
		r.tooLarge = true
	case err != nil && ok:
		return reply{}, err
	case err == nil:
		r.body = body
	}
	return r, nil
}

func (c *checker) statusResult(host string, r reply) CheckResult {
	switch {
	case r.status >= 300 && r.status <= 399:
		return CheckResult{State: Unreachable, Detail: c.wrap(host, "redirected; check the base URL")}
	case r.status == http.StatusUnauthorized || r.status == http.StatusForbidden:
		return CheckResult{State: Rejected, Detail: c.detail(c.statusText(r))}
	case r.status == http.StatusTooManyRequests:
		return CheckResult{State: KeyWorks, Detail: c.detail(c.statusText(r))}
	case r.status >= 500:
		return CheckResult{State: Unreachable, Detail: c.wrap(host, c.statusText(r))}
	default:
		return CheckResult{State: SavedNotChecked, Detail: c.detail(c.statusText(r))}
	}
}

func (c *checker) statusText(r reply) string {
	msg := errorMessage(r.body)
	if msg == "" {
		msg = http.StatusText(r.status)
	}
	return strings.TrimSpace(strconv.Itoa(r.status) + " " + msg)
}

func errorMessage(body []byte) string {
	var envelope struct {
		Error json.RawMessage `json:"error"`
	}
	if len(body) == 0 || json.Unmarshal(body, &envelope) != nil || len(envelope.Error) == 0 {
		return ""
	}
	var text string
	if json.Unmarshal(envelope.Error, &text) == nil {
		return text
	}
	var obj struct {
		Message string `json:"message"`
	}
	if json.Unmarshal(envelope.Error, &obj) == nil {
		return obj.Message
	}
	return ""
}

func (c *checker) failure(host string, err error) CheckResult {
	return CheckResult{State: Unreachable, Detail: c.wrap(host, c.reason(err))}
}

func (c *checker) reason(err error) string {
	timedOut := "timed out after " + checkTimeout.String()
	switch {
	case errors.Is(c.parent.Err(), context.Canceled):
		return "check was cancelled"
	case c.parent.Err() != nil:
		return "timed out"
	case errors.Is(c.ctx.Err(), context.DeadlineExceeded):
		return timedOut
	case errors.Is(err, httputil.ErrRedirectRefused):
		return "redirected; check the base URL"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection refused"
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		if dnsErr.IsNotFound {
			return "host not found"
		}
		return "name lookup failed"
	}
	var certErr *tls.CertificateVerificationError
	if errors.As(err, &certErr) {
		return "certificate not trusted"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return timedOut
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Op == "dial" {
		return "could not connect"
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		err = urlErr.Err
	}
	return err.Error()
}

func (c *checker) wrap(prefix, reason string) string {
	head := c.scrub(prefix)
	budget := max(maxDetailRunes-utf8.RuneCountInString(head)-3, 16)
	return truncateRunes(head+" ("+truncateRunes(c.scrub(reason), budget)+")", maxDetailRunes)
}

func (c *checker) detail(s string) string {
	return truncateRunes(c.scrub(s), maxDetailRunes)
}

func (c *checker) scrub(s string) string {
	s = c.redactKey(s)
	s = strings.Map(func(r rune) rune {
		if r == utf8.RuneError || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	return secrets.Mask(c.redactKey(s))
}

func (c *checker) redactKey(s string) string {
	if c.key == "" {
		return s
	}
	return strings.ReplaceAll(s, c.key, redactedKey)
}

func truncateRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	runes := []rune(s)
	return strings.TrimSpace(string(runes[:n-1])) + "…"
}
