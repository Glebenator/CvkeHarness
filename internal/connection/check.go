// Checks provider API keys against provider-specific endpoints and reports a masked result.

package connection

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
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
	maxModelListBytes   = 8 << 20
	maxErrorBodyBytes   = 64 << 10
	maxDetailRunes      = 120
	anthropicVersion    = "2023-06-01"
	redactedKey         = "REDACTED"
	modelListTooLarge   = "model list too large (over 8 MiB)"
	modelListUnreadable = "model list unreadable"
	redirectedReason    = "redirected; check the base URL"
)

var checkTimeout = 10 * time.Second

var checkEndpoints = map[string]string{
	"openai":     "https://api.openai.com/v1",
	"anthropic":  "https://api.anthropic.com/v1",
	"openrouter": "https://openrouter.ai/api/v1",
}

var checkClient = newCheckClient(nil)

var errRedirected = errors.New("redirected")

func newCheckClient(roots *x509.CertPool) *httputil.Client {
	return httputil.New(httputil.Options{
		Retry:     httputil.RetryPolicy{MaxAttempts: 1},
		Redirects: httputil.RedirectNone,
		Transport: refuseRedirects{next: singleShotTransport(roots)},
	})
}

func singleShotTransport(roots *x509.CertPool) *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.DisableKeepAlives = true
	t.ForceAttemptHTTP2 = false
	t.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	t.TLSClientConfig = &tls.Config{RootCAs: roots, NextProtos: []string{"http/1.1"}}
	return t
}

type refuseRedirects struct{ next http.RoundTripper }

func (r refuseRedirects) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := r.next.RoundTrip(req)
	if err == nil && resp.StatusCode >= 300 && resp.StatusCode <= 399 {
		_ = resp.Body.Close()
		return nil, errRedirected
	}
	return resp, err
}

func redirected(err error) bool {
	return errors.Is(err, errRedirected) || errors.Is(err, httputil.ErrRedirectRefused)
}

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
	c := &checker{parent: ctx, key: key}
	var rawBase string
	switch p.ID {
	case "openai":
		rawBase = cmp.Or(strings.TrimSpace(baseURL), checkEndpoints["openai"])
	case "anthropic", "openrouter":
		rawBase = checkEndpoints[p.ID]
	case "lmstudio", "ollama":
		rawBase = cmp.Or(strings.TrimSpace(baseURL), p.DefaultBaseURL)
	default:
		return CheckResult{State: SavedNotChecked, Detail: c.detail("no key check for this provider")}
	}
	if p.Keyless {
		key, c.key = "", ""
	} else if strings.TrimSpace(key) == "" {
		return CheckResult{State: NotSetUp, Detail: "no key"}
	} else {
		secrets.RegisterLiteral(key)
	}
	base, ok := parseBase(rawBase)
	if !ok {
		return CheckResult{State: SavedNotChecked, Detail: c.detail("base URL is not valid")}
	}

	cctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	c.ctx = cctx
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
	if err != nil || u.Opaque != "" || u.User != nil || u.Hostname() == "" {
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
		return CheckResult{State: KeyWorks, Detail: c.detail(modelListTooLarge)}
	}
	ids, ok := parseModelIDs(r.body)
	if !ok {
		return CheckResult{State: KeyWorks, Detail: c.detail(modelListUnreadable)}
	}
	return CheckResult{State: KeyWorks, Models: c.listed(providerID, ids)}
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
	case err != nil && (c.parent.Err() != nil || redirected(err)):
		return c.failure(modelsURL.Host, err)
	case err != nil:
		return CheckResult{State: KeyWorks, Detail: c.wrap("model list unavailable", c.reason(err))}
	case !success(r.status):
		return CheckResult{State: KeyWorks, Detail: c.wrap("model list unavailable", c.statusText(r))}
	case r.tooLarge:
		return CheckResult{State: KeyWorks, Detail: c.detail(modelListTooLarge)}
	}
	ids, ok := parseModelIDs(r.body)
	if !ok {
		return CheckResult{State: KeyWorks, Detail: c.detail(modelListUnreadable)}
	}
	return CheckResult{State: KeyWorks, Models: c.listed("openrouter", ids)}
}

func (c *checker) listed(providerID string, ids []string) []string {
	kept := make([]string, 0, len(ids))
	for _, id := range ids {
		if (c.key != "" && strings.Contains(id, c.key)) || secrets.Mask(id) != id {
			continue
		}
		kept = append(kept, id)
	}
	return ChatModels(providerID, kept)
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
	case err != nil && c.ctx.Err() != nil:
		return reply{}, err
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
	case redirected(err):
		return redirectedReason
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
	fields := strings.Fields(s)
	for i, f := range fields {
		if maskRun(f) || c.sharesKeyEdge(f) {
			fields[i] = redactedKey
		}
	}
	return secrets.Mask(c.redactKey(strings.Join(fields, " ")))
}

const (
	minMaskRun = 3
	keyEdgeLen = 4
)

func maskRun(tok string) bool {
	run := 0
	for _, r := range tok {
		if r != '*' && r != '•' {
			run = 0
			continue
		}
		if run++; run >= minMaskRun {
			return true
		}
	}
	return false
}

func (c *checker) sharesKeyEdge(tok string) bool {
	key := strings.TrimSpace(c.key)
	if len(key) < keyEdgeLen {
		return false
	}
	core := strings.Trim(tok, "\"'`.,;:!?()[]{}<>")
	return len(core) >= keyEdgeLen && (strings.HasPrefix(core, key[:keyEdgeLen]) || strings.HasSuffix(core, key[len(key)-keyEdgeLen:]))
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
