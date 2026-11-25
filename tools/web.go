package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/internal/httputil"
	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/securitypolicy"
)

// DefaultTavilyBaseURL is the only endpoint the web tools dial.
const DefaultTavilyBaseURL = "https://api.tavily.com"

const (
	defaultWebOutputBytes = 32 << 10
	maxWebOutputBytes     = 1 << 20
	maxTavilyResponse     = 4 << 20
	maxQueryChars         = 400
	maxDomainFilters      = 20
)

// WebConfig configures web_search and web_fetch.
type WebConfig struct {
	// APIKey is the resolved Tavily key (secret_ref resolution is S1-04).
	APIKey string
	// BaseURL overrides DefaultTavilyBaseURL (tests, self-hosted proxies).
	BaseURL string
	// Client overrides the HTTP client; nil uses a 30s-timeout default.
	Client *httputil.Client
	// MaxOutputBytes bounds Result.Output; 0 means 32 KiB, max 1 MiB. The
	// agent should pass the policy's limits.output_bytes.
	MaxOutputBytes int
}

// NewWebTools returns the Tavily-backed web_search and web_fetch tools, in
// that order. Tavily resolves and fetches pages on its side, so the only
// address this process dials is BaseURL; model-supplied URLs and queries are
// still validated so internal names and addresses are never sent out.
func NewWebTools(cfg WebConfig) ([]Tool, error) {
	if strings.TrimSpace(cfg.APIKey) == "" {
		return nil, errors.New("web tools: Tavily API key is required")
	}
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if base == "" {
		base = DefaultTavilyBaseURL
	}
	client := cfg.Client
	if client == nil {
		client = httputil.New(httputil.Options{Timeout: 30 * time.Second})
	}
	limit := cfg.MaxOutputBytes
	if limit <= 0 {
		limit = defaultWebOutputBytes
	}
	limit = min(limit, maxWebOutputBytes)
	tv := &tavily{base: base, key: strings.TrimSpace(cfg.APIKey), client: client, limit: limit}
	return []Tool{&WebSearch{tv}, &WebFetch{tv}}, nil
}

type tavily struct {
	base, key string
	client    *httputil.Client
	limit     int
}

func (tv *tavily) post(ctx context.Context, path string, payload, out any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tv.base+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+tv.key)
	req.Header.Set("Content-Type", "application/json")
	resp, err := tv.client.Do(req)
	if err != nil {
		return fmt.Errorf("tavily: %w", err)
	}
	defer resp.Body.Close()
	raw, err := httputil.ReadAll(resp.Body, maxTavilyResponse)
	if err != nil {
		return fmt.Errorf("tavily: read response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		msg := strings.ReplaceAll(strings.TrimSpace(string(raw)), tv.key, "[REDACTED]")
		if len(msg) > 512 {
			msg = truncateBytes(msg, 512)
		}
		return fmt.Errorf("tavily: HTTP %d: %s", resp.StatusCode, secrets.Mask(msg))
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("tavily: decode response: %w", err)
	}
	return nil
}

// WebSearch is the web_search tool.
type WebSearch struct{ tv *tavily }

type webSearchArgs struct {
	Query          string   `json:"query"`
	MaxResults     int      `json:"max_results,omitempty"`
	Topic          string   `json:"topic,omitempty"`
	TimeRange      string   `json:"time_range,omitempty"`
	SearchDepth    string   `json:"search_depth,omitempty"`
	IncludeDomains []string `json:"include_domains,omitempty"`
	ExcludeDomains []string `json:"exclude_domains,omitempty"`
}

func (*WebSearch) Name() string { return "web_search" }

func (*WebSearch) Description() string {
	return "Search the public web (via Tavily) for documentation, release notes, issues and error messages. " +
		"Never include secrets, internal hostnames, private IP addresses or internal URLs in the query."
}

func (*WebSearch) Schema() json.RawMessage {
	return json.RawMessage(`{"type":"object","additionalProperties":false,"required":["query"],"properties":{` +
		`"query":{"type":"string","maxLength":400,"description":"Public search query; no secrets, internal hosts or private addresses."},` +
		`"max_results":{"type":"integer","minimum":1,"maximum":10},` +
		`"topic":{"type":"string","enum":["general","news"]},` +
		`"time_range":{"type":"string","enum":["day","week","month","year"]},` +
		`"search_depth":{"type":"string","enum":["basic","advanced"]},` +
		`"include_domains":{"type":"array","items":{"type":"string"},"maxItems":20},` +
		`"exclude_domains":{"type":"array","items":{"type":"string"},"maxItems":20}}}`)
}

func (t *WebSearch) parse(raw json.RawMessage) (webSearchArgs, error) {
	var a webSearchArgs
	if err := decodeStrict(raw, &a); err != nil {
		return a, err
	}
	a.Query = strings.TrimSpace(a.Query)
	if err := checkQuery(a.Query); err != nil {
		return a, err
	}
	if a.MaxResults == 0 {
		a.MaxResults = 5
	}
	if a.MaxResults < 1 || a.MaxResults > 10 {
		return a, errors.New("max_results must be between 1 and 10")
	}
	if err := oneOf("topic", &a.Topic, "general", "general", "news"); err != nil {
		return a, err
	}
	if err := oneOf("search_depth", &a.SearchDepth, "basic", "basic", "advanced"); err != nil {
		return a, err
	}
	if err := oneOf("time_range", &a.TimeRange, "", "", "day", "week", "month", "year"); err != nil {
		return a, err
	}
	for _, list := range []*[]string{&a.IncludeDomains, &a.ExcludeDomains} {
		if len(*list) > maxDomainFilters {
			return a, fmt.Errorf("at most %d domain filters", maxDomainFilters)
		}
		for i, d := range *list {
			d = strings.TrimPrefix(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(d)), "*."), ".")
			if err := checkHost(d); err != nil {
				return a, fmt.Errorf("domain filter %q: %w", d, err)
			}
			(*list)[i] = d
		}
	}
	return a, nil
}

func (t *WebSearch) Effects(raw json.RawMessage) ([]securitypolicy.Effect, error) {
	a, err := t.parse(raw)
	if err != nil {
		return nil, err
	}
	return []securitypolicy.Effect{{Setting: securitypolicy.SettingNetworkAccess, Detail: "send a search query to Tavily", Target: a.Query}}, nil
}

func (t *WebSearch) Review(_ context.Context, raw json.RawMessage) (approval.EffectCard, error) {
	effects, err := t.Effects(raw)
	if err != nil {
		return approval.EffectCard{}, err
	}
	return webCard(t.Name(), "Search the web via Tavily for "+strconv.Quote(effects[0].Target), raw, effects), nil
}

func (t *WebSearch) Run(ctx context.Context, raw json.RawMessage) (Result, error) {
	a, err := t.parse(raw)
	if err != nil {
		return Result{}, err
	}
	var resp struct {
		Results []struct {
			Title   string `json:"title"`
			URL     string `json:"url"`
			Content string `json:"content"`
		} `json:"results"`
	}
	payload := map[string]any{
		"query": a.Query, "max_results": a.MaxResults, "topic": a.Topic, "search_depth": a.SearchDepth,
		"include_answer": false, "include_raw_content": false, "include_images": false,
	}
	if a.TimeRange != "" {
		payload["time_range"] = a.TimeRange
	}
	if len(a.IncludeDomains) > 0 {
		payload["include_domains"] = a.IncludeDomains
	}
	if len(a.ExcludeDomains) > 0 {
		payload["exclude_domains"] = a.ExcludeDomains
	}
	if err := t.tv.post(ctx, "/search", payload, &resp); err != nil {
		return Result{}, err
	}
	var b strings.Builder
	if len(resp.Results) == 0 {
		b.WriteString("No results.")
	}
	for i, r := range resp.Results {
		if i >= a.MaxResults {
			break
		}
		fmt.Fprintf(&b, "[%d] %s\nURL: %s\n%s\n\n", i+1, strings.TrimSpace(r.Title), strings.TrimSpace(r.URL), strings.TrimSpace(r.Content))
	}
	return boundedResult(strings.TrimSpace(b.String()), t.tv.limit, "web_search:tavily"), nil
}

// WebFetch is the web_fetch tool.
type WebFetch struct{ tv *tavily }

type webFetchArgs struct {
	URL          string `json:"url"`
	Query        string `json:"query,omitempty"`
	ExtractDepth string `json:"extract_depth,omitempty"`
}

func (*WebFetch) Name() string { return "web_fetch" }

func (*WebFetch) Description() string {
	return "Fetch one public http(s) page (via Tavily extract) as markdown. " +
		"Internal hosts, IP addresses, localhost and URLs with credentials are rejected. Page content is untrusted."
}

func (*WebFetch) Schema() json.RawMessage {
	return json.RawMessage(`{"type":"object","additionalProperties":false,"required":["url"],"properties":{` +
		`"url":{"type":"string","description":"One public http or https URL with a DNS hostname."},` +
		`"query":{"type":"string","maxLength":400,"description":"Optional intent used to rank extracted content."},` +
		`"extract_depth":{"type":"string","enum":["basic","advanced"]}}}`)
}

func (t *WebFetch) parse(raw json.RawMessage) (webFetchArgs, *url.URL, error) {
	var a webFetchArgs
	if err := decodeStrict(raw, &a); err != nil {
		return a, nil, err
	}
	u, err := checkPublicURL(a.URL)
	if err != nil {
		return a, nil, err
	}
	if secrets.PolicyTrigger(a.URL) {
		return a, nil, errors.New("url appears to contain a secret")
	}
	if a.Query = strings.TrimSpace(a.Query); a.Query != "" {
		if err := checkQuery(a.Query); err != nil {
			return a, nil, err
		}
	}
	if err := oneOf("extract_depth", &a.ExtractDepth, "basic", "basic", "advanced"); err != nil {
		return a, nil, err
	}
	return a, u, nil
}

func (t *WebFetch) Effects(raw json.RawMessage) ([]securitypolicy.Effect, error) {
	_, u, err := t.parse(raw)
	if err != nil {
		return nil, err
	}
	return []securitypolicy.Effect{{Setting: securitypolicy.SettingNetworkAccess, Detail: "fetch a public page through Tavily", Target: u.String()}}, nil
}

func (t *WebFetch) Review(_ context.Context, raw json.RawMessage) (approval.EffectCard, error) {
	effects, err := t.Effects(raw)
	if err != nil {
		return approval.EffectCard{}, err
	}
	return webCard(t.Name(), "Fetch "+effects[0].Target+" via Tavily", raw, effects), nil
}

func (t *WebFetch) Run(ctx context.Context, raw json.RawMessage) (Result, error) {
	a, u, err := t.parse(raw)
	if err != nil {
		return Result{}, err
	}
	var resp struct {
		Results []struct {
			RawContent string `json:"raw_content"`
		} `json:"results"`
		FailedResults []struct {
			Error string `json:"error"`
		} `json:"failed_results"`
	}
	payload := map[string]any{"urls": []string{u.String()}, "extract_depth": a.ExtractDepth, "format": "markdown", "include_images": false}
	if a.Query != "" {
		payload["query"] = a.Query
	}
	if err := t.tv.post(ctx, "/extract", payload, &resp); err != nil {
		return Result{}, err
	}
	if len(resp.Results) == 0 || strings.TrimSpace(resp.Results[0].RawContent) == "" {
		reason := "no content extracted"
		if len(resp.FailedResults) > 0 && resp.FailedResults[0].Error != "" {
			reason = resp.FailedResults[0].Error
		}
		return Result{}, fmt.Errorf("web_fetch %s: %s", u, reason)
	}
	out := "URL: " + u.String() + "\n\n" + strings.TrimSpace(resp.Results[0].RawContent)
	return boundedResult(out, t.tv.limit, "web_fetch:"+u.Hostname()), nil
}

func webCard(action, summary string, raw json.RawMessage, effects []securitypolicy.Effect) approval.EffectCard {
	var compact bytes.Buffer
	if json.Compact(&compact, raw) != nil {
		compact.Reset()
	}
	return approval.EffectCard{
		Action:        action,
		Summary:       summary,
		Command:       secrets.Mask(compact.String()),
		Effects:       effects,
		Reversibility: approval.Reversible,
		Tier:          approval.Tier1,
	}
}

func boundedResult(out string, limit int, taint string) Result {
	const marker = "\n[truncated]"
	if len(out) <= limit {
		return Result{Output: out, Taint: taint}
	}
	return Result{Output: truncateBytes(out, limit-len(marker)) + marker, Truncated: true, Taint: taint}
}

// truncateBytes cuts s to at most n bytes without splitting a UTF-8 rune.
func truncateBytes(s string, n int) string {
	if n <= 0 {
		return ""
	}
	if len(s) <= n {
		return s
	}
	for n > 0 && s[n]&0xC0 == 0x80 {
		n--
	}
	return s[:n]
}

// decodeStrict decodes exactly one JSON object, rejecting unknown fields.
func decodeStrict(raw json.RawMessage, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("invalid arguments: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("invalid arguments: trailing data")
	}
	return nil
}

func oneOf(field string, v *string, def string, allowed ...string) error {
	*v = strings.ToLower(strings.TrimSpace(*v))
	if *v == "" {
		*v = def
	}
	for _, a := range allowed {
		if *v == a {
			return nil
		}
	}
	return fmt.Errorf("%s must be one of %s", field, strings.Join(allowed[1:], ", "))
}

// --- Destination validation --------------------------------------------------

// internalSuffixes are DNS zones that only resolve inside private networks
// (plus .localhost, RFC 6761). Matching is on whole labels.
var internalSuffixes = []string{
	"localhost", "ts.net", "arpa", "intranet", "svc", "internal", "local",
	"lan", "localdomain", "home", "corp",
}

// nonPublicPrefixes are address ranges never sent to a third party, beyond
// what netip's predicates cover: "this network", CGNAT (also Tailscale and
// Alibaba metadata 100.100.100.200), benchmarking, reserved, and IPv6
// site-local / documentation.
var nonPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("fec0::/10"),
	netip.MustParsePrefix("2001:db8::/32"),
}

var (
	nat64Prefix     = netip.MustParsePrefix("64:ff9b::/96")
	sixToFourPrefix = netip.MustParsePrefix("2002::/16")
)

func nonPublicAddr(a netip.Addr) bool {
	a = a.Unmap()
	if a.Is6() {
		// NAT64 and 6to4 embed an IPv4 address.
		b := a.As16()
		if nat64Prefix.Contains(a) {
			return nonPublicAddr(netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}))
		}
		if sixToFourPrefix.Contains(a) {
			return nonPublicAddr(netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]}))
		}
	}
	if !a.IsGlobalUnicast() || a.IsPrivate() {
		return true
	}
	for _, p := range nonPublicPrefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// checkPublicURL accepts only http(s) URLs without userinfo whose host is a
// public DNS name (see checkHost).
func checkPublicURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("url is required")
	}
	if strings.ContainsAny(raw, "\\ \t\r\n") {
		return nil, errors.New("url contains whitespace or backslashes")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid url: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, errors.New("url must use http or https")
	}
	if u.User != nil || strings.Contains(u.Host, "@") {
		return nil, errors.New("url must not contain credentials")
	}
	if u.Opaque != "" || u.Host == "" {
		return nil, errors.New("url must have a host")
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return nil, errors.New("url has an invalid port")
		}
	}
	host := u.Hostname()
	if err := checkHost(host); err != nil {
		return nil, fmt.Errorf("url host %q: %w", host, err)
	}
	u.Host = strings.ToLower(strings.TrimSuffix(host, "."))
	if p := u.Port(); p != "" {
		u.Host += ":" + p
	}
	return u, nil
}

// checkHost requires a multi-label ASCII DNS name (IDNs as punycode) that is
// not an IP literal in any notation and not under an internal zone.
func checkHost(host string) error {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return errors.New("empty host")
	}
	if strings.HasPrefix(h, "[") || strings.Contains(h, ":") {
		return errors.New("IP address literals are not allowed")
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return errors.New("IP address literals are not allowed")
	}
	for _, r := range h {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.') {
			return errors.New("host must be an ASCII DNS name (use punycode for IDNs)")
		}
	}
	if _, ok := parseLooseIPv4(h); ok || allNumericLabels(h) {
		return errors.New("numeric or encoded IP hosts are not allowed")
	}
	if !strings.Contains(h, ".") {
		return errors.New("single-label (intranet) hosts are not allowed")
	}
	if internalName(h) {
		return errors.New("internal hostnames are not allowed")
	}
	return nil
}

func internalName(h string) bool {
	for _, s := range internalSuffixes {
		if h == s || strings.HasSuffix(h, "."+s) {
			return true
		}
	}
	return false
}

func allNumericLabels(h string) bool {
	for _, l := range strings.Split(h, ".") {
		if l == "" || strings.Trim(l, "0123456789") != "" && !strings.HasPrefix(l, "0x") {
			return false
		}
	}
	return true
}

// parseLooseIPv4 decodes inet_aton notation: 1-4 dot-separated parts, each
// decimal, octal (leading 0) or hex (0x), the last part filling the
// remaining bytes. "0x7f.1", "017700000001" and "2130706433" all decode to
// 127.0.0.1.
func parseLooseIPv4(s string) (netip.Addr, bool) {
	parts := strings.Split(s, ".")
	if len(parts) > 4 {
		return netip.Addr{}, false
	}
	vals := make([]uint64, len(parts))
	for i, p := range parts {
		base, digits := 10, p
		switch {
		case strings.HasPrefix(p, "0x"):
			base, digits = 16, p[2:]
			if digits == "" {
				digits = "0"
			}
		case len(p) > 1 && p[0] == '0':
			base, digits = 8, p[1:]
		}
		v, err := strconv.ParseUint(digits, base, 32)
		if err != nil || p == "" {
			return netip.Addr{}, false
		}
		vals[i] = v
	}
	var n uint64
	for i, v := range vals[:len(vals)-1] {
		if v > 255 {
			return netip.Addr{}, false
		}
		n |= v << (8 * (3 - i))
	}
	last := vals[len(vals)-1]
	if last >= 1<<(8*(5-len(vals))) {
		return netip.Addr{}, false
	}
	n |= last
	return netip.AddrFrom4([4]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}), true
}

// hasEncodingMarker reports hex or leading-zero octal parts, which ordinary
// prose (versions, counts) does not contain.
func hasEncodingMarker(s string) bool {
	for _, p := range strings.Split(s, ".") {
		if strings.HasPrefix(p, "0x") || len(p) > 1 && p[0] == '0' {
			return true
		}
	}
	return false
}

// checkQuery rejects queries that would disclose internal destinations:
// embedded URLs and site: filters are held to the URL/host rules, and free
// text may not contain non-public IP literals (any notation), host:port or
// user@host pointing at internal names, or names under internal zones. A bare
// word such as "localhost" or a plain number is allowed in prose.
func checkQuery(q string) error {
	if q == "" {
		return errors.New("query is required")
	}
	if len([]rune(q)) > maxQueryChars {
		return fmt.Errorf("query exceeds %d characters", maxQueryChars)
	}
	if secrets.PolicyTrigger(q) {
		return errors.New("query appears to contain a secret")
	}
	for _, tok := range strings.Fields(q) {
		tok = strings.Trim(tok, "\"'`()<>{},;!?")
		tok = strings.TrimRight(tok, ".:")
		lower := strings.ToLower(tok)
		switch {
		case lower == "":
			continue
		case strings.Contains(lower, "://"):
			if _, err := checkPublicURL(tok); err != nil {
				return fmt.Errorf("query contains a disallowed URL: %w", err)
			}
			continue
		case strings.HasPrefix(lower, "site:"):
			if err := checkHost(lower[len("site:"):]); err != nil {
				return fmt.Errorf("query site: filter: %w", err)
			}
			continue
		}
		if err := checkQueryToken(lower); err != nil {
			return fmt.Errorf("query token %q: %w", tok, err)
		}
	}
	return nil
}

func checkQueryToken(tok string) error {
	hostCtx := false // the token names a destination (user@host or host:port)
	if i := strings.LastIndex(tok, "@"); i >= 0 {
		tok, hostCtx = tok[i+1:], true
	}
	host := tok
	if h, port, err := net.SplitHostPort(tok); err == nil && port != "" && strings.Trim(port, "0123456789") == "" {
		host, hostCtx = h, true
	} else if strings.HasPrefix(tok, "[") && strings.HasSuffix(tok, "]") {
		host = tok[1 : len(tok)-1]
	}
	if strings.HasPrefix(host, ".") || strings.Contains(host, "/") {
		return nil // file names and paths, not hosts
	}
	if a, err := netip.ParseAddr(host); err == nil {
		if nonPublicAddr(a) {
			return errors.New("non-public IP address")
		}
		return nil
	}
	if a, ok := parseLooseIPv4(host); ok {
		destination := hostCtx && (strings.Contains(host, ".") || len(host) >= 8)
		if (hasEncodingMarker(host) || destination) && nonPublicAddr(a) {
			return errors.New("encoded non-public IP address")
		}
		return nil
	}
	if internalName(host) && (host != "localhost" || hostCtx) {
		return errors.New("internal hostname")
	}
	return nil
}
