package tools

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/internal/httputil"
	"github.com/glebenator/cvkeharness/securitypolicy"
)

func TestCheckPublicURL(t *testing.T) {
	cases := []struct {
		url string
		ok  bool
	}{
		{"https://example.com/docs?q=1", true},
		{"http://Docs.Example.COM.:8080/x", true},
		{"https://xn--bcher-kva.de/", true},
		// IP literals, public or not.
		{"http://8.8.8.8/", false},
		{"http://127.0.0.1/", false},
		{"http://10.0.0.5:8080/admin", false},
		{"http://169.254.169.254/latest/meta-data", false},
		{"http://100.64.1.1/", false},
		{"http://[::1]/", false},
		{"http://[fe80::1%25eth0]/", false},
		{"http://[fd00:ec2::254]/", false},
		{"http://[::ffff:127.0.0.1]/", false},
		{"http://[2606:4700::1111]/", false},
		// Encoded IPv4.
		{"http://0x7f.1/", false},
		{"http://0x7f000001/", false},
		{"http://017700000001/", false},
		{"http://2130706433/", false},
		{"http://0177.0.0.1/", false},
		{"http://127.1/", false},
		// Internal names.
		{"http://localhost/", false},
		{"http://LOCALHOST./", false},
		{"http://app.localhost/", false},
		{"http://intranet/", false},
		{"http://box.tail1234.ts.net/", false},
		{"http://1.0.0.127.in-addr.arpa/", false},
		{"http://wiki.corp.intranet/", false},
		{"http://api.default.svc/", false},
		{"http://metadata.google.internal/", false},
		{"http://printer.local/", false},
		{"http://nas.lan/", false},
		{"http://%6c%6fcalhost/", false},
		{"http://ｌｏｃａｌｈｏｓｔ/", false},
		// Scheme, userinfo and parser differentials.
		{"ftp://example.com/", false},
		{"file:///etc/passwd", false},
		{"https://user:pw@example.com/", false},
		{"https://example.com@10.0.0.1/", false},
		{`http://example.com\@10.0.0.1/`, false},
		{"https:///nohost", false},
		{"example.com", false},
	}
	for _, tc := range cases {
		_, err := checkPublicURL(tc.url)
		if (err == nil) != tc.ok {
			t.Errorf("checkPublicURL(%q) err = %v, want ok=%v", tc.url, err, tc.ok)
		}
	}
}

func TestCheckQuery(t *testing.T) {
	cases := []struct {
		query string
		ok    bool
	}{
		{"nginx 502 bad gateway upstream timeout", true},
		{"kubernetes 1.29 release notes", true},
		{"Android 10.0 adb over wifi", true},
		{"what is 8.8.8.8", true},
		{"site:docs.docker.com compose healthcheck", true},
		{"max value 2147483647 int32", true},
		{"how to configure nginx localhost proxy_pass", true},
		{"error 0xc0000005 windows", true},
		// Private IPv4/IPv6 literals.
		{"why is 10.0.0.12 unreachable", false},
		{"ssh 192.168.1.20 permission denied", false},
		{"curl 127.0.0.1:9200 refused", false},
		{"tailscale peer 100.101.102.103", false},
		{"metadata 169.254.169.254 token", false},
		{"connect [::1]:5432 failed", false},
		{"fe80::1%eth0 neighbor", false},
		{"fd12:3456:789a::1 route", false},
		// Encoded IPs.
		{"open 0x7f.1 port", false},
		{"ping 017700000001", false},
		{"ping 0177.0.0.1", false},
		{"http://2130706433/ login", false},
		{"2130706433:8080 dashboard", false},
		// Internal hosts and TLDs.
		{"db01.prod.internal connection reset", false},
		{"grafana.monitoring.svc dashboards", false},
		{"node.tail1234.ts.net ssh", false},
		{"printer.local driver", false},
		{"nas.lan smb", false},
		{"intranet.corp.intranet wiki", false},
		{"1.0.0.10.in-addr.arpa PTR", false},
		{"localhost:3000 blank page", false},
		{"site:localhost", false},
		{"site:10.0.0.1", false},
		{"see https://admin@example.com/", false},
		{"see http://jenkins.internal/job/x", false},
		{"bob@build.internal email bounce", false},
		{"", false},
		{strings.Repeat("a", 401), false},
	}
	for _, tc := range cases {
		err := checkQuery(tc.query)
		if (err == nil) != tc.ok {
			t.Errorf("checkQuery(%q) err = %v, want ok=%v", tc.query, err, tc.ok)
		}
	}
}

type tavilyFake struct {
	mu     sync.Mutex
	path   string
	auth   string
	body   map[string]any
	status int
	reply  string
}

func (f *tavilyFake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.path, f.auth, f.body = r.URL.Path, r.Header.Get("Authorization"), nil
	_ = json.Unmarshal(raw, &f.body)
	status, reply := f.status, f.reply
	f.mu.Unlock()
	if status == 0 {
		status = 200
	}
	w.WriteHeader(status)
	_, _ = io.WriteString(w, reply)
}

func newWebTools(t *testing.T, f *tavilyFake, maxOut int) (Tool, Tool) {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	tools, err := NewWebTools(WebConfig{
		APIKey:         "tvly-test",
		BaseURL:        srv.URL,
		Client:         httputil.New(httputil.Options{Retry: httputil.RetryPolicy{MaxAttempts: 1}}),
		MaxOutputBytes: maxOut,
	})
	if err != nil {
		t.Fatal(err)
	}
	return tools[0], tools[1]
}

func TestWebSearchRun(t *testing.T) {
	f := &tavilyFake{reply: `{"query":"q","results":[{"title":"Docs","url":"https://example.com/a","content":"snippet one"},{"title":"Two","url":"https://example.org/b","content":"snippet two"}]}`}
	search, _ := newWebTools(t, f, 0)
	if search.Name() != "web_search" {
		t.Fatalf("name = %s", search.Name())
	}
	args := json.RawMessage(`{"query":"nginx 502","max_results":2,"include_domains":["nginx.org"]}`)
	effects, err := search.Effects(args)
	if err != nil {
		t.Fatal(err)
	}
	if len(effects) != 1 || effects[0].Setting != securitypolicy.SettingNetworkAccess || effects[0].Target != "nginx 502" {
		t.Fatalf("effects = %+v", effects)
	}
	res, err := search.Run(context.Background(), args)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Output, "snippet two") || !strings.Contains(res.Output, "https://example.com/a") || res.Taint != "web_search:tavily" || res.Truncated {
		t.Fatalf("result = %+v", res)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.path != "/search" || f.auth != "Bearer tvly-test" || f.body["query"] != "nginx 502" || f.body["max_results"] != float64(2) || f.body["time_range"] != nil {
		t.Fatalf("request path=%s auth=%s body=%v", f.path, f.auth, f.body)
	}
}

func TestWebFetchRunAndTruncation(t *testing.T) {
	long := strings.Repeat("é", 2000) // 4000 bytes
	f := &tavilyFake{reply: `{"results":[{"url":"https://example.com/p","raw_content":"` + long + `"}]}`}
	_, fetch := newWebTools(t, f, 1024)
	args := json.RawMessage(`{"url":"https://Example.com/p"}`)
	effects, err := fetch.Effects(args)
	if err != nil || effects[0].Target != "https://example.com/p" {
		t.Fatalf("effects = %+v, %v", effects, err)
	}
	res, err := fetch.Run(context.Background(), args)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Truncated || len(res.Output) > 1024 || !strings.HasPrefix(res.Output, "URL: https://example.com/p") || res.Taint != "web_fetch:example.com" {
		t.Fatalf("result = %d bytes, truncated=%v taint=%q", len(res.Output), res.Truncated, res.Taint)
	}
	if !utf8.ValidString(res.Output) {
		t.Fatal("truncation split a UTF-8 sequence")
	}
}

func TestWebToolsFailClosed(t *testing.T) {
	f := &tavilyFake{}
	search, fetch := newWebTools(t, f, 0)
	cases := []struct {
		tool Tool
		args string
	}{
		{search, `{}`},
		{search, `{"query":"x","unknown":1}`},
		{search, `{"query":"x","max_results":50}`},
		{search, `{"query":"x","topic":"weather"}`},
		{search, `{"query":"x","include_domains":["10.0.0.1"]}`},
		{search, `{"query":"x","exclude_domains":["corp.internal"]}`},
		{search, `{"query":"db.internal outage"}`},
		{search, `not json`},
		{fetch, `{"url":"http://127.0.0.1/"}`},
		{fetch, `{"url":"https://example.com","query":"10.1.2.3"}`},
		{fetch, `{"url":"https://example.com"} trailing`},
	}
	for _, tc := range cases {
		if _, err := tc.tool.Effects(json.RawMessage(tc.args)); err == nil {
			t.Errorf("%s Effects(%s) succeeded, want error", tc.tool.Name(), tc.args)
		}
		if _, err := tc.tool.Run(context.Background(), json.RawMessage(tc.args)); err == nil {
			t.Errorf("%s Run(%s) succeeded, want error", tc.tool.Name(), tc.args)
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.path != "" {
		t.Fatalf("a rejected call reached Tavily: %s %v", f.path, f.body)
	}
}

func TestWebToolErrorsAndReview(t *testing.T) {
	f := &tavilyFake{status: 401, reply: `{"detail":{"error":"Unauthorized: missing or invalid API key."}}`}
	search, _ := newWebTools(t, f, 0)
	_, err := search.Run(context.Background(), json.RawMessage(`{"query":"x"}`))
	if err == nil || strings.Contains(err.Error(), "tvly-test") {
		t.Fatalf("err = %v", err)
	}
	rv, ok := search.(Reviewer)
	if !ok {
		t.Fatal("web_search must implement Reviewer (network.outbound can resolve to ask)")
	}
	card, err := rv.Review(context.Background(), json.RawMessage(`{"query":"x"}`))
	if err != nil || card.Action != "web_search" || len(card.Effects) != 1 || card.Tier < approval.Tier1 {
		t.Fatalf("card = %+v, %v", card, err)
	}
	if _, err := NewWebTools(WebConfig{}); err == nil {
		t.Fatal("missing API key must be an error")
	}
}

func TestNonPublicAddrEmbedded(t *testing.T) {
	for addr, want := range map[string]bool{
		"64:ff9b::a00:1":       true,  // NAT64 of 10.0.0.1
		"64:ff9b::808:808":     false, // NAT64 of 8.8.8.8
		"2002:7f00:1::1":       true,  // 6to4 of 127.0.0.1
		"2606:4700:4700::1111": false,
		"0.1.2.3":              true,
		"198.18.0.1":           true,
		"1.1.1.1":              false,
	} {
		if got := nonPublicAddr(netip.MustParseAddr(addr)); got != want {
			t.Errorf("nonPublicAddr(%s) = %v, want %v", addr, got, want)
		}
	}
}
