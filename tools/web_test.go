package tools

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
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
		// Root dots and empty labels.
		{"https://example.com./docs", true},
		{"https://pg.example.internal../docs", false},
		{"https://pg.example.internal./docs", false},
		{"https://example.com../docs", false},
		{"https://a..example.com/", false},
		{"https://.example.com/", false},
		// URL-valued query parameters are destinations too.
		{"https://example.com/login?next=https%3A%2F%2Fexample.org%2Fdocs", true},
		{"https://example.com/search?q=nginx+1.29&page=2", true},
		{"https://example.com/login?next=http%3A%2F%2Fpg.example.internal%2Fdocs", false},
		{"https://example.com/login?next=http%253A%252F%252Fpg.example.internal%252Fdocs", false},
		{"https://example.com/login?next=%2F%2Fpg.example.internal%2F", false},
		{"https://example.com/r?u=http://10.0.0.1/", false},
		{"https://example.com/r?u=http%3A%2F%2F2130706433%2F", false},
		{"https://example.com/r?target=localhost%3A8080", false},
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
		{"python 3.11.4 changelog", true},
		{"top 10 kubernetes operators 2026", true},
		{"local variable scope in go", true},
		{"ssh permission denied publickey", true},
		{"curl example.com:8080/api 404", true},
		{"see docs.docker.com/compose/ healthcheck", true},
		{"Service1.svc file not found IIS", true},
		{"IIS /App/Service1.svc 404", true},
		{"wcf .svc extension handler", true},
		{"connect to example.com.", true},
		{"site:docs.docker.com compose healthcheck", true},
		{"max value 2147483647 int32", true},
		{"how to configure nginx localhost proxy_pass", true},
		{"error 0xc0000005 windows", true},
		// Bare IP literals, public ones included (plan 2.4).
		{"what is 8.8.8.8", false},
		{"dns 1.1.1.1 slow", false},
		{"2606:4700::1111 unreachable", false},
		{"release 1.2.3.4", false},
		// Integers and encodings in host positions.
		{"connect to 2130706433", false},
		{"ssh 3232235777 timeout", false},
		{"curl 0x7f000001", false},
		{"@2130706433", false},
		{"site:2130706433", false},
		// Internal names: root dots, paths, host positions.
		{"connect to localhost.", false},
		{"ping localhost", false},
		{"pg.example.internal/docs", false},
		{"pg.example.internal./docs", false},
		{"pg.example.internal../docs", false},
		{"see pg.example.internal.:5432/x", false},
		{"pg.example.internal.. outage", false},
		{"grafana.monitoring.svc dashboards", false},
		{"Service1.svc 404", false},
		{"file api.default.svc.cluster.local", false},
		{"10.0.0.0/8 routing", false},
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
	if err != nil || effects[0].Target != "example.com" || !strings.HasSuffix(effects[0].Detail, ": https://example.com/p") {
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
	f := &tavilyFake{status: 401, reply: `{"detail":{"error":"Unauthorized: invalid API key tvly-test"}}`}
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

func TestWebFetchPreservesPort(t *testing.T) {
	f := &tavilyFake{reply: `{"results":[{"url":"https://example.com:8443/docs","raw_content":"hello"}]}`}
	_, fetch := newWebTools(t, f, 0)
	args := json.RawMessage(`{"url":"https://EXAMPLE.com.:8443/docs"}`)
	effects, err := fetch.Effects(args)
	if err != nil || effects[0].Target != "example.com" || !strings.HasSuffix(effects[0].Detail, ": https://example.com:8443/docs") {
		t.Fatalf("effects = %+v, %v", effects, err)
	}
	if _, err := fetch.Run(context.Background(), args); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if urls, _ := f.body["urls"].([]any); len(urls) != 1 || urls[0] != "https://example.com:8443/docs" {
		t.Fatalf("payload urls = %v", f.body["urls"])
	}
}

func TestWebUpstreamStringsRedacted(t *testing.T) {
	const key = "tvly-test"
	cases := []struct {
		name  string
		reply string
		fetch bool
		args  string
	}{
		{"extract failed_results", `{"results":[],"failed_results":[{"url":"https://example.com","error":"bad key ` + key + ` for ghp_abcdefghijklmnopqrstuvwxyz0123456789"}]}`, true, `{"url":"https://example.com"}`},
		{"extract content", `{"results":[{"raw_content":"echo ` + key + ` and ghp_abcdefghijklmnopqrstuvwxyz0123456789"}]}`, true, `{"url":"https://example.com"}`},
		{"search fields", `{"results":[{"title":"t ` + key + `","url":"https://example.com/?k=` + key + `","content":"c ` + key + `"}]}`, false, `{"query":"x"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			search, fetch := newWebTools(t, &tavilyFake{reply: tc.reply}, 0)
			tool := search
			if tc.fetch {
				tool = fetch
			}
			res, err := tool.Run(context.Background(), json.RawMessage(tc.args))
			text := res.Output
			if err != nil {
				text = err.Error()
			}
			if strings.Contains(text, key) || strings.Contains(text, "ghp_abcdefghij") {
				t.Fatalf("upstream string leaked a secret: %q", text)
			}
		})
	}
}

func TestBoundedResultTinyCap(t *testing.T) {
	for _, limit := range []int{1, 5, 11, 12, 13, 64} {
		res := boundedResult(strings.Repeat("abcdefghij", 10), limit, "t")
		if len(res.Output) > limit || !res.Truncated {
			t.Errorf("limit %d: %d bytes %q truncated=%v", limit, len(res.Output), res.Output, res.Truncated)
		}
	}
}

func TestDomainFilterNormalization(t *testing.T) {
	f := &tavilyFake{reply: `{"results":[]}`}
	search, _ := newWebTools(t, f, 0)
	for _, bad := range []string{`"example.com.."`, `"a..example.com"`, `"pg.example.internal."`, `"8.8.8.8"`} {
		if _, err := search.Effects(json.RawMessage(`{"query":"x","include_domains":[` + bad + `]}`)); err == nil {
			t.Errorf("include_domains %s accepted", bad)
		}
	}
	if _, err := search.Run(context.Background(), json.RawMessage(`{"query":"x","include_domains":["Docs.Example.com."]}`)); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if d, _ := f.body["include_domains"].([]any); len(d) != 1 || d[0] != "docs.example.com" {
		t.Fatalf("include_domains sent = %v", f.body["include_domains"])
	}
}

func TestWebFetchCardShowsEverythingSent(t *testing.T) {
	f := &tavilyFake{reply: `{"results":[{"raw_content":"hello"}]}`}
	_, fetch := newWebTools(t, f, 0)
	rv := fetch.(Reviewer)
	const query = "rotate the signing keys"
	padded := "https://docs.example.com/" + strings.Repeat("a", 1900)
	args, _ := json.Marshal(map[string]string{"url": padded, "query": query})
	effects, err := fetch.Effects(args)
	if err != nil || len(effects) != 1 || !strings.Contains(effects[0].Detail, strconv.Quote(query)) {
		t.Fatalf("query missing from effects: %+v %v", effects, err)
	}
	card, err := rv.Review(context.Background(), args)
	if err != nil {
		t.Fatal(err)
	}
	card.Taint = []approval.TaintSource{{Label: "web_fetch:other.example"}}
	if got := approval.SalientTarget(card); got != "docs.example.com" {
		t.Fatalf("re-type target %q, want the URL's hostname", got)
	}
	text := approval.FormatCard(approval.Request{Card: card}, approval.FormatOptions{Width: 3000})
	if !strings.Contains(text, `"query":"`+query+`"`) || !strings.Contains(text, padded) {
		t.Fatalf("card hides what is sent:\n%s", text)
	}
	if !strings.Contains(card.Summary, query) {
		t.Errorf("summary %q lacks the query", card.Summary)
	}
	if n := utf8.RuneCountInString(card.Command); n > 4000 {
		t.Errorf("command is %d runes; the card would hide its end", n)
	}
	// URLs are bounded.
	long, _ := json.Marshal(map[string]string{"url": "https://docs.example.com/" + strings.Repeat("a", 2048)})
	if _, err := fetch.Effects(long); err == nil {
		t.Fatal("overlong url accepted")
	}
	// Escapes cannot inflate the reviewed command past the card's cap.
	escaped := `{"url":"https://docs.example.com/x","query":"` + strings.Repeat(`\u00e9`, 400) + `"}`
	if card, err := rv.Review(context.Background(), json.RawMessage(escaped)); err != nil || utf8.RuneCountInString(card.Command) > 1000 {
		t.Fatalf("escaped query: %d runes, %v", utf8.RuneCountInString(card.Command), err)
	}
}

func TestCheckQueryRejectsHiddenCharacters(t *testing.T) {
	for _, q := range []string{
		"foo.internal\u200b error", "foo.int\u200bernal", "a\u200db", "x\ufeffy", "x\u2060y", "x\u00ady",
		"tab\tseparated\u0007bell", "line\u2028sep", "par\u2029sep", "x\u202eevil", "x\ufe0fy", "esc\x1b[31m",
	} {
		if err := checkQuery(q); err == nil {
			t.Errorf("checkQuery(%q) accepted hidden characters", q)
		}
	}
	for _, q := range []string{"nginx 502 bad gateway", "ошибка systemd", "café crème", "tab\tok"} {
		if err := checkQuery(q); err != nil {
			t.Errorf("checkQuery(%q) = %v", q, err)
		}
	}
}
