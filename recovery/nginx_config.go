package recovery

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"path"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/glebenator/cvkeharness/internal/secrets"
)

// The NGINX service grammar: a tokenizer that mirrors ngx_conf_read_token
// (src/core/ngx_conf_file.c) so this walk and NGINX always split a file into
// the same directives, and an allowlist walk over the resulting tree.
//
// What it accepts is a production HTTP reverse proxy / static site: upstream
// blocks, proxy and FastCGI passes, TLS, logging, rate limits, maps, rewrites,
// nested and regex locations, and includes of files inside the service
// prefix. Unknown directives fail closed. Blocked outright, with the
// directive and line named: anything that runs code or loads modules
// (load_module, lua/perl/js/njs/mruby), process control (env,
// working_directory, ssl_engine, rlimits; user/daemon/master_process/pid
// stay pinned), stream/mail, directives that write files, and every file or
// socket reference outside the operator-configured places:
//
//   - include: inside the service prefix only, resolved, parsed and
//     validated in place, and bound by content into the plan.
//   - ssl_* keys/certificates, ssl_password_file, auth_basic_user_file:
//     inside the prefix or a certificate_directories entry. NGINX reads
//     these; the engine only references them and never reads or writes key
//     material (checkPath refuses *.key/*.pem targets).
//   - root/alias: inside a content_directories entry.
//   - access_log/error_log: inside a log_directories entry, /dev/stdout,
//     /dev/stderr, stderr (error_log) or off (access_log); never syslog:.
//   - unix: upstream sockets: exact upstream_sockets entries, never a
//     container engine socket.
//
// Variables are refused in every file path and in upstream hosts: NGINX
// would resolve them per request.
//
// The service invariants hold for both the installed and the candidate
// config: the exact PID file and temp paths, explicit listeners, and one
// server on the health address with a single `location = <health path>`
// carrying `add_header X-Cvke-Worker $pid always;`. The pinned directives
// (user) must be unchanged by the candidate.

const (
	nginxMaxTokens       = 1 << 16
	nginxMaxDepth        = 16
	nginxMaxIncludeFiles = 64
	nginxMaxIncludeDepth = 4
	nginxMaxIncludeBytes = 1 << 20
)

type nginxDirective struct {
	Name     string
	Args     []string
	Block    bool
	Children []*nginxDirective
	File     string
	Line     int
}

func (d *nginxDirective) errorf(format string, args ...any) error {
	return fmt.Errorf("%s:%d: directive %q %s", d.File, d.Line, short(d.Name), fmt.Sprintf(format, args...))
}

// short bounds names echoed in errors, on a rune boundary: they may come
// from a mistaken include.
func short(s string) string {
	if len(s) > 64 {
		cut := 64
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		return s[:cut] + "..."
	}
	return s
}

// nginxMaxIncludeErrorBytes bounds the text of an NGINXIncludeError.
const nginxMaxIncludeErrorBytes = 512

// NGINXIncludeError is a validation error that may name files a glob
// include matched or quote text from an included file: third-party text,
// since anyone who can write an include directory chooses both. Its text is
// sanitised (control, format and invalid characters escaped) and bounded to
// nginxMaxIncludeErrorBytes, and a tool showing it must taint the session
// (errors.As). See also ServicePlan.ListsGlobIncludes.
type NGINXIncludeError struct{ Err error }

func (e *NGINXIncludeError) Error() string {
	return sanitizeFragment(e.Err.Error(), nginxMaxIncludeErrorBytes)
}

func (e *NGINXIncludeError) Unwrap() error { return e.Err }

// includeError marks err as quoting include names or content.
func includeError(err error) error {
	var inc *NGINXIncludeError
	if err == nil || errors.As(err, &inc) {
		return err
	}
	return &NGINXIncludeError{Err: err}
}

// sanitizeFragment escapes every rune that is not printable (controls,
// bidi and other format characters) as \uXXXX and invalid UTF-8 as \xXX,
// and cuts the result to at most max bytes on a rune boundary, marking the
// cut.
func sanitizeFragment(s string, max int) string {
	var b strings.Builder
	for len(s) > 0 {
		r, size := utf8.DecodeRuneInString(s)
		switch {
		case r == utf8.RuneError && size == 1:
			fmt.Fprintf(&b, "\\x%02x", s[0])
		case !unicode.IsPrint(r) && r != ' ':
			fmt.Fprintf(&b, "\\u%04x", r)
		default:
			b.WriteRune(r)
		}
		s = s[size:]
	}
	out := b.String()
	if len(out) <= max {
		return out
	}
	cut := max - len("...")
	for cut > 0 && !utf8.RuneStart(out[cut]) {
		cut--
	}
	return out[:cut] + "..."
}

// nginxIncludedFile is one file an include pattern resolves to.
type nginxIncludedFile struct {
	Path string
	Data []byte
}

// nginxIncluder resolves a clean absolute include pattern (a glob only in
// its final component) to the regular files NGINX would read, in its order.
type nginxIncluder func(pattern string) ([]nginxIncludedFile, error)

// ServiceInclude binds one include pattern of a reviewed config to the files
// it resolved to. verifyServiceIdentity resolves it again before NGINX reads
// the configuration, so a changed, added or removed file refuses execution.
type ServiceInclude struct {
	Pattern string                `json:"pattern"`
	Files   []ServiceIncludedFile `json:"files"`
}

type ServiceIncludedFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

type nginxConfig struct {
	Resources NGINXResources
	Includes  []ServiceInclude
	pinned    []string
	tree      []*nginxDirective
	// refs are the file, directory and socket references the grammar
	// admitted lexically; resolveReferences verifies what they resolve to.
	refs []nginxRef
}

// validateNGINXChange parses the installed and candidate configs and checks
// the candidate keeps the pinned directives. It returns the candidate and the
// include binding for both configs (rollback reloads the original).
func validateNGINXChange(s NGINXService, before, after []byte, include nginxIncluder) (nginxConfig, []ServiceInclude, error) {
	a, err := parseNGINXConfig(s, before, include)
	if err != nil {
		return nginxConfig{}, nil, fmt.Errorf("unsupported original NGINX config: %w", err)
	}
	b, err := parseNGINXConfig(s, after, include)
	if err != nil {
		return nginxConfig{}, nil, fmt.Errorf("unsupported candidate NGINX config: %w", err)
	}
	if !slices.Equal(a.pinned, b.pinned) {
		return nginxConfig{}, nil, fmt.Errorf("NGINX change alters the pinned user directive; change it outside the harness")
	}
	seen := map[string]bool{}
	var includes []ServiceInclude
	for _, inc := range append(a.Includes, b.Includes...) {
		if !seen[inc.Pattern] {
			seen[inc.Pattern] = true
			includes = append(includes, inc)
		}
	}
	sort.Slice(includes, func(i, j int) bool { return includes[i].Pattern < includes[j].Pattern })
	// Rollback reloads the original: both configs' references are bound.
	b.refs = append(slices.Clone(a.refs), b.refs...)
	return b, includes, nil
}

func parseNGINXConfig(s NGINXService, input []byte, include nginxIncluder) (nginxConfig, error) {
	u, err := url.Parse(s.HealthURL)
	if err != nil || u.Port() == "" {
		return nginxConfig{}, fmt.Errorf("invalid service health URL")
	}
	tree, err := parseNGINXFile(s.ConfigPath, input)
	if err != nil {
		return nginxConfig{}, err
	}
	w := &nginxWalk{s: s, health: u, confDir: path.Dir(s.ConfigPath), include: include, temp: map[string]int{}, counts: map[string]int{}}
	w.cfg.Resources = NGINXResources{Workers: 1, ConnectionsPerWorker: 512}
	w.cfg.tree = tree
	if err = w.walk(tree, ngxMain, 0); err != nil {
		if w.files > 0 {
			// Directives from included files were walked: the error may
			// quote one of them.
			err = includeError(err)
		}
		return nginxConfig{}, err
	}
	if w.counts["pid"] != 1 {
		return nginxConfig{}, fmt.Errorf("%s: pid %s is required", s.ConfigPath, s.PIDFile)
	}
	for _, name := range nginxTempDirectories {
		if w.temp[name] != 1 {
			return nginxConfig{}, fmt.Errorf("%s: http-level %s %s/%s is required", s.ConfigPath, name, s.Prefix, name)
		}
	}
	if w.healthServers != 1 || w.attested != 1 {
		return nginxConfig{}, fmt.Errorf("%s: exactly one server must listen on %s with one `location = %s` carrying add_header X-Cvke-Worker $pid always", s.ConfigPath, u.Host, u.Path)
	}
	return w.cfg, nil
}

// nginxTokens splits input exactly as ngx_conf_read_token does: a token
// starts after whitespace; quotes, '#' and '\' are only special at its
// start (and '\' anywhere); ';' and '{' end an unquoted word, '}' is
// punctuation only at a token start; "${" stays inside a word; a closing
// quote must be followed by whitespace, ';', '{' or ')'. Words are
// unescaped like NGINX does (\" \' \\ only); control characters, which
// NGINX would accept from \t \r \n escapes or raw bytes, are refused.
type nginxToken struct {
	kind byte // 'w' (word), ';', '{', '}'
	text string
	line int
}

func nginxTokens(file string, input []byte) ([]nginxToken, error) {
	var out []nginxToken
	line, start, startLine := 1, 0, 1
	lastSpace := true
	var needSpace, comment, variable, quoted, sQuoted, dQuoted bool
	add := func(t nginxToken) error {
		if len(out) >= nginxMaxTokens {
			return fmt.Errorf("%s: configuration token limit exceeded", file)
		}
		out = append(out, t)
		return nil
	}
	for i := 0; i < len(input); i++ {
		ch := input[i]
		if ch == 0 {
			return nil, fmt.Errorf("%s:%d: NUL byte", file, line)
		}
		if ch == '\n' {
			line++
			comment = false
		}
		if comment {
			continue
		}
		if quoted {
			quoted = false
			continue
		}
		if needSpace {
			switch ch {
			case ' ', '\t', '\r', '\n':
				lastSpace, needSpace = true, false
				continue
			case ';', '{':
				lastSpace, needSpace = true, false
				if err := add(nginxToken{kind: ch, line: line}); err != nil {
					return nil, err
				}
				continue
			case ')':
				lastSpace, needSpace = true, false
			default:
				return nil, fmt.Errorf("%s:%d: unexpected %q after a quoted string", file, line, ch)
			}
		}
		if lastSpace {
			start, startLine = i, line
			switch ch {
			case ' ', '\t', '\r', '\n':
			case ';', '{', '}':
				if err := add(nginxToken{kind: ch, line: line}); err != nil {
					return nil, err
				}
			case '#':
				comment = true
			case '\\':
				quoted, lastSpace = true, false
			case '"':
				start++
				dQuoted, lastSpace = true, false
			case '\'':
				start++
				sQuoted, lastSpace = true, false
			case '$':
				variable, lastSpace = true, false
			default:
				lastSpace = false
			}
			continue
		}
		if ch == '{' && variable {
			continue
		}
		variable = false
		if ch == '\\' {
			quoted = true
			continue
		}
		if ch == '$' {
			variable = true
			continue
		}
		found := false
		switch {
		case dQuoted:
			if ch == '"' {
				dQuoted, needSpace, found = false, true, true
			}
		case sQuoted:
			if ch == '\'' {
				sQuoted, needSpace, found = false, true, true
			}
		case ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == ';' || ch == '{':
			lastSpace, found = true, true
		}
		if !found {
			continue
		}
		word, err := nginxUnescape(input[start:i])
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %w", file, startLine, err)
		}
		if err = add(nginxToken{kind: 'w', text: word, line: startLine}); err != nil {
			return nil, err
		}
		if !needSpace && (ch == ';' || ch == '{') {
			if err = add(nginxToken{kind: ch, line: line}); err != nil {
				return nil, err
			}
		}
	}
	if !lastSpace {
		return nil, fmt.Errorf("%s:%d: unexpected end of file inside a token or quoted string", file, line)
	}
	return out, nil
}

func nginxUnescape(raw []byte) (string, error) {
	var b strings.Builder
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c == '\\' && i+1 < len(raw) && (raw[i+1] == '"' || raw[i+1] == '\'' || raw[i+1] == '\\') {
			i++
			c = raw[i]
		} else if c == '\\' && i+1 < len(raw) && (raw[i+1] == 't' || raw[i+1] == 'r' || raw[i+1] == 'n') {
			return "", fmt.Errorf("control-character escapes are not supported")
		}
		if c < 0x20 || c == 0x7f {
			return "", fmt.Errorf("control characters in values are not supported")
		}
		b.WriteByte(c)
	}
	return b.String(), nil
}

// parseNGINXFile builds the directive tree with ngx_conf_parse's structural
// rules: ';' or '{' need a directive name, '}' closes only an open block and
// never follows unterminated words, and the file must end at top level.
func parseNGINXFile(file string, input []byte) ([]*nginxDirective, error) {
	tokens, err := nginxTokens(file, input)
	if err != nil {
		return nil, err
	}
	i := 0
	var parse func(depth int, open *nginxDirective) ([]*nginxDirective, error)
	parse = func(depth int, open *nginxDirective) ([]*nginxDirective, error) {
		if depth > nginxMaxDepth {
			return nil, open.errorf("exceeds the block nesting limit")
		}
		var out []*nginxDirective
		var cur *nginxDirective
		for i < len(tokens) {
			t := tokens[i]
			i++
			switch t.kind {
			case 'w':
				if cur == nil {
					cur = &nginxDirective{Name: t.text, File: file, Line: t.line}
				} else {
					cur.Args = append(cur.Args, t.text)
				}
			case ';', '{':
				if cur == nil {
					return nil, fmt.Errorf("%s:%d: unexpected %q", file, t.line, t.kind)
				}
				if t.kind == '{' {
					cur.Block = true
					if cur.Children, err = parse(depth+1, cur); err != nil {
						return nil, err
					}
				}
				out, cur = append(out, cur), nil
			case '}':
				if cur != nil || open == nil {
					return nil, fmt.Errorf("%s:%d: unexpected \"}\"", file, t.line)
				}
				return out, nil
			}
		}
		if cur != nil {
			return nil, cur.errorf("is not terminated by \";\" or \"{\"")
		}
		if open != nil {
			return nil, open.errorf("block is not closed by \"}\"")
		}
		return out, nil
	}
	return parse(0, nil)
}

type nginxCtx uint16

const (
	ngxMain nginxCtx = 1 << iota
	ngxEvents
	ngxHTTP
	ngxServer
	ngxLocation
	ngxServerIf
	ngxLocationIf
	ngxUpstream
	ngxLimitExcept
)

const (
	ngxHSL  = ngxHTTP | ngxServer | ngxLocation
	ngxHSLI = ngxHSL | ngxLocationIf
	ngxHS   = ngxHTTP | ngxServer
	ngxRW   = ngxServer | ngxLocation | ngxServerIf | ngxLocationIf
)

func (c nginxCtx) String() string {
	switch c {
	case ngxMain:
		return "main"
	case ngxEvents:
		return "events"
	case ngxHTTP:
		return "http"
	case ngxServer:
		return "server"
	case ngxLocation:
		return "location"
	case ngxServerIf, ngxLocationIf:
		return "if"
	case ngxUpstream:
		return "upstream"
	case ngxLimitExcept:
		return "limit_except"
	}
	return "unknown"
}

type nginxRule struct {
	ctx      nginxCtx
	min, max int // max < 0: unbounded
	check    func(*nginxWalk, *nginxDirective) error
}

// nginxRules is the directive allowlist. Each line groups the directives
// sharing a context set, arity and value check; values without a check are
// syntax NGINX validates itself at nginx -t and carry no file, socket or
// process reference.
var nginxRules = map[string]nginxRule{}

func init() {
	tls := checkOneOf("SSLv2", "SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3")
	pass, oneOf := ngxLocation|ngxLocationIf, checkOneOf
	for _, g := range []struct {
		names    string
		ctx      nginxCtx
		min, max int
		check    func(*nginxWalk, *nginxDirective) error
	}{
		// main and events
		{"worker_processes", ngxMain, 1, 1, checkWorkerProcesses},
		{"pid", ngxMain, 1, 1, checkPID},
		{"user", ngxMain, 1, 2, checkUser},
		{"daemon master_process", ngxMain, 1, 1, checkOn},
		{"pcre_jit", ngxMain, 1, 1, checkOnOff},
		{"worker_shutdown_timeout", ngxMain, 1, 1, nil},
		{"error_log", ngxMain | ngxHSL, 1, 2, checkErrorLog},
		{"worker_connections", ngxEvents, 1, 1, checkWorkerConnections},
		{"multi_accept accept_mutex", ngxEvents, 1, 1, checkOnOff},
		{"accept_mutex_delay", ngxEvents, 1, 1, nil},
		{"use", ngxEvents, 1, 1, oneOf("epoll", "kqueue", "poll", "select")},
		// http core
		{"client_body_temp_path proxy_temp_path fastcgi_temp_path uwsgi_temp_path scgi_temp_path", ngxHTTP, 1, 1, checkTempPath},
		{"log_format", ngxHTTP, 2, -1, nil},
		{"server_names_hash_max_size server_names_hash_bucket_size variables_hash_max_size variables_hash_bucket_size map_hash_max_size map_hash_bucket_size", ngxHTTP, 1, 1, nil},
		{"limit_req_zone", ngxHTTP, 3, 4, nil},
		{"limit_conn_zone", ngxHTTP, 2, 2, nil},
		{"access_log", ngxHSLI, 1, 6, checkAccessLog},
		{"sendfile gzip", ngxHSLI, 1, 1, checkOnOff},
		{"charset limit_rate limit_rate_after", ngxHSLI, 1, 1, nil},
		{"expires", ngxHSLI, 1, 2, nil},
		{"error_page", ngxHSLI, 2, -1, nil},
		{"add_header", ngxHSLI, 2, 3, checkAddHeader},
		{"root", ngxHSLI, 1, 1, checkContentRef},
		{"alias", ngxLocation, 1, 1, checkContentRef},
		{"tcp_nopush tcp_nodelay server_tokens reset_timedout_connection absolute_redirect port_in_redirect server_name_in_redirect log_not_found log_subrequest etag autoindex autoindex_exact_size autoindex_localtime real_ip_recursive gzip_vary limit_req_dry_run limit_conn_dry_run", ngxHSL, 1, 1, checkOnOff},
		{"allow deny auth_basic", ngxHSL | ngxLimitExcept, 1, 1, nil},
		{"disable_symlinks", ngxHSL, 1, 2, checkDisableSymlinks},
		{"default_type send_timeout client_max_body_size client_body_buffer_size client_body_timeout types_hash_max_size types_hash_bucket_size resolver_timeout real_ip_header set_real_ip_from gzip_comp_level gzip_min_length gzip_http_version limit_req_status limit_req_log_level limit_conn_status limit_conn_log_level", ngxHSL, 1, 1, nil},
		{"index gzip_types gzip_proxied gzip_disable", ngxHSL, 1, -1, nil},
		{"gzip_buffers limit_conn", ngxHSL, 2, 2, nil},
		{"limit_req", ngxHSL, 1, 3, nil},
		{"keepalive_timeout", ngxHSL | ngxUpstream, 1, 2, nil},
		{"keepalive_requests keepalive_time", ngxHSL | ngxUpstream, 1, 1, nil},
		{"client_header_timeout client_header_buffer_size http2_max_concurrent_streams", ngxHS, 1, 1, nil},
		{"large_client_header_buffers", ngxHS, 2, 2, nil},
		{"underscores_in_headers ignore_invalid_headers merge_slashes http2", ngxHS, 1, 1, checkOnOff},
		{"resolver", ngxHSL, 1, -1, checkResolver},
		{"if_modified_since", ngxHSL, 1, 1, oneOf("off", "exact", "before")},
		{"satisfy", ngxHSL, 1, 1, oneOf("all", "any")},
		{"gzip_static", ngxHSL, 1, 1, oneOf("on", "off", "always")},
		{"auth_basic_user_file", ngxHSL | ngxLimitExcept, 1, 1, checkKeyRef},
		{"try_files", ngxServer | ngxLocation, 2, -1, nil},
		{"internal", ngxLocation, 0, 0, nil},
		// rewrite module
		{"return", ngxRW, 1, 2, checkReturn},
		{"rewrite", ngxRW, 2, 3, checkRewrite},
		{"set", ngxRW, 2, 2, checkSet},
		{"break", ngxRW, 0, 0, nil},
		{"rewrite_log uninitialized_variable_warn", ngxHSL | ngxServerIf | ngxLocationIf, 1, 1, checkOnOff},
		// server and TLS; key and certificate files are referenced, never read
		{"listen", ngxServer, 1, -1, checkListen},
		{"server_name", ngxServer, 1, -1, nil},
		{"ssl_certificate ssl_certificate_key ssl_password_file ssl_trusted_certificate ssl_client_certificate ssl_crl ssl_dhparam ssl_stapling_file ssl_session_ticket_key", ngxHS, 1, 1, checkKeyRef},
		{"ssl_protocols", ngxHS, 1, 6, tls},
		{"ssl_ciphers ssl_session_timeout ssl_ecdh_curve ssl_verify_depth ssl_stapling_responder ssl_buffer_size", ngxHS, 1, 1, nil},
		{"ssl_session_cache", ngxHS, 1, 2, nil},
		{"ssl_prefer_server_ciphers ssl_session_tickets ssl_stapling ssl_stapling_verify ssl_early_data ssl_reject_handshake", ngxHS, 1, 1, checkOnOff},
		{"ssl_verify_client", ngxHS, 1, 1, oneOf("on", "off", "optional", "optional_no_ca")},
		// proxy and application servers
		{"proxy_pass", pass, 1, 1, checkProxyPass},
		{"fastcgi_pass uwsgi_pass scgi_pass", pass, 1, 1, checkAppPass},
		{"proxy_set_header proxy_buffers fastcgi_buffers", ngxHSL, 2, 2, nil},
		{"proxy_http_version", ngxHSL, 1, 1, oneOf("1.0", "1.1")},
		{"proxy_connect_timeout proxy_read_timeout proxy_send_timeout proxy_buffer_size proxy_busy_buffers_size proxy_max_temp_file_size proxy_hide_header proxy_pass_header proxy_next_upstream_tries proxy_next_upstream_timeout proxy_set_body proxy_method proxy_headers_hash_max_size proxy_headers_hash_bucket_size proxy_ssl_name proxy_ssl_verify_depth proxy_ssl_ciphers fastcgi_index fastcgi_connect_timeout fastcgi_read_timeout fastcgi_send_timeout fastcgi_buffer_size uwsgi_read_timeout scgi_read_timeout", ngxHSL, 1, 1, nil},
		{"proxy_buffering proxy_request_buffering proxy_intercept_errors proxy_pass_request_headers proxy_pass_request_body proxy_socket_keepalive proxy_ssl_server_name proxy_ssl_verify proxy_ssl_session_reuse fastcgi_intercept_errors", ngxHSL, 1, 1, checkOnOff},
		{"proxy_redirect proxy_cookie_path proxy_cookie_domain", ngxHSL, 1, 2, nil},
		{"proxy_ignore_headers proxy_next_upstream", ngxHSL, 1, -1, nil},
		{"proxy_ssl_protocols", ngxHSL, 1, 6, tls},
		{"proxy_ssl_trusted_certificate proxy_ssl_certificate proxy_ssl_certificate_key proxy_ssl_crl", ngxHSL, 1, 1, checkKeyRef},
		{"fastcgi_param uwsgi_param scgi_param", ngxHSL, 2, 3, nil},
		{"fastcgi_split_path_info", ngxLocation, 1, 1, nil},
		// upstream
		{"server", ngxUpstream, 1, -1, checkUpstreamServer},
		{"keepalive", ngxUpstream, 1, 1, nil},
		{"least_conn ip_hash", ngxUpstream, 0, 0, nil},
		{"hash random zone", ngxUpstream, 0, 2, nil},
	} {
		for _, name := range strings.Fields(g.names) {
			if _, dup := nginxRules[name]; dup {
				panic("duplicate NGINX rule " + name)
			}
			nginxRules[name] = nginxRule{g.ctx, g.min, g.max, g.check}
		}
	}
}

// nginxBlocked names the directives that are refused with a specific reason
// in every context; unknown directives are refused generically.
func nginxBlocked(name string) (string, bool) {
	switch name {
	case "load_module":
		return "loads a dynamic module", true
	case "env", "working_directory", "lock_file", "ssl_engine", "thread_pool", "google_perftools_profiles", "debug_points", "worker_rlimit_core", "worker_rlimit_nofile", "worker_priority", "worker_cpu_affinity":
		return "controls the NGINX process environment", true
	case "stream", "mail":
		return "stream/mail proxying is outside the HTTP service adapter", true
	case "proxy_store", "fastcgi_store", "uwsgi_store", "scgi_store", "dav_methods", "client_body_in_file_only":
		return "writes files outside the managed temp paths", true
	case "proxy_cache_path", "fastcgi_cache_path", "uwsgi_cache_path", "scgi_cache_path":
		// Deliberately blocked: a cache is a directory tree NGINX (and its
		// cache manager and loader processes) write request data into; it
		// would need its own managed, identity-pinned path like the temp
		// directories. Configure caching outside the harness.
		return "writes a response cache outside the managed temp paths (proxy_cache_path and the other *_cache_path directives are deliberately unsupported)", true
	case "js", "njs", "perl":
		return "executes embedded code", true
	}
	for _, p := range []string{"lua_", "perl_", "js_", "njs_", "mruby_"} {
		if strings.HasPrefix(name, p) {
			return "executes embedded code", true
		}
	}
	if strings.Contains(name, "_by_lua") || strings.Contains(name, "_by_js") {
		return "executes embedded code", true
	}
	return "", false
}

type nginxWalk struct {
	s             NGINXService
	health        *url.URL
	confDir       string
	include       nginxIncluder
	cfg           nginxConfig
	temp, counts  map[string]int
	files         int
	healthServers int
	attested      int
	healthServer  bool
}

func (w *nginxWalk) walk(ds []*nginxDirective, c nginxCtx, depth int) error {
	ds, err := w.expand(ds, 0)
	if err != nil {
		return err
	}
	return w.walkList(ds, c, depth)
}

// expand replaces include directives with the directives of the files they
// resolve to, recursively, recording each pattern and file digest.
func (w *nginxWalk) expand(ds []*nginxDirective, depth int) ([]*nginxDirective, error) {
	var out []*nginxDirective
	for _, d := range ds {
		if d.Name != "include" {
			out = append(out, d)
			continue
		}
		if d.Block || len(d.Args) != 1 {
			return nil, d.errorf("takes exactly one file argument")
		}
		if depth >= nginxMaxIncludeDepth {
			return nil, d.errorf("exceeds the include nesting limit")
		}
		pattern, err := w.includePattern(d.Args[0])
		if err != nil {
			return nil, d.errorf("%v", err)
		}
		if w.include == nil {
			return nil, d.errorf("cannot be resolved here")
		}
		files, err := w.include(pattern)
		if err != nil {
			return nil, includeError(d.errorf("%v", err))
		}
		bound := ServiceInclude{Pattern: pattern, Files: []ServiceIncludedFile{}}
		for _, f := range files {
			if w.files++; w.files > nginxMaxIncludeFiles {
				return nil, d.errorf("exceeds the limit of %d included files", nginxMaxIncludeFiles)
			}
			if f.Path == w.s.ConfigPath {
				return nil, d.errorf("includes the service config itself")
			}
			bound.Files = append(bound.Files, ServiceIncludedFile{Path: f.Path, SHA256: sum(f.Data)})
			children, err := parseNGINXFile(f.Path, f.Data)
			if err != nil {
				return nil, err
			}
			if children, err = w.expand(children, depth+1); err != nil {
				return nil, err
			}
			out = append(out, children...)
		}
		w.cfg.Includes = append(w.cfg.Includes, bound)
	}
	return out, nil
}

func (w *nginxWalk) walkList(ds []*nginxDirective, c nginxCtx, depth int) error {
	if depth > nginxMaxDepth {
		return fmt.Errorf("%s: configuration nesting limit", w.s.ConfigPath)
	}
	for _, d := range ds {
		if reason, blocked := nginxBlocked(d.Name); blocked {
			return d.errorf("is blocked: %s", reason)
		}
		if c == ngxServer && w.healthServer {
			switch d.Name {
			case "rewrite", "return", "set", "break", "if":
				return d.errorf("is not allowed at server level of the attested health server; it would run before the health location")
			}
		}
		if d.Block {
			if err := w.block(d, c, depth); err != nil {
				return err
			}
			continue
		}
		rule, ok := nginxRules[d.Name]
		if !ok {
			return d.errorf("is not supported (unknown directives fail closed)")
		}
		if rule.ctx&c == 0 {
			return d.errorf("is not allowed in %s context", c)
		}
		if len(d.Args) < rule.min || rule.max >= 0 && len(d.Args) > rule.max {
			return d.errorf("has an unsupported number of arguments")
		}
		if rule.check != nil {
			if err := rule.check(w, d); err != nil {
				return d.errorf("%v", err)
			}
		}
	}
	return nil
}

func (w *nginxWalk) block(d *nginxDirective, c nginxCtx, depth int) error {
	args := d.Args
	switch {
	case d.Name == "events" && c == ngxMain && len(args) == 0:
		return w.walk(d.Children, ngxEvents, depth+1)
	case d.Name == "http" && c == ngxMain && len(args) == 0:
		return w.walk(d.Children, ngxHTTP, depth+1)
	case d.Name == "server" && c == ngxHTTP && len(args) == 0:
		children, err := w.expand(d.Children, 0)
		if err != nil {
			return err
		}
		listens, health := 0, false
		for _, child := range children {
			if child.Name == "listen" && !child.Block {
				listens++
				health = health || len(child.Args) > 0 && child.Args[0] == w.health.Host
			}
		}
		if listens == 0 {
			return d.errorf("needs an explicit listen directive")
		}
		if health {
			w.healthServers++
		}
		w.healthServer = health
		err = w.walkList(children, ngxServer, depth+1)
		w.healthServer = false
		return err
	case d.Name == "location" && c&(ngxServer|ngxLocation) != 0:
		if err := checkLocation(d, c); err != nil {
			return err
		}
		if c == ngxServer && w.healthServer && len(args) == 2 && args[0] == "=" && args[1] == w.health.Path {
			return w.healthLocation(d)
		}
		return w.walk(d.Children, ngxLocation, depth+1)
	case d.Name == "if" && c&(ngxServer|ngxLocation) != 0 && len(args) > 0:
		inner := ngxServerIf
		if c == ngxLocation {
			inner = ngxLocationIf
		}
		return w.walk(d.Children, inner, depth+1)
	case d.Name == "upstream" && c == ngxHTTP && len(args) == 1 && nginxName(args[0]):
		return w.walk(d.Children, ngxUpstream, depth+1)
	case d.Name == "map" && c == ngxHTTP && len(args) == 2 && strings.HasPrefix(args[1], "$"):
		return w.entries(d, 1, 2)
	case d.Name == "types" && c&ngxHSL != 0 && len(args) == 0:
		return w.entries(d, 2, -1)
	case d.Name == "limit_except" && c == ngxLocation && len(args) > 0:
		for _, m := range args {
			if !nginxLimitMethods[m] {
				return d.errorf("unsupported HTTP method %q", short(m))
			}
		}
		return w.walk(d.Children, ngxLimitExcept, depth+1)
	}
	if _, ok := nginxRules[d.Name]; ok {
		return d.errorf("does not take a block")
	}
	return d.errorf("block is not supported in %s context (unknown directives fail closed)", c)
}

// nginxLimitMethods are the methods limit_except accepts.
var nginxLimitMethods = map[string]bool{"GET": true, "HEAD": true, "POST": true, "PUT": true, "DELETE": true, "MKCOL": true, "COPY": true, "MOVE": true, "OPTIONS": true, "PROPFIND": true, "PROPPATCH": true, "LOCK": true, "UNLOCK": true, "PATCH": true}

// entries checks a map or types body: plain key/value lines. NGINX reads a
// key named include there as a file include; it is resolved like any
// include (inside the service prefix, bound by digest) and its lines must
// be entries too.
func (w *nginxWalk) entries(d *nginxDirective, min, max int) error {
	children, err := w.expand(d.Children, 0)
	if err != nil {
		return err
	}
	for _, e := range children {
		if e.Block || e.Name == "include" || len(e.Args)+1 < min || max >= 0 && len(e.Args)+1 > max {
			return e.errorf("is not a supported %s entry", d.Name)
		}
	}
	return nil
}

func (w *nginxWalk) healthLocation(d *nginxDirective) error {
	children, err := w.expand(d.Children, 0)
	if err != nil {
		return err
	}
	for _, c := range children {
		switch {
		case c.Block:
		case c.Name == "add_header" && slices.Equal(c.Args, []string{"X-Cvke-Worker", "$pid", "always"}):
			w.attested++
			continue
		case c.Name == "return" && len(c.Args) >= 1 && len(c.Args) <= 2:
			if err := checkReturn(w, c); err != nil {
				return c.errorf("%v", err)
			}
			continue
		case c.Name == "access_log" && slices.Equal(c.Args, []string{"off"}):
			continue
		}
		return c.errorf("is not allowed in the attested health location (only add_header X-Cvke-Worker $pid always, return and access_log off)")
	}
	return nil
}

func checkLocation(d *nginxDirective, c nginxCtx) error {
	args := d.Args
	switch {
	case len(args) == 2 && (args[0] == "=" || args[0] == "~" || args[0] == "~*" || args[0] == "^~") && args[1] != "":
	case len(args) == 1 && strings.HasPrefix(args[0], "@") && c == ngxServer && len(args[0]) > 1:
	case len(args) == 1 && strings.HasPrefix(args[0], "/"):
	default:
		return d.errorf("needs a /prefix, =, ~, ~*, ^~ or @named argument")
	}
	return nil
}

func checkOnOff(_ *nginxWalk, d *nginxDirective) error { return checkOneOf("on", "off")(nil, d) }

func checkOn(_ *nginxWalk, d *nginxDirective) error {
	if d.Args[0] != "on" {
		return fmt.Errorf("is pinned to on")
	}
	return nil
}

func checkOneOf(values ...string) func(*nginxWalk, *nginxDirective) error {
	return func(_ *nginxWalk, d *nginxDirective) error {
		for _, a := range d.Args {
			if !slices.Contains(values, a) {
				return fmt.Errorf("value %q is not one of %s", short(a), strings.Join(values, ", "))
			}
		}
		return nil
	}
}

func (w *nginxWalk) once(d *nginxDirective) error {
	if w.counts[d.Name]++; w.counts[d.Name] > 1 {
		return fmt.Errorf("is duplicated")
	}
	return nil
}

func checkWorkerProcesses(w *nginxWalk, d *nginxDirective) error {
	if d.Args[0] == "auto" {
		// NGINX starts one worker per available CPU; the executor counts
		// them the same way for the resource budget.
		if n := runtime.NumCPU(); n > 16 {
			return fmt.Errorf("auto means %d workers here; set an explicit count in 1..16", n)
		} else {
			w.cfg.Resources.Workers = n
		}
		return w.once(d)
	}
	if !nginxInt(d.Args, 1, 16) {
		return fmt.Errorf("must be auto or an integer in 1..16")
	}
	w.cfg.Resources.Workers, _ = strconv.Atoi(d.Args[0])
	return w.once(d)
}

// checkDisableSymlinks accepts off, on and if_not_owner, optionally with
// from=$document_root (a literal from= path is not supported).
func checkDisableSymlinks(_ *nginxWalk, d *nginxDirective) error {
	if err := checkOneOf("off", "on", "if_not_owner")(nil, &nginxDirective{Args: d.Args[:1]}); err != nil {
		return err
	}
	if len(d.Args) == 2 && (d.Args[0] == "off" || d.Args[1] != "from=$document_root") {
		return fmt.Errorf("only from=$document_root is supported, with on or if_not_owner")
	}
	return nil
}

func checkWorkerConnections(w *nginxWalk, d *nginxDirective) error {
	if !nginxInt(d.Args, 1, 65536) {
		return fmt.Errorf("must be an integer in 1..65536")
	}
	w.cfg.Resources.ConnectionsPerWorker, _ = strconv.Atoi(d.Args[0])
	return w.once(d)
}

func checkPID(w *nginxWalk, d *nginxDirective) error {
	if d.Args[0] != w.s.PIDFile {
		return fmt.Errorf("is pinned to the service PID file %s", w.s.PIDFile)
	}
	return w.once(d)
}

func checkUser(w *nginxWalk, d *nginxDirective) error {
	for _, a := range d.Args {
		if !nginxName(a) {
			return fmt.Errorf("needs plain user and group names")
		}
	}
	w.cfg.pinned = append([]string{"user"}, d.Args...)
	return w.once(d)
}

func checkTempPath(w *nginxWalk, d *nginxDirective) error {
	if d.Args[0] != w.s.Prefix+"/"+d.Name {
		return fmt.Errorf("is pinned to %s/%s", w.s.Prefix, d.Name)
	}
	if w.temp[d.Name]++; w.temp[d.Name] > 1 {
		return fmt.Errorf("is duplicated")
	}
	return nil
}

func checkErrorLog(w *nginxWalk, d *nginxDirective) error {
	if err := w.logTarget(d.Args[0], true); err != nil {
		return err
	}
	if len(d.Args) == 2 {
		return checkOneOf("debug", "info", "notice", "warn", "error", "crit", "alert", "emerg")(w, &nginxDirective{Args: d.Args[1:]})
	}
	return nil
}

func checkAccessLog(w *nginxWalk, d *nginxDirective) error {
	if d.Args[0] == "off" {
		if len(d.Args) != 1 {
			return fmt.Errorf("off takes no parameters")
		}
		return nil
	}
	if err := w.logTarget(d.Args[0], false); err != nil {
		return err
	}
	for i, a := range d.Args[1:] {
		switch {
		case i == 0 && nginxName(a):
		case a == "gzip", strings.HasPrefix(a, "gzip="), strings.HasPrefix(a, "buffer="), strings.HasPrefix(a, "flush="), strings.HasPrefix(a, "if="):
		default:
			return fmt.Errorf("parameter %q is not supported", short(a))
		}
	}
	return nil
}

func (w *nginxWalk) logTarget(arg string, errorLog bool) error {
	switch {
	case arg == "/dev/stdout" || arg == "/dev/stderr" || errorLog && arg == "stderr":
		return nil
	case strings.HasPrefix(arg, "syslog:"), strings.HasPrefix(arg, "memory:"), strings.HasPrefix(arg, "|"):
		return fmt.Errorf("log target %q is not allowed (syslog, memory and pipes are refused)", short(arg))
	}
	p, err := nginxPath(w.s.Prefix, arg)
	if err != nil {
		return err
	}
	if !insideAny(p, w.s.LogDirectories) {
		return fmt.Errorf("log path %s is outside the configured log_directories", p)
	}
	w.cfg.refs = append(w.cfg.refs, nginxRef{refLog, p})
	return nil
}

// checkKeyRef accepts certificate, key, password and htpasswd references
// inside the service prefix or a certificate directory. NGINX resolves
// relative ones against the directory of the main config file.
func checkKeyRef(w *nginxWalk, d *nginxDirective) error {
	arg := d.Args[0]
	switch {
	case strings.HasPrefix(arg, "data:"):
		return fmt.Errorf("inline key material is not supported")
	case strings.HasPrefix(arg, "engine:"), strings.HasPrefix(arg, "store:"):
		return fmt.Errorf("OpenSSL engines and stores load code")
	}
	p, err := nginxPath(w.confDir, arg)
	if err != nil {
		return err
	}
	if !insideAny(p, []string{w.s.Prefix}) && !insideAny(p, w.s.CertificateDirectories) {
		return fmt.Errorf("file %s is outside the service prefix and the configured certificate_directories", p)
	}
	if _, denied := recoveryProtected.Contains(p); denied && !insideAny(p, w.s.CertificateDirectories) {
		return fmt.Errorf("file %s is protected", p)
	}
	w.cfg.refs = append(w.cfg.refs, nginxRef{refCertificate, p})
	return nil
}

func checkContentRef(w *nginxWalk, d *nginxDirective) error {
	// Directory references conventionally end in "/" (alias /srv/www/x/).
	arg := d.Args[0]
	if len(arg) > 1 {
		arg = strings.TrimSuffix(arg, "/")
	}
	p, err := nginxPath(w.s.Prefix, arg)
	if err != nil {
		return err
	}
	if !slices.Contains(w.s.ContentDirectories, p) && !insideAny(p, w.s.ContentDirectories) {
		return fmt.Errorf("directory %s is outside the configured content_directories", p)
	}
	w.cfg.refs = append(w.cfg.refs, nginxRef{refContent, p})
	return nil
}

// includePattern resolves an include argument (relative to the main config
// directory, as NGINX does) and keeps it strictly inside the service prefix.
// Globs are limited to * and ? in the final component, which match no
// leading dot (glob(3) without GLOB_PERIOD, as NGINX calls it).
func (w *nginxWalk) includePattern(arg string) (string, error) {
	p, err := nginxPath(w.confDir, arg)
	if err != nil {
		return "", err
	}
	dir, base := path.Split(p)
	if strings.ContainsAny(dir, "*?[]") || strings.ContainsAny(base, "[]") {
		return "", fmt.Errorf("include globs may only use * and ? in the file name")
	}
	if base == "" || strings.HasPrefix(base, ".") {
		return "", fmt.Errorf("include of hidden files is not allowed")
	}
	if p == w.s.Prefix || !within(p, w.s.Prefix) {
		return "", fmt.Errorf("include %s is outside the service prefix %s", p, w.s.Prefix)
	}
	if insideAny(p, w.s.LogDirectories) || secrets.IsCredentialTarget(p) || p == w.s.PIDFile {
		return "", fmt.Errorf("include %s names a log, PID or credential file", p)
	}
	for _, name := range nginxTempDirectories {
		if within(p, w.s.Prefix+"/"+name) {
			return "", fmt.Errorf("include %s reaches into the %s directory NGINX writes request data to", p, name)
		}
	}
	return p, nil
}

// nginxPath resolves an NGINX file argument against base and requires the
// result to be clean, so lexical containment sees the path NGINX opens.
func nginxPath(base, arg string) (string, error) {
	if arg == "" || strings.ContainsAny(arg, "$\\") {
		return "", fmt.Errorf("file path %q must be literal: variables and escapes are not supported", short(arg))
	}
	p := arg
	if !strings.HasPrefix(p, "/") {
		p = base + "/" + p
	}
	if path.Clean(p) != p {
		return "", fmt.Errorf("file path %q must be clean (no '.', '..' or repeated '/')", short(arg))
	}
	return p, nil
}

func insideAny(p string, dirs []string) bool {
	for _, d := range dirs {
		if p != d && within(p, d) {
			return true
		}
	}
	return false
}

func checkAddHeader(w *nginxWalk, d *nginxDirective) error {
	if strings.EqualFold(d.Args[0], "X-Cvke-Worker") {
		return fmt.Errorf("X-Cvke-Worker is reserved for the attested health location")
	}
	if len(d.Args) == 3 && d.Args[2] != "always" {
		return fmt.Errorf("third parameter must be always")
	}
	return nil
}

func checkListen(w *nginxWalk, d *nginxDirective) error {
	addr := d.Args[0]
	host, port, err := nginxListenAddress(addr)
	if err != nil {
		return err
	}
	for _, p := range d.Args[1:] {
		switch {
		case p == "default_server", p == "ssl", p == "http2", p == "proxy_protocol", p == "reuseport", p == "deferred", p == "bind":
		case p == "ipv6only=on", p == "ipv6only=off":
		case strings.HasPrefix(p, "backlog="), strings.HasPrefix(p, "so_keepalive="), strings.HasPrefix(p, "fastopen="):
		default:
			return fmt.Errorf("listen parameter %q is not supported", short(p))
		}
	}
	if port == w.health.Port() && !(w.healthServer && addr == w.health.Host) {
		return fmt.Errorf("port %s is reserved for the attested health server listening on %s (got %s)", port, w.health.Host, host)
	}
	return nil
}

// nginxListenAddress accepts port, *:port, IPv4[:port] and [IPv6][:port]
// with literal addresses only; NGINX would resolve host names at load.
func nginxListenAddress(a string) (string, string, error) {
	host, port := a, "80"
	switch {
	case strings.HasPrefix(a, "unix:"):
		return "", "", fmt.Errorf("unix socket listeners are not supported")
	case strings.HasPrefix(a, "["):
		end := strings.IndexByte(a, ']')
		if end < 0 {
			return "", "", fmt.Errorf("invalid listen address %q", short(a))
		}
		host = a[1:end]
		if rest := a[end+1:]; rest != "" {
			if !strings.HasPrefix(rest, ":") {
				return "", "", fmt.Errorf("invalid listen address %q", short(a))
			}
			port = rest[1:]
		}
		if ip := net.ParseIP(host); ip == nil || ip.To4() != nil {
			return "", "", fmt.Errorf("listen address %q needs a literal IPv6 address", short(a))
		}
	case strings.Trim(a, "0123456789") == "":
		host, port = "*", a
	default:
		if i := strings.LastIndexByte(a, ':'); i >= 0 {
			host, port = a[:i], a[i+1:]
		}
		if ip := net.ParseIP(host); host != "*" && (ip == nil || ip.To4() == nil) {
			return "", "", fmt.Errorf("listen address %q needs a literal IPv4 address or *", short(a))
		}
	}
	if !nginxInt([]string{port}, 1, 65535) {
		return "", "", fmt.Errorf("listen port %q must be 1..65535", short(port))
	}
	n, _ := strconv.Atoi(port)
	return host, strconv.Itoa(n), nil
}

// checkProxyPass accepts http(s)://host[:port][/uri] with a literal host or
// upstream name (variables only in the URI) or an allowlisted unix socket.
func checkProxyPass(w *nginxWalk, d *nginxDirective) error {
	scheme, rest, ok := strings.Cut(d.Args[0], "://")
	if !ok || scheme != "http" && scheme != "https" {
		return fmt.Errorf("needs an http:// or https:// upstream")
	}
	if socket, ok := strings.CutPrefix(rest, "unix:"); ok {
		socket, _, _ = strings.Cut(socket, ":")
		return w.socket(socket)
	}
	host, _, _ := strings.Cut(rest, "/")
	return nginxUpstreamHost(host)
}

// checkAppPass accepts host:port, an upstream name or an allowlisted socket.
func checkAppPass(w *nginxWalk, d *nginxDirective) error {
	if socket, ok := strings.CutPrefix(d.Args[0], "unix:"); ok {
		return w.socket(socket)
	}
	return nginxUpstreamHost(d.Args[0])
}

func checkUpstreamServer(w *nginxWalk, d *nginxDirective) error {
	if socket, ok := strings.CutPrefix(d.Args[0], "unix:"); ok {
		if err := w.socket(socket); err != nil {
			return err
		}
	} else if err := nginxUpstreamHost(d.Args[0]); err != nil {
		return err
	}
	for _, p := range d.Args[1:] {
		name, _, _ := strings.Cut(p, "=")
		switch name {
		case "weight", "max_conns", "max_fails", "fail_timeout", "backup", "down", "slow_start", "resolve":
		default:
			return fmt.Errorf("upstream server parameter %q is not supported", short(p))
		}
	}
	return nil
}

func (w *nginxWalk) socket(p string) error {
	if !slices.Contains(w.s.UpstreamSockets, p) || engineSocket(p) {
		return fmt.Errorf("unix socket %q is not in the configured upstream_sockets (container engine sockets are never allowed)", short(p))
	}
	w.cfg.refs = append(w.cfg.refs, nginxRef{refSocket, p})
	return nil
}

func nginxUpstreamHost(h string) error {
	if h == "" {
		return fmt.Errorf("empty upstream address")
	}
	if strings.Contains(h, "$") {
		return fmt.Errorf("upstream host must be literal: variables are not supported")
	}
	host, port := h, ""
	if strings.HasPrefix(h, "[") {
		end := strings.IndexByte(h, ']')
		if end < 0 || net.ParseIP(h[1:end]) == nil {
			return fmt.Errorf("invalid upstream address %q", short(h))
		}
		host, port = "", strings.TrimPrefix(h[end+1:], ":")
		if h[end+1:] != "" && !strings.HasPrefix(h[end+1:], ":") {
			return fmt.Errorf("invalid upstream address %q", short(h))
		}
	} else if i := strings.LastIndexByte(h, ':'); i >= 0 {
		host, port = h[:i], h[i+1:]
		if port == "" {
			return fmt.Errorf("invalid upstream address %q", short(h))
		}
	}
	if host != "" && (!nginxName(host) || strings.HasPrefix(host, "-")) || port != "" && !nginxInt([]string{port}, 1, 65535) {
		return fmt.Errorf("invalid upstream address %q", short(h))
	}
	return nil
}

func checkResolver(_ *nginxWalk, d *nginxDirective) error {
	for _, a := range d.Args {
		if strings.HasPrefix(a, "valid=") || a == "ipv6=on" || a == "ipv6=off" || a == "ipv4=on" || a == "ipv4=off" {
			continue
		}
		host := a
		if strings.HasPrefix(a, "[") {
			host, _, _ = strings.Cut(strings.TrimPrefix(a, "["), "]")
		} else if h, p, ok := strings.Cut(a, ":"); ok && nginxInt([]string{p}, 1, 65535) {
			host = h
		}
		if net.ParseIP(host) == nil {
			return fmt.Errorf("resolver %q must be a literal address", short(a))
		}
	}
	return nil
}

func checkReturn(_ *nginxWalk, d *nginxDirective) error {
	code := d.Args[0]
	if nginxInt([]string{code}, 100, 599) {
		return nil
	}
	if len(d.Args) == 1 && (strings.HasPrefix(code, "http://") || strings.HasPrefix(code, "https://") || strings.HasPrefix(code, "$scheme")) {
		return nil
	}
	return fmt.Errorf("needs a status code 100..599 or a redirect URL")
}

func checkRewrite(_ *nginxWalk, d *nginxDirective) error {
	if len(d.Args) == 3 {
		return checkOneOf("last", "break", "redirect", "permanent")(nil, &nginxDirective{Args: d.Args[2:]})
	}
	return nil
}

func checkSet(_ *nginxWalk, d *nginxDirective) error {
	if !strings.HasPrefix(d.Args[0], "$") || !nginxName(d.Args[0][1:]) {
		return fmt.Errorf("needs a $variable name")
	}
	return nil
}

func nginxName(s string) bool {
	return s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") == ""
}

func nginxInt(args []string, min, max int) bool {
	if len(args) != 1 || args[0] == "" || len(args[0]) > 9 || strings.Trim(args[0], "0123456789") != "" {
		return false
	}
	n, err := strconv.Atoi(args[0])
	return err == nil && n >= min && n <= max
}
