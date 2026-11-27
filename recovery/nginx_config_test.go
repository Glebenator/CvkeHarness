package recovery

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"
)

func testNGINXConfig() string {
	return `worker_processes 1;
pid /lab/nginx.pid;
error_log stderr notice;
events { worker_connections 128; }
http {
 access_log off;
 default_type text/plain;
 client_body_temp_path /lab/client_body_temp_path;
 proxy_temp_path /lab/proxy_temp_path;
 fastcgi_temp_path /lab/fastcgi_temp_path;
 uwsgi_temp_path /lab/uwsgi_temp_path;
 scgi_temp_path /lab/scgi_temp_path;
 server { listen 127.0.0.1:8080;
  location = /health { add_header X-Cvke-Worker $pid always; return 200 "healthy"; }
  location / { return 200 "original"; }
 }
}`
}

func testNGINXService() NGINXService {
	return NGINXService{Name: "test", Binary: "/usr/sbin/nginx", Prefix: "/lab", ConfigPath: "/lab/nginx.conf", PIDFile: "/lab/nginx.pid", HealthURL: "http://127.0.0.1:8080/health", HealthStatus: 200, HealthSHA256: sum([]byte("healthy")), TimeoutSeconds: 3}
}

// prodNGINXService adds the operator reference lists production configs use.
func prodNGINXService() NGINXService {
	s := testNGINXService()
	s.CertificateDirectories = []string{"/etc/letsencrypt/live"}
	s.ContentDirectories = []string{"/srv/www"}
	s.LogDirectories = []string{"/var/log/nginx"}
	s.UpstreamSockets = []string{"/run/app/app.sock", "/run/php/php-fpm.sock"}
	return s
}

// prodNGINXConfig wraps http-level content with the service invariants.
func prodNGINXConfig(main, http string) string {
	return `user root;
worker_processes 2;
pid /lab/nginx.pid;
error_log /var/log/nginx/error.log warn;
` + main + `
events { worker_connections 1024; multi_accept on; }
http {
    log_format main '$remote_addr - $remote_user [$time_local] "$request" '
                    '$status $body_bytes_sent "$http_referer" "$http_user_agent"';
    access_log /var/log/nginx/access.log main;
    default_type application/octet-stream;
    sendfile on; tcp_nopush on; server_tokens off; keepalive_timeout 65;
    client_body_temp_path /lab/client_body_temp_path;
    proxy_temp_path /lab/proxy_temp_path;
    fastcgi_temp_path /lab/fastcgi_temp_path;
    uwsgi_temp_path /lab/uwsgi_temp_path;
    scgi_temp_path /lab/scgi_temp_path;
    server {
        listen 127.0.0.1:8080;
        location = /health { access_log off; add_header X-Cvke-Worker $pid always; return 200 "healthy"; }
    }
` + http + `
}
`
}

var acceptedNGINX = map[string]string{
	"TLS reverse proxy with upstream keepalive": prodNGINXConfig("", `
    upstream app_backend {
        least_conn;
        server 10.0.0.11:8080 weight=5 max_fails=3 fail_timeout=30s;
        server app2.internal:8080 backup;
        server [2001:db8::10]:8080;
        server unix:/run/app/app.sock;
        keepalive 32;
        keepalive_timeout 60s;
        keepalive_requests 1000;
    }
    server {
        listen 443 ssl;
        listen [::]:443 ssl;
        http2 on;
        server_name example.com www.example.com *.example.org ~^(?<sub>[a-z]+)\.example\.net$ "~^(?<n>\d{2,3})\.example\.com$";
        ssl_certificate /etc/letsencrypt/live/example.com/fullchain.pem;
        ssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;
        ssl_trusted_certificate tls/chain.pem; # resolved against the config directory
        ssl_dhparam /lab/tls/dhparam.pem;
        ssl_protocols TLSv1.2 TLSv1.3;
        ssl_ciphers 'ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256';
        ssl_prefer_server_ciphers off;
        ssl_session_cache shared:SSL:10m;
        ssl_session_timeout 1d;
        ssl_session_tickets off;
        ssl_stapling on;
        ssl_stapling_verify on;
        resolver 1.1.1.1 [2606:4700:4700::1111] valid=300s;
        resolver_timeout 5s;
        access_log /var/log/nginx/example.access.log main buffer=32k flush=5s;
        error_log /var/log/nginx/example.error.log warn;
        add_header Strict-Transport-Security "max-age=63072000; includeSubDomains" always;
        add_header X-Frame-Options DENY;
        client_max_body_size 25m;
        location / {
            proxy_pass http://app_backend;
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_set_header Host $host;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
            proxy_set_header X-Forwarded-Proto $scheme;
            proxy_read_timeout 90s; proxy_send_timeout 90s; proxy_connect_timeout 5s;
            proxy_buffering on;
            proxy_redirect off;
            proxy_next_upstream error timeout http_502;
        }
        location ^~ /static/ { proxy_pass https://cdn.example.com:8443/assets$request_uri; proxy_ssl_server_name on; }
        location /admin/ { auth_basic "restricted"; auth_basic_user_file htpasswd; allow 10.0.0.0/8; deny all; proxy_pass http://10.0.0.12:9000; }
    }`),
	"HTTP to HTTPS redirect": prodNGINXConfig("", `
    server {
        listen 80 default_server;
        listen [::]:80 default_server ipv6only=on;
        server_name _;
        location ^~ /.well-known/acme-challenge/ { root /srv/www/acme; default_type "text/plain"; }
        location / { return 301 https://$host$request_uri; }
    }`),
	"static site with gzip and try_files": prodNGINXConfig("", `
    server {
        listen 0.0.0.0:8081;
        server_name static.example.com;
        root /srv/www/site;
        index index.html index.htm;
        charset utf-8;
        gzip on;
        gzip_types text/css application/javascript application/json image/svg+xml;
        gzip_comp_level 5; gzip_min_length 256; gzip_proxied any; gzip_vary on;
        types { text/html html htm; application/wasm wasm; }
        location / { try_files $uri $uri/ /index.html; }
        location ~* \.(?:css|js|woff2?)$ { expires 30d; add_header Cache-Control "public, immutable"; access_log off; }
        location /downloads/ { alias /srv/www/files/; autoindex on; }
        error_page 404 /404.html;
        error_page 500 502 503 504 /50x.html;
        location = /404.html { internal; }
    }`),
	"websocket proxy with upgrade headers": prodNGINXConfig("", `
    map $http_upgrade $connection_upgrade {
        default upgrade;
        ''      close;
    }
    upstream ws_backend { server 127.0.0.1:9001; server 127.0.0.1:9002; ip_hash; }
    server {
        listen 8082;
        server_name ws.example.com;
        location /ws/ {
            proxy_pass http://ws_backend;
            proxy_http_version 1.1;
            proxy_set_header Upgrade $http_upgrade;
            proxy_set_header Connection $connection_upgrade;
            proxy_read_timeout 3600s;
        }
    }`),
	"rate-limited API with map": prodNGINXConfig("", `
    limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;
    limit_conn_zone $binary_remote_addr zone=addr:10m;
    map $http_x_api_key $api_client {
        default anonymous;
        ~^key-(?<id>[a-z0-9]+)$ $id;
        hostnames;
    }
    server {
        listen 8083;
        location /api/ {
            limit_req zone=api burst=20 nodelay;
            limit_req_status 429;
            limit_conn addr 10;
            if ($request_method = OPTIONS) { add_header Access-Control-Allow-Origin "*"; return 204; }
            rewrite ^/api/v1/(.*)$ /v1/$1 break;
            set $upstream_tag "api";
            proxy_set_header X-Client $api_client;
            proxy_pass http://10.0.0.20:8000;
        }
        location @fallback { return 503; }
    }`),
	"PHP-FPM over an allowlisted socket": prodNGINXConfig("", `
    server {
        listen 8084;
        root /srv/www/php;
        index index.php;
        location ~ \.php$ {
            try_files $uri =404;
            fastcgi_split_path_info ^(.+\.php)(/.+)$;
            fastcgi_pass unix:/run/php/php-fpm.sock;
            fastcgi_index index.php;
            fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
        }
    }`),
}

func TestNGINXAcceptsProductionConfigs(t *testing.T) {
	s := prodNGINXService()
	if err := s.validate(); err != nil {
		t.Fatal(err)
	}
	for name, cfg := range acceptedNGINX {
		t.Run(name, func(t *testing.T) {
			got, err := parseNGINXConfig(s, []byte(cfg), nil)
			if err != nil {
				t.Fatal(err)
			}
			if got.Resources != (NGINXResources{Workers: 2, ConnectionsPerWorker: 1024}) {
				t.Fatalf("resources %+v", got.Resources)
			}
			// Any accepted config may replace any other: structure, upstreams,
			// listeners and TLS are reviewable values, not pinned shape.
			if _, _, err = validateNGINXChange(s, []byte(acceptedNGINX["HTTP to HTTPS redirect"]), []byte(cfg), nil); err != nil {
				t.Fatal(err)
			}
		})
	}
	if err := (func() error {
		_, err := parseNGINXConfig(testNGINXService(), []byte(testNGINXConfig()), nil)
		return err
	})(); err != nil {
		t.Fatalf("minimal standalone config: %v", err)
	}
}

// Each rejected config names the directive and the line it is on.
func TestNGINXRejectsWithDirectiveAndLine(t *testing.T) {
	s := prodNGINXService()
	for _, tc := range []struct {
		where, snippet, directive, reason string
	}{
		{"main", "load_module /lab/modules/ngx_http_lua.so;", "load_module", "dynamic module"},
		{"main", "env LD_PRELOAD=/tmp/x.so;", "env", "process environment"},
		{"main", "working_directory /tmp;", "working_directory", "process environment"},
		{"main", "worker_rlimit_nofile 100000;", "worker_rlimit_nofile", "process environment"},
		{"main", "ssl_engine pkcs11;", "ssl_engine", "process environment"},
		{"main", "daemon off;", "daemon", "pinned"},
		{"main", "master_process off;", "master_process", "pinned"},
		{"main", "pid /tmp/other.pid;", "pid", "pinned"},
		{"main", "stream { server { listen 5353 udp; proxy_pass 10.0.0.1:53; } }", "stream", "stream/mail"},
		{"main", "mail { server { listen 25; } }", "mail", "stream/mail"},
		{"http", "lua_package_path '/tmp/?.lua';", "lua_package_path", "embedded code"},
		{"http", "perl_modules /tmp;", "perl_modules", "embedded code"},
		{"http", "js_import /lab/x.js;", "js_import", "embedded code"},
		{"server", "location /x { content_by_lua_block { return; } }", "content_by_lua_block", "embedded code"},
		{"server", "location /x { access_by_lua_file /lab/auth.lua; }", "access_by_lua_file", "embedded code"},
		{"server", "location /x { js_content main.handler; }", "js_content", "embedded code"},
		{"server", "location /x { perl Mod::handler; }", "perl", "embedded code"},
		{"http", "include /etc/nginx/nginx.conf;", "include", "outside the service prefix"},
		{"http", "include ../etc/passwd;", "include", "clean"},
		{"http", "include /lab/*/site.conf;", "include", "only use * and ?"},
		{"http", "include /lab/[a]*.conf;", "include", "only use * and ?"},
		{"http", "include /lab/.hidden.conf;", "include", "hidden"},
		{"http", "include /lab/client_body_temp_path/*;", "include", "request data"},
		{"http", "include $conf;", "include", "variables"},
		{"server", "ssl_certificate_key /etc/ssh/ssh_host_ed25519_key;", "ssl_certificate_key", "outside the service prefix"},
		{"server", "ssl_certificate_key /root/key.pem;", "ssl_certificate_key", "outside the service prefix"},
		{"server", "ssl_certificate_key /etc/letsencrypt/accounts/key.json;", "ssl_certificate_key", "outside the service prefix"},
		{"server", "ssl_certificate_key ../secrets/key.pem;", "ssl_certificate_key", "clean"},
		{"server", "ssl_certificate_key engine:pkcs11:id;", "ssl_certificate_key", "engines"},
		{"server", "ssl_certificate data:-----BEGIN;", "ssl_certificate", "inline key"},
		{"server", "ssl_certificate /lab/tls/$ssl_server_name.crt;", "ssl_certificate", "variables"},
		{"server", "ssl_password_file /etc/shadow;", "ssl_password_file", "outside the service prefix"},
		{"server", "auth_basic_user_file /etc/passwd;", "auth_basic_user_file", "outside the service prefix"},
		{"server", "error_log syslog:server=10.0.0.1 info;", "error_log", "syslog"},
		{"server", "access_log /tmp/access.log;", "access_log", "log_directories"},
		{"server", "access_log /var/log/other/access.log;", "access_log", "log_directories"},
		{"server", "access_log /var/log/nginx/$host.log;", "access_log", "variables"},
		{"server", "error_log /lab/error.log;", "error_log", "log_directories"},
		{"server", "access_log /etc/cron.d/job;", "access_log", "log_directories"},
		{"server", "location / { proxy_pass http://unix:/var/run/docker.sock:/; }", "proxy_pass", "upstream_sockets"},
		{"server", "location / { proxy_pass http://unix:/run/other.sock; }", "proxy_pass", "upstream_sockets"},
		{"server", "location / { proxy_pass http://$backend; }", "proxy_pass", "variables"},
		{"server", "location / { proxy_pass http://user@host; }", "proxy_pass", "invalid upstream"},
		{"server", "location / { proxy_pass grpc://10.0.0.1:50051; }", "proxy_pass", "http://"},
		{"server", "location / { fastcgi_pass unix:/run/containerd/containerd.sock; }", "fastcgi_pass", "upstream_sockets"},
		{"server", "location / { uwsgi_pass unix:/tmp/uwsgi.sock; }", "uwsgi_pass", "upstream_sockets"},
		{"server", "location / { scgi_pass $scgi; }", "scgi_pass", "variables"},
		{"http", "upstream u { server unix:/var/run/docker.sock; }", "server", "upstream_sockets"},
		{"http", "upstream u { server 10.0.0.1 route=a; }", "server", "parameter"},
		{"server", "location / { proxy_store on; }", "proxy_store", "writes files"},
		{"server", "location / { dav_methods PUT; }", "dav_methods", "writes files"},
		{"http", "proxy_cache_path /tmp/cache keys_zone=c:10m;", "proxy_cache_path", "deliberately unsupported"},
		{"server", "proxy_temp_path /tmp;", "proxy_temp_path", "not allowed in server"},
		{"server", "foo_bar on;", "foo_bar", "fail closed"},
		{"server", "location / { image_filter resize 10 10; }", "image_filter", "fail closed"},
		{"server", "root /etc;", "root", "content_directories"},
		{"server", "location / { alias /var/www/; }", "alias", "content_directories"},
		{"server", "root /srv/www/../../etc;", "root", "clean"},
		{"server", "add_header x-cvke-worker 1 always;", "add_header", "reserved"},
		{"server", "add_header X-Test 1 never;", "add_header", "always"},
		{"server", "listen unix:/tmp/nginx.sock;", "listen", "unix socket"},
		{"server", "listen 8080;", "listen", "reserved for the attested health server"},
		{"server", "listen 10.0.0.1:8080;", "listen", "reserved for the attested health server"},
		{"server", "listen localhost:80;", "listen", "literal IPv4"},
		{"server", "listen 443 quic;", "listen", "parameter"},
		{"server", "location / { return 200 \"x\" extra; }", "return", "number of arguments"},
		{"server", "location / { return ok; }", "return", "status code"},
		{"server", "location / { set upstream x; }", "set", "$variable"},
		{"location", "location /nested { lua_need_request_body on; }", "lua_need_request_body", "embedded code"},
		// Includes in map and types bodies are resolved like any include
		// (see the versioned fixtures); this table parses without a resolver.
		{"http", "map $a $b { include /lab/map.conf; }", "include", "cannot be resolved here"},
		{"http", "types { include /lab/mime.types; }", "include", "cannot be resolved here"},
		{"http", "upstream u { server 10.0.0.1; } upstream u2 { location / {} }", "location", "not supported in upstream"},
		{"http", "server { location / { } }", "server", "listen"},
	} {
		t.Run(tc.directive+"/"+tc.snippet, func(t *testing.T) {
			var cfg string
			switch tc.where {
			case "main":
				cfg = prodNGINXConfig(tc.snippet, "")
			case "http":
				cfg = prodNGINXConfig("", "    "+tc.snippet)
			case "server":
				cfg = prodNGINXConfig("", "    server {\n        listen 8443;\n        "+tc.snippet+"\n    }")
			case "location":
				cfg = prodNGINXConfig("", "    server {\n        listen 8443;\n        location / {\n            "+tc.snippet+"\n        }\n    }")
			}
			// The directive's own line: the snippet's line in the full file.
			index := strings.Index(cfg, tc.snippet)
			if tc.directive != tc.snippet[:min(len(tc.directive), len(tc.snippet))] {
				index += strings.Index(tc.snippet, tc.directive)
			}
			line := strings.Count(cfg[:index], "\n") + 1
			_, err := parseNGINXConfig(s, []byte(cfg), nil)
			if err == nil {
				t.Fatalf("accepted:\n%s", cfg)
			}
			want := fmt.Sprintf("/lab/nginx.conf:%d: directive %q", line, tc.directive)
			if !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("error %q\nwant %q ... %q", err, want, tc.reason)
			}
		})
	}
}

func TestNGINXPinnedAndHealthInvariants(t *testing.T) {
	s, before := testNGINXService(), testNGINXConfig()
	if _, _, err := validateNGINXChange(s, []byte(before), []byte(strings.Replace(before, "original", "changed", 1)), nil); err != nil {
		t.Fatal(err)
	}
	prod := prodNGINXConfig("", "")
	for name, candidate := range map[string]string{
		"user changed":             strings.Replace(prod, "user root;", "user nobody;", 1),
		"user removed":             strings.Replace(prod, "user root;", "", 1),
		"fake worker":              strings.Replace(prod, "X-Cvke-Worker $pid", "X-Cvke-Worker 123", 1),
		"attestation removed":      strings.Replace(prod, "add_header X-Cvke-Worker $pid always;", "", 1),
		"health listener moved":    strings.Replace(prod, "listen 127.0.0.1:8080;", "listen 127.0.0.1:8090;", 1),
		"health proxied":           strings.Replace(prod, `return 200 "healthy";`, `proxy_pass http://10.0.0.1;`, 1),
		"health rewritten earlier": strings.Replace(prod, "listen 127.0.0.1:8080;", "listen 127.0.0.1:8080; rewrite ^ /elsewhere last;", 1),
		"second health server":     strings.Replace(prod, "    server {\n        listen 127.0.0.1:8080;", "    server { listen 127.0.0.1:8080; location / {} }\n    server {\n        listen 127.0.0.1:8080;", 1),
		"temp path moved":          strings.Replace(prod, "proxy_temp_path /lab/proxy_temp_path", "proxy_temp_path /tmp", 1),
		"temp path removed":        strings.Replace(prod, "proxy_temp_path /lab/proxy_temp_path;", "", 1),
		"pid removed":              strings.Replace(prod, "pid /lab/nginx.pid;", "", 1),
		"worker overflow":          strings.Replace(prod, "worker_processes 2", "worker_processes 999999999999999999999", 1),
		"fractional worker":        strings.Replace(prod, "worker_processes 2", "worker_processes 1.5", 1),
		"duplicate workers":        strings.Replace(prod, "worker_processes 2;", "worker_processes 2; worker_processes 16;", 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := validateNGINXChange(prodNGINXService(), []byte(prod), []byte(candidate), nil); err == nil {
				t.Fatal("unsafe or unsupported candidate accepted")
			}
		})
	}
}

// The tokenizer follows ngx_conf_read_token, so quoting, escapes and
// comments can never make this walk and NGINX disagree about structure.
func TestNGINXTokenizerMatchesNGINX(t *testing.T) {
	for input, want := range map[string]string{
		`a "b c" 'd;e' f\;g;`:       `a|b c|d;e|f\;g|;`,
		`a "q\"x" 'it\'s' "\\";`:    `a|q"x|it's|\|;`,
		"a b#c; # comment ; {\n d;": "a|b#c|;|d|;",
		`a ${x}y {`:                 `a|${x}y|{`,
		`a b} c;`:                   `a|b}|c|;`,
		`if ($a = "x") {`:           `if|($a|=|x|)|{`,
		`a "";`:                     `a||;`,
		`location ~ \.php$ { x; }`:  `location|~|\.php$|{|x|;|}`,
		"a\n\"multi word\" ;":       "a|multi word|;",
		`a 'x'{`:                    `a|x|{`,
		`a "{" "}" ";";`:            `a|{|}|;|;`,
	} {
		tokens, err := nginxTokens("t", []byte(input))
		if err != nil {
			t.Fatalf("%q: %v", input, err)
		}
		var parts []string
		for _, tok := range tokens {
			if tok.kind == 'w' {
				parts = append(parts, tok.text)
			} else {
				parts = append(parts, string(tok.kind))
			}
		}
		if got := strings.Join(parts, "|"); got != want {
			t.Errorf("%q: got %s want %s", input, got, want)
		}
	}
	for _, input := range []string{
		`a "unterminated;`, `a 'x;`, `a "x"y;`, `a "x"#;`, `a b\`, "a \"x\ny\";", `a "x\ny";`, `a "x\ty";`, "a \x00;", `a "x"}`,
	} {
		if _, err := nginxTokens("t", []byte(input)); err == nil {
			t.Errorf("accepted %q", input)
		}
	}
	for _, input := range []string{"http {", "worker_processes 1", "}", "a;}", "{ a; }", "; a;", "a { b }", "http { server { }"} {
		if _, err := parseNGINXFile("t", []byte(input)); err == nil {
			t.Errorf("parsed %q", input)
		}
	}
	// A quoted brace is a value, never structure.
	ds, err := parseNGINXFile("t", []byte(`return 200 "}"; add_header X "{";`))
	if err != nil || len(ds) != 2 || ds[0].Args[1] != "}" {
		t.Fatalf("%v %+v", err, ds)
	}
}

// Includes resolve inside the prefix, are validated in place, and bind the
// exact files so a later change, addition or removal refuses execution.
func TestNGINXIncludesAreResolvedValidatedAndBound(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	prefix := filepath.Join(base, "nginx")
	for _, d := range []string{"snippets", "conf.d"} {
		if err = os.MkdirAll(filepath.Join(prefix, d), 0700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(rel, data string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(prefix, rel), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	s := testNGINXService()
	s.Prefix, s.ConfigPath, s.PIDFile = prefix, filepath.Join(prefix, "nginx.conf"), filepath.Join(prefix, "nginx.pid")
	cfg := strings.ReplaceAll(testNGINXConfig(), "/lab", prefix)
	cfg = strings.Replace(cfg, " default_type text/plain;", " include mime.types;\n include "+prefix+"/conf.d/*.conf;", 1)
	cfg = strings.Replace(cfg, `location / { return 200 "original"; }`, `location / { include snippets/proxy?.conf; return 200 "original"; }`, 1)
	write("mime.types", "types {\n    text/html html htm;\n    application/json json;\n}\n")
	write("snippets/proxy1.conf", "proxy_set_header Host $host;\nproxy_http_version 1.1;\n")
	write("snippets/.proxy2.conf", "lua_code_cache off;\n") // hidden: glob(3) skips it
	write("conf.d/b.conf", "server { listen 8081; location / { return 204; } }\n")
	write("conf.d/a.conf", "upstream app { server 127.0.0.1:9000; }\n")
	got, includes, err := validateNGINXChange(s, []byte(cfg), []byte(cfg), readNGINXInclude)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Includes) != 3 || len(includes) != 3 || len(includes[0].Files) != 2 || !strings.HasSuffix(includes[0].Files[0].Path, "a.conf") {
		t.Fatalf("include binding %+v", includes)
	}
	if err = verifyIncludes(includes); err != nil {
		t.Fatal(err)
	}
	// Directives inside included files are walked in their context and
	// reported with the included file and line.
	write("snippets/proxy3.conf", "# extra\nproxy_set_header A b;\nlua_code_cache off;\n")
	if _, err = parseNGINXConfig(s, []byte(cfg), readNGINXInclude); err == nil || !strings.Contains(err.Error(), filepath.Join(prefix, "snippets", "proxy3.conf")+`:3: directive "lua_code_cache" is blocked`) {
		t.Fatalf("included blocked directive: %v", err)
	}
	if err = verifyIncludes(includes); err == nil {
		t.Fatal("added include file not detected")
	}
	if err = os.Remove(filepath.Join(prefix, "snippets", "proxy3.conf")); err != nil {
		t.Fatal(err)
	}
	write("conf.d/a.conf", "upstream app { server 127.0.0.1:9001; }\n")
	if err = verifyIncludes(includes); err == nil {
		t.Fatal("changed include content not detected")
	}
	// Symlinked include targets are refused by the descriptor walk.
	if err = os.Remove(filepath.Join(prefix, "conf.d", "a.conf")); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink("/etc/passwd", filepath.Join(prefix, "conf.d", "a.conf")); err != nil {
		t.Fatal(err)
	}
	if _, err = parseNGINXConfig(s, []byte(cfg), readNGINXInclude); err == nil {
		t.Fatal("followed a symlinked include")
	}
	// Self-inclusion and missing literal includes fail closed.
	if _, err = parseNGINXConfig(s, []byte(strings.Replace(cfg, "include mime.types;", "include nginx.conf;", 1)), readNGINXInclude); err == nil {
		t.Fatal("self include accepted")
	}
	if _, err = parseNGINXConfig(s, []byte(strings.Replace(cfg, "include mime.types;", "include missing.types;", 1)), readNGINXInclude); err == nil {
		t.Fatal("missing include accepted")
	}
}

func TestNGINXServiceReferenceLists(t *testing.T) {
	if err := prodNGINXService().validate(); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*NGINXService){
		"cert dir in /etc/ssh":    func(s *NGINXService) { s.CertificateDirectories = []string{"/etc/ssh"} },
		"cert dir is /etc":        func(s *NGINXService) { s.CertificateDirectories = []string{"/etc"} },
		"cert dir in ~/.ssh":      func(s *NGINXService) { s.CertificateDirectories = []string{"/home/ops/.ssh"} },
		"cert dir relative":       func(s *NGINXService) { s.CertificateDirectories = []string{"certs"} },
		"cert dir glob":           func(s *NGINXService) { s.CertificateDirectories = []string{"/etc/letsencrypt/live/*"} },
		"content dir /etc":        func(s *NGINXService) { s.ContentDirectories = []string{"/etc/nginx/html"} },
		"content dir /var":        func(s *NGINXService) { s.ContentDirectories = []string{"/var"} },
		"content dir is prefix":   func(s *NGINXService) { s.ContentDirectories = []string{"/lab"} },
		"content dir inside cert": func(s *NGINXService) { s.ContentDirectories = []string{"/etc/letsencrypt/live/x"} },
		"content dir root":        func(s *NGINXService) { s.ContentDirectories = []string{"/"} },
		"log dir /tmp":            func(s *NGINXService) { s.LogDirectories = []string{"/tmp"} },
		"log dir cron":            func(s *NGINXService) { s.LogDirectories = []string{"/etc/cron.d"} },
		"log dir /var/log itself": func(s *NGINXService) { s.LogDirectories = []string{"/var/log"} },
		"docker socket":           func(s *NGINXService) { s.UpstreamSockets = []string{"/var/run/docker.sock"} },
		"rootless docker socket":  func(s *NGINXService) { s.UpstreamSockets = []string{"/run/user/1000/docker.sock"} },
		"containerd socket":       func(s *NGINXService) { s.UpstreamSockets = []string{"/run/containerd/containerd.sock"} },
		"podman socket":           func(s *NGINXService) { s.UpstreamSockets = []string{"/run/podman/podman.sock"} },
		"colima socket":           func(s *NGINXService) { s.UpstreamSockets = []string{"/Users/ops/.colima/default/docker.sock"} },
		"prefix overlaps shadow":  func(s *NGINXService) { s.Prefix, s.ConfigPath, s.PIDFile = "/etc", "/etc/nginx.conf", "/etc/nginx.pid" },
	} {
		t.Run(name, func(t *testing.T) {
			s := prodNGINXService()
			mutate(&s)
			if err := s.validate(); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	a, b := testNGINXService(), testNGINXService()
	b.LogDirectories = []string{}
	if !a.same(b) {
		t.Fatal("nil and empty lists bind differently")
	}
	b.LogDirectories = []string{"/var/log/nginx"}
	if a.same(b) {
		t.Fatal("changed list compares equal")
	}
}

func TestNGINXFixedHealthBounds(t *testing.T) {
	for _, endpoint := range []string{"https://127.0.0.1:8080/health", "http://localhost:8080/health", "http://127.0.0.1:80/health", "http://127.0.0.1:8080/health?secret=1", "http://user:pass@127.0.0.1:8080/health", "http://127.0.0.1:8080/%68ealth"} {
		s := testNGINXService()
		s.HealthURL = endpoint
		if err := s.validate(); err == nil {
			t.Fatalf("accepted %s", endpoint)
		}
	}
}

var nginxNeverAllowed = []string{
	"load_module", "env", "working_directory", "lock_file", "ssl_engine", "thread_pool", "worker_rlimit_core",
	"stream", "mail", "proxy_store", "fastcgi_store", "dav_methods", "client_body_in_file_only",
	"proxy_cache_path", "fastcgi_cache_path", "uwsgi_cache_path", "scgi_cache_path", "perl", "perl_modules", "perl_require",
	"js_import", "js_content", "njs", "lua_code_cache", "content_by_lua_block", "access_by_lua_file", "set_by_lua", "mruby_content_handler",
}

const nginxAllowedFixture = `worker_processes
pid
user
daemon master_process
pcre_jit
worker_shutdown_timeout
error_log
worker_connections
multi_accept accept_mutex
accept_mutex_delay
use
client_body_temp_path proxy_temp_path fastcgi_temp_path uwsgi_temp_path scgi_temp_path
log_format
server_names_hash_max_size server_names_hash_bucket_size variables_hash_max_size variables_hash_bucket_size map_hash_max_size map_hash_bucket_size
limit_req_zone
limit_conn_zone
access_log
sendfile gzip
charset limit_rate limit_rate_after
expires
error_page
add_header
root
alias
tcp_nopush tcp_nodelay server_tokens reset_timedout_connection absolute_redirect port_in_redirect server_name_in_redirect log_not_found log_subrequest etag autoindex autoindex_exact_size autoindex_localtime real_ip_recursive gzip_vary limit_req_dry_run limit_conn_dry_run
allow deny auth_basic
disable_symlinks
default_type send_timeout client_max_body_size client_body_buffer_size client_body_timeout types_hash_max_size types_hash_bucket_size resolver_timeout real_ip_header set_real_ip_from gzip_comp_level gzip_min_length gzip_http_version limit_req_status limit_req_log_level limit_conn_status limit_conn_log_level
index gzip_types gzip_proxied gzip_disable
gzip_buffers limit_conn
limit_req
keepalive_timeout
keepalive_requests keepalive_time
client_header_timeout client_header_buffer_size http2_max_concurrent_streams
large_client_header_buffers
underscores_in_headers ignore_invalid_headers merge_slashes http2
resolver
if_modified_since
satisfy
gzip_static
auth_basic_user_file
try_files
internal
return
rewrite
set
break
rewrite_log uninitialized_variable_warn
listen
server_name
ssl_certificate ssl_certificate_key ssl_password_file ssl_trusted_certificate ssl_client_certificate ssl_crl ssl_dhparam ssl_stapling_file ssl_session_ticket_key
ssl_protocols
ssl_ciphers ssl_session_timeout ssl_ecdh_curve ssl_verify_depth ssl_stapling_responder ssl_buffer_size
ssl_session_cache
ssl_prefer_server_ciphers ssl_session_tickets ssl_stapling ssl_stapling_verify ssl_early_data ssl_reject_handshake
ssl_verify_client
proxy_pass fastcgi_pass uwsgi_pass scgi_pass
proxy_set_header proxy_buffers fastcgi_buffers
proxy_http_version
proxy_connect_timeout proxy_read_timeout proxy_send_timeout proxy_buffer_size proxy_busy_buffers_size proxy_max_temp_file_size proxy_hide_header proxy_pass_header proxy_next_upstream_tries proxy_next_upstream_timeout proxy_set_body proxy_method proxy_headers_hash_max_size proxy_headers_hash_bucket_size proxy_ssl_name proxy_ssl_verify_depth proxy_ssl_ciphers fastcgi_index fastcgi_connect_timeout fastcgi_read_timeout fastcgi_send_timeout fastcgi_buffer_size uwsgi_read_timeout scgi_read_timeout
proxy_buffering proxy_request_buffering proxy_intercept_errors proxy_pass_request_headers proxy_pass_request_body proxy_socket_keepalive proxy_ssl_server_name proxy_ssl_verify proxy_ssl_session_reuse fastcgi_intercept_errors
proxy_redirect proxy_cookie_path proxy_cookie_domain
proxy_ignore_headers proxy_next_upstream
proxy_ssl_protocols
proxy_ssl_trusted_certificate proxy_ssl_certificate proxy_ssl_certificate_key proxy_ssl_crl
fastcgi_param uwsgi_param scgi_param
fastcgi_split_path_info
server
keepalive
least_conn ip_hash
hash random zone
`

func FuzzNGINXConfigBoundary(f *testing.F) {
	f.Add(testNGINXConfig())
	for _, cfg := range acceptedNGINX {
		f.Add(cfg)
	}
	fixtures, _ := filepath.Glob(filepath.Join(nginxFixtures, "*", "*.conf"))
	for _, p := range fixtures {
		if b, err := os.ReadFile(p); err == nil {
			f.Add(string(b))
		}
	}
	f.Add(`http { include "/etc/passwd"; }`)
	f.Add("load_module x;\n" + testNGINXConfig())
	f.Add(strings.Replace(testNGINXConfig(), `return 200 "original";`, `content_by_lua_block { ngx.say("x") }`, 1))
	f.Add(strings.Replace(testNGINXConfig(), `return 200 "original";`, `"lua_code_cache" off; return 200 "original";`, 1))
	s := prodNGINXService()
	include := fixtureIncluder()
	allowed := make(map[string]bool)
	for _, name := range strings.Fields(nginxAllowedFixture) {
		allowed[name] = true
	}
	f.Fuzz(func(t *testing.T, candidate string) {
		got, err := parseNGINXConfig(s, []byte(candidate), include)
		if err != nil {
			return
		}
		var walk func([]*nginxDirective)
		walk = func(ds []*nginxDirective) {
			for _, d := range ds {
				for _, never := range nginxNeverAllowed {
					if d.Name == never {
						t.Fatalf("accepted %q", d.Name)
					}
				}
				if strings.Contains(d.Name, "_by_lua") || strings.HasPrefix(d.Name, "lua_") || strings.HasPrefix(d.Name, "js_") {
					t.Fatalf("accepted embedded code directive %q", d.Name)
				}
				known := allowed[d.Name]
				switch d.Name {
				case "events", "http", "server", "location", "if", "upstream", "map", "types", "limit_except":
					known = true
				case "include":
					// Resolved by the fixture includer inside the prefix.
					target := ""
					if len(d.Args) == 1 {
						target = d.Args[0]
						if !strings.HasPrefix(target, "/") {
							target = "/lab/" + target
						}
					}
					if !strings.HasPrefix(path.Clean(target), "/lab/") {
						t.Fatalf("accepted include %v", d.Args)
					}
					known = true
				}
				if !known {
					t.Fatalf("accepted unknown directive %q", d.Name)
				}
				if d.Name != "map" && d.Name != "types" {
					walk(d.Children)
				}
			}
		}
		walk(got.tree)
		for _, inc := range got.Includes {
			if !strings.HasPrefix(inc.Pattern, "/lab/") {
				t.Fatalf("include outside the prefix: %s", inc.Pattern)
			}
		}
	})
}

func TestNGINXTokenLimit(t *testing.T) {
	const limit = 65536
	for _, count := range []int{limit - 1, limit, limit + 1} {
		input := strings.Repeat("x ", count)
		tokens, err := nginxTokens("boundary.conf", []byte(input))
		if count <= limit {
			if err != nil || len(tokens) != count {
				t.Fatalf("%d tokens: got %d, %v", count, len(tokens), err)
			}
		} else if err == nil || !strings.Contains(err.Error(), "token limit") {
			t.Fatalf("%d tokens: %v", count, err)
		}
	}
}

func TestNGINXBlockDepthLimit(t *testing.T) {
	const limit = 16
	for _, depth := range []int{limit - 1, limit, limit + 1} {
		input := strings.Repeat("block {", depth) + strings.Repeat("}", depth)
		_, err := parseNGINXFile("boundary.conf", []byte(input))
		if depth <= limit {
			if err != nil {
				t.Fatalf("depth %d: %v", depth, err)
			}
		} else if err == nil || !strings.Contains(err.Error(), "block nesting limit") {
			t.Fatalf("depth %d: %v", depth, err)
		}
	}
}

// U5: a preview that names files a glob include matched, or an error that
// quotes an included file, carries third-party text (anyone who can write
// the include directory chooses it): it is marked so the tool taints the
// session, and the quoted fragments are bounded and sanitised.
func TestNGINXIncludePreviewsAreMarkedUntrusted(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	prefix := filepath.Join(base, "nginx")
	if err = os.MkdirAll(filepath.Join(prefix, "conf.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(rel, data string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(prefix, rel), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s := testNGINXService()
	s.Prefix, s.ConfigPath, s.PIDFile = prefix, filepath.Join(prefix, "nginx.conf"), filepath.Join(prefix, "nginx.pid")
	plain := strings.ReplaceAll(testNGINXConfig(), "/lab", prefix)
	write("mime.types", "types {\n    text/html html;\n}\n")
	literal := strings.Replace(plain, " default_type text/plain;", " include mime.types;", 1)
	globbed := strings.Replace(plain, " default_type text/plain;", " include "+prefix+"/conf.d/*.conf;", 1)
	write("conf.d/a.conf", "upstream app { server 127.0.0.1:9000; }\n")

	_, includes, err := validateNGINXChange(s, []byte(literal), []byte(literal), readNGINXInclude)
	if err != nil {
		t.Fatal(err)
	}
	if (&ServicePlan{Includes: includes}).ListsGlobIncludes() {
		t.Fatal("a literal include was marked as listing glob matches")
	}
	_, includes, err = validateNGINXChange(s, []byte(globbed), []byte(globbed), readNGINXInclude)
	if err != nil {
		t.Fatal(err)
	}
	p := &ServicePlan{Includes: includes}
	m := Manifest{Service: p}
	raw, _ := json.Marshal(m)
	if !p.ListsGlobIncludes() || !m.ListsGlobIncludes() || !(OperationRecord{Manifest: raw}).ListsGlobIncludes() ||
		(Manifest{}).ListsGlobIncludes() || (OperationRecord{Manifest: json.RawMessage(`{}`)}).ListsGlobIncludes() {
		t.Fatal("glob include matches are not marked")
	}

	// An error quoting an included file is marked, sanitised and bounded.
	hostile := "/x/\x1b]0;pwned\x07‮" + strings.Repeat("A", 2000)
	write("conf.d/b.conf", "root \""+hostile+"\";\n")
	_, err = parseNGINXConfig(s, []byte(globbed), readNGINXInclude)
	var inc *NGINXIncludeError
	if err == nil || !errors.As(err, &inc) {
		t.Fatalf("included-file error = %v, want an NGINXIncludeError", err)
	}
	msg := err.Error()
	if strings.ContainsAny(msg, "\x1b\x07‮") || len(msg) > nginxMaxIncludeErrorBytes || !strings.Contains(msg, "b.conf") {
		t.Fatalf("included-file error not sanitised and bounded (%d bytes): %q", len(msg), msg)
	}
	if err := os.Remove(filepath.Join(prefix, "conf.d", "b.conf")); err != nil {
		t.Fatal(err)
	}
	// A file name a glob would list may not carry control characters.
	write("conf.d/evil\x1b[2J.conf", "upstream x { server 127.0.0.1:9001; }\n")
	_, err = parseNGINXConfig(s, []byte(globbed), readNGINXInclude)
	if err == nil || !errors.As(err, &inc) || strings.Contains(err.Error(), "\x1b") || !strings.Contains(err.Error(), "control character") {
		t.Fatalf("control-character include name: %v", err)
	}
	// A changed include at apply time is marked too.
	if err := verifyIncludes(includes); err == nil || !errors.As(err, &inc) {
		t.Fatalf("verifyIncludes = %v, want an NGINXIncludeError", err)
	}
	// An error in the service config itself, with no include, is not.
	blocked := strings.Replace(plain, " default_type text/plain;", " lua_code_cache off;", 1)
	if _, err := parseNGINXConfig(s, []byte(blocked), readNGINXInclude); err == nil || errors.As(err, &inc) {
		t.Fatalf("main-config error = %v, want an unmarked error", err)
	}
}
