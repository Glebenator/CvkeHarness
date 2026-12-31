// Tests secret masking, policy triggers, credential-target matching, and literal registration.

package secrets

import (
	"strings"
	"sync"
	"testing"
	"time"
)

func TestMask(t *testing.T) {
	tests := []struct{ name, input, want string }{
		{"truncated PEM", "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n... (output truncated)", "REDACTED\n... (output truncated)"},
		{"truncated PGP", "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nlQOYBGKingYBCADfJZodYFq7qYuHm1f6lzFPfm6J\n... (output truncated)", "REDACTED\n... (output truncated)"},
		{"Spring", "spring.datasource.password=hunter2", "spring.datasource.password=REDACTED"},
		{"Helm", "helm --set db.password=hunter2", "helm --set db.password=REDACTED"},
		{"MySQL", "mysql --password=hunter2", "mysql --password=REDACTED"},
		{"flag", "--db-password=x", "--db-password=REDACTED"},
		{"dotted YAML key", "config.token: x", "config.token: REDACTED"},
		{"Postgres", "PGPASSWORD=x", "PGPASSWORD=REDACTED"},
		{"camel password", "dbPassword=x", "dbPassword=REDACTED"},
		{"MySQL env", "MYSQL_PWD=x", "MYSQL_PWD=REDACTED"},
		{"secret key", "secret_key=x", "secret_key=REDACTED"},
		{"secret key base", "SECRET_KEY_BASE=x", "SECRET_KEY_BASE=REDACTED"},
		{"camel secret key", "secretKey=x", "secretKey=REDACTED"},
		{"credentials field", "credentials=x", "credentials=REDACTED"},
		{"path suffix", "./db/password=fixture", "./db/password=fixture"},
		{"path with punctuation", "./db/conf..password=fixture", "./db/conf..password=fixture"},
		{"removed YAML line", "-password: hunter2", "-password: REDACTED"},
		{"truncated JSON escape", `{"data":"line\nAKIA0123456789ABCDEF\n...`, `{"data":"line\nREDACTED\n...`},
		{"escaped GitHub", `'x\nghp_1234567890abcdefghij1234567890abcdef'`, `'x\nREDACTED'`},
		{"URL encoded delimiter", "key%3DAKIA0123456789ABCDEF", "key%3DREDACTED"},
		{"JSON named value", `[{"name":"DB_PASSWORD","value":"hunter2"}]`, `[{"name":"DB_PASSWORD","value":"REDACTED"}]`},
		{"JSON named value before key", `{"value":{"nested":[1,2]},"key":"dbPassword"}`, `{"value":"REDACTED","key":"dbPassword"}`},
		{"YAML named value", "- name: DB_PASSWORD\n  value: hunter2", "- name: DB_PASSWORD\n  value: REDACTED"},
		{"YAML named value before key", "- value: hunter2 # keep\n  key: 'dbPassword'\n- name: port\n  value: 42", "- value: REDACTED # keep\n  key: 'dbPassword'\n- name: port\n  value: 42"},
		{"empty assignment", "password=", "password="},
		{"nested credential block", "credentials:\n  token:\n    value: hunter2", "credentials:\n  REDACTED"},
		{"tab-indented block", "\tpassword: |\n\t\thunter2\n\tnext: intact", "\tpassword: REDACTED\n\tnext: intact"},
		{"indentless YAML sequence", "password:\n- hunter2\nnext: intact", "password:\n- REDACTED\nnext: intact"},
		{"unescaped URI at sign", "mongodb+srv://u:p@ss@host/", "mongodb+srv://REDACTED@host/"},
		{"GitHub auth header", "Authorization: token X", "Authorization: token REDACTED"},
		{"auth assignment", "authorization=Bearer X", "authorization=Bearer REDACTED"},
		{"set cookie", "Set-Cookie: session=X", "Set-Cookie: REDACTED"},
		{"JSON escapes", `{"password":"a\"b\\c", "api_key" : "words here","next":"intact"}`, `{"password":"REDACTED", "api_key" : "REDACTED","next":"intact"}`},
		{"JSON scalars", `{"token":123456,"next":42}`, `{"token":"REDACTED","next":42}`},
		{"JSON escaped key", `{"pass\u0077ord":"private text"}`, `{"pass\u0077ord":"REDACTED"}`},
		{"JSON embedded", `{"message":"password=\"words here\"\nnext line"}`, `{"message":"password=\"REDACTED\"\nnext line"}`},
		{"JSON encoded object", `{"message":"{\"token\":123456,\"status\":42}"}`, `{"message":"{\"token\":\"REDACTED\",\"status\":42}"}`},
		{"JSON PEM", `{"key":"-----BEGIN PRIVATE KEY-----\nprivate text\n-----END PRIVATE KEY-----","next":true}`, `{"key":"REDACTED","next":true}`},
		{"YAML quotes", "db_password: 'can''t show' # keep\nclientSecret: \"a\\\"b\"\n", "db_password: 'REDACTED' # keep\nclientSecret: \"REDACTED\"\n"},
		{"YAML plain", "token: words here # keep\nnext: intact", "token: REDACTED # keep\nnext: intact"},
		{"YAML URLs", "api_key: https://quiet.example/keys?part=second\nnext: intact", "api_key: REDACTED\nnext: intact"},
		{"YAML flow", "{password: words here, next: intact}", "{password: REDACTED, next: intact}"},
		{"YAML block", "settings:\n  password: |- # keep\n    words here\n    more private words\n  next: intact\n", "settings:\n  password: REDACTED # keep\n  next: intact\n"},
		{"diff key values", "diff --git a/app.yaml b/app.yaml\n+password: words here\n+status: ready\n", "diff --git a/app.yaml b/app.yaml\n+password: REDACTED\n+status: ready\n"},
		{"query", "https://example.test/?api_key=words&format=json", "https://example.test/?api_key=REDACTED&format=json"},
		{"URI", "postgres://db-user:p%40ss@db.example:5432/app", "postgres://REDACTED@db.example:5432/app"},
		{"URI empty username", "redis://:credential@db.example/0", "redis://REDACTED@db.example/0"},
		{"header", "Authorization: bEaReR headerSecret\r\nAccept: text/plain", "Authorization: bEaReR REDACTED\r\nAccept: text/plain"},
		{"multiple", "password=private token=other; status=ok", "password=REDACTED token=REDACTED; status=ok"},
		{"prefix overlap", "Authorization: Bearer ghp_1234567890abcdefghij1234567890abcdef", "Authorization: Bearer REDACTED"},
		{"unchanged", "token-bucket.go secretary.txt https://git@example.test/repo secret_ref=env://NAME", "token-bucket.go secretary.txt https://git@example.test/repo secret_ref=env://NAME"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := Mask(test.input)
			if got != test.want {
				t.Errorf("Mask() = %q, want %q", got, test.want)
			}
			if again := Mask(got); again != got {
				t.Errorf("second Mask() = %q, want %q", again, got)
			}
		})
	}
}

func TestPolicyTrigger(t *testing.T) {
	tests := []struct {
		name, input string
		want        bool
	}{
		{"documented AWS key", "AKIAIOSFODNN7EXAMPLE", false},
		{"example before real key", "AKIAIOSFODNN7EXAMPLE AKIA0123456789ABCDEF", true},
		{"short truncated PEM", "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n... (output truncated)", false},
		{"long truncated PEM", "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAMIIEpAIBAAKCAQEAMIIEpAIB\n... (output truncated)", true},
		{"truncated PGP", "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nlQOYBGKingYBCADfJZodYFq7qYuHm1f6lzFPfm6J\n... (output truncated)", true},
		{"truncated JSON escape", `{"data":"line\nAKIA0123456789ABCDEF\n...`, true},
		{"escaped GitHub", `'x\nghp_1234567890abcdefghij1234567890abcdef'`, true},
		{"URL encoded delimiter", "key%3DAKIA0123456789ABCDEF", true},
		{"AWS access key", "key: AKIA0123456789ABCDEF", true},
		{"AWS session key", "ASIA0123456789ABCDEF", true},
		{"GitHub token", "ghp_1234567890abcdefghij1234567890abcdef", true},
		{"GitHub fine-grained token", "github_pat_1234567890abcdefghij1234567890abcdef", true},
		{"GitLab", "glpat-1234567890abcdefghij", true},
		{"Slack", "xoxb-1234567890-abcdefghij", true},
		{"Stripe", "rk_test_1234567890abcdefghij1234567890abcdef", true},
		{"GCP", "AIza0123456789abcdefghijklmnopqrstuvwxy", true},
		{"JWT", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.ZXhhbXBsZS1zaWduYXR1cmU", true},
		{"PEM", "-----BEGIN RSA PRIVATE KEY-----\nprivate text\n-----END RSA PRIVATE KEY-----", true},
		{"PEM description", "look for -----BEGIN PRIVATE KEY-----", false},
		{"diff", "diff --git a/token-bucket.go b/token-bucket.go\n+ secret = config.DefaultSecret", false},
		{"credential field", `{"api_key":"example-value","token":"placeholder"}`, false},
		{"URL", "https://example.test/token?secret=docs", false},
		{"SSH URL", "ssh://git@example.test/repo", false},
		{"short provider prefixes", "ghp_example ASIA-2026 sk_test_example AIzaExample", false},
		{"header template", "Authorization: Bearer YOUR_TOKEN", false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := PolicyTrigger(test.input); got != test.want {
				t.Errorf("PolicyTrigger() = %t, want %t", got, test.want)
			}
		})
	}
}

func TestIsCredentialTarget(t *testing.T) {
	tests := []struct {
		path string
		want bool
	}{
		{"~/.ssh/", true}, {".aws/credentials", true}, {"/home/me/.azure/azureProfile.json", true},
		{"./.kube/./config", true}, {"~/.gnupg", true}, {"/Users/me/.codex/auth.json", true},
		{".cvkeharness/config.json", true}, {".docker/config.json", true}, {"/etc/./shadow", true},
		{"etc/shadow", true}, {"/proc/123/../self/environ", true}, {"proc/*/environ", true},
		{"~/.netrc", true}, {".pgpass", true}, {".npmrc", true}, {"./stack/.env", true},
		{"./secret.pem", true}, {"keys/server.key", true}, {`C:\Users\me\.SSH\config`, true},
		{`C:\Users\me\tls\TEST.PEM`, true}, {`C:\Users\me\tls\test.key. `, true},
		{`C:\..\..\Windows\System32`, false},
		{"token-bucket.go", false}, {"secretary.txt", false}, {"my.ssh/config", false},
		{".ssh/../README.md", false}, {"~/.aws/../notes.txt", false}, {"shadow", false},
		{"/tmp/etc/shadow", false}, {"/etc/shadow.example", false}, {".env.example", false},
		{"/proc/self/task/123/environ", true}, {"/proc/1/task/1/environ", true}, {"/proc/self/task/1/environ", true},
		{"/Users/me/.SSH/id_rsa", true}, {"/Users/me/.Aws/credentials", true}, {"server.KEY", true},
		{".env.production", true}, {".env.local", true}, {".env.sample", false}, {".env.production.template", false},
		{"user@host:.ssh/id_rsa", true}, {"host:.env", true}, {"[::1]:.env", true},
		{"id_rsa", true}, {"keys/id_ed25519", true}, {"keys/id_ecdsa", true}, {"/etc/gshadow", true},
		{".git-credentials", true}, {".vault-token", true}, {"~/.config/gcloud/credentials.db", true},
		{"~/.config/gh/hosts.yml", true}, {"~/.pypirc", true}, {"~/.curlrc", true}, {"~/.wgetrc", true},
		{"~/.netrc", true}, {"~/.npmrc", true}, {"~/.docker/config.json", true},
		{"key.p12", true}, {"key.pfx", true}, {".bash_history", true}, {".zsh_history", true},
		{"", false}, {"key.backup", false},
		{"./id_r\u017fa", true}, {"./id_ecd\u017fa", true}, {"./.git-credential\u017f", true},
		{"./.pgpa\u017fs", true}, {"~/.ba\u017fh_history", true}, {"~/.cvkeharne\u017fs/db", true},
		{"~/.\u017f\u017fh/config", true}, {"~/.\uff53\uff53\uff48/config", true}, {"SERVER.\u212aEY", true},
		{"./.git-credential\ufb06", false},
		{"/private/etc/shadow", true}, {"/System/Volumes/Data/private/etc/shadow", true},
		{"/private/etc/gshadow", true}, {"/System/Volumes/Data/Users/a/.ssh/id_rsa", true},
		{"/private/tmp/etc/shadow", false},
	}
	for _, test := range tests {
		t.Run(test.path, func(t *testing.T) {
			if got := IsCredentialTarget(test.path); got != test.want {
				t.Errorf("IsCredentialTarget(%q) = %t, want %t", test.path, got, test.want)
			}
		})
	}
}

func TestRegisterLiteralConcurrent(t *testing.T) {
	const literal = "unshaped [credential] with \"quotes\""
	const partial = "unshaped"
	RegisterLiteral("")
	RegisterLiteral(partial)
	RegisterLiteral("819273")
	RegisterLiteral("REDACTED-extended-credential")
	if got := Mask("value: REDACTED-extended-credential"); got != "value: REDACTED" {
		t.Errorf("Mask() of a secret starting with the mask marker = %q", got)
	}
	if got := Mask("819273"); got != `"REDACTED"` {
		t.Errorf("Mask() of a JSON number = %q", got)
	}

	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			RegisterLiteral(literal)
			got := Mask(`{"value":"unshaped [credential] with \"quotes\""}`)
			if want := `{"value":"REDACTED"}`; got != want {
				t.Errorf("Mask() = %q, want %q", got, want)
			}
		})
	}
	wg.Wait()
}

func TestRegisteredLiteralRepresentations(t *testing.T) {
	if RegisterLiteral("1") {
		t.Error("registered a one-byte literal")
	}
	for _, test := range []struct{ literal, input, want string }{
		{"p@ss word/x", "?q=p%40ss+word%2Fx", "?q=REDACTED"},
		{"p@ss word/x", "/p@ss%20word%2Fx", "/REDACTED"},
		{`q"uote\back`, `echo '{"m":"q\"uote\\back"}'`, `echo '{"m":"REDACTED"}'`},
		{"s3cr3t-value-with\nnewline", `s3cr3t-value-with\nnewline`, "REDACTED"},
		{"tail-AKIA0123456789ABCDEF-end", "tail-AKIA0123456789ABCDEF-end", "REDACTED"},
		{"tail-AKIA0123456789ABCDEF-end", "found tail-AKIA0123456789ABCDEF-end in output", "found REDACTED in output"},
		{"tail-AKIA0123456789ABCDEF-end", `{"msg":"tail-AKIA0123456789ABCDEF-end","n":1}`, `{"msg":"REDACTED","n":1}`},
	} {
		if !RegisterLiteral(test.literal) {
			t.Fatalf("registration failed for %q", test.literal)
		}
		got := Mask(test.input)
		if got != test.want || Mask(got) != got {
			t.Errorf("Mask(%q) = %q, want stable %q", test.input, got, test.want)
		}
	}
}

func largeInput() string {
	return strings.Repeat("healthy service token-bucket ---BEGIN malformed\n", 1<<15) +
		"\n-----BEGIN PRIVATE KEY-----\nprivate data\n-----END PRIVATE KEY-----"
}

func TestMaskLargeInput(t *testing.T) {
	done := make(chan string, 1)
	go func() { done <- Mask(largeInput()) }()
	select {
	case got := <-done:
		if !strings.HasSuffix(got, "\nREDACTED") || strings.Contains(got, "private data") {
			t.Fatal("multiline private key leaked in large input")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("masking 1.5 MiB exceeded 10 seconds")
	}
}

func BenchmarkMaskLargeInput(b *testing.B) {
	input := largeInput()
	b.SetBytes(int64(len(input)))
	b.ReportAllocs()
	for b.Loop() {
		Mask(input)
	}
}

func TestMaxLiteralLen(t *testing.T) {
	before := MaxLiteralLen()
	value := strings.Repeat("q", before+40) + "-max-literal-len"
	if !RegisterLiteral(value) {
		t.Fatal("not registered")
	}
	if got := MaxLiteralLen(); got < len(value) {
		t.Fatalf("MaxLiteralLen() = %d, want at least %d", got, len(value))
	}
}

const referenceError = `build provider for connection "anthropic": API key env://ANTHROPIC_API_KEY: environment variable ANTHROPIC_API_KEY is not set; export ANTHROPIC_API_KEY or change this secret_ref to file://, exec://, or keychain://`

func TestMaskKeepsSecretReferenceValues(t *testing.T) {
	for _, input := range []string{
		referenceError,
		"api_key: file:///home/u/.cvkeharness/keys/anthropic",
		"api_key: file:///home/u/.cvkeharness/keys/anthropic\n",
		`api_key: "keychain://cvkeharness/anthropic"`,
		`api_key: 'env://ANTHROPIC_API_KEY'`,
		`api_key: "env://X"`,
		"api_key:\n  env://ANTHROPIC_API_KEY\n",
		"api_key:\n  \"env://ANTHROPIC_API_KEY\"\n",
		"api_key:\n  'env://ANTHROPIC_API_KEY'\n",
		"api_key: |-\n  env://ANTHROPIC_API_KEY\n",
		"api_key: >-\n  env://ANTHROPIC_API_KEY\n",
		"api_key: |-\n  env://ANTHROPIC_API_KEY",
		"api_key: env://X",
		"api_key: env://X\n",
		"api_key: env://X\r\n",
		"api_key: env://X \t\n\n  \n",
	} {
		if got := Mask(input); got != input {
			t.Errorf("Mask(%q) = %q, want unchanged", input, got)
		}
	}
}

func TestMaskStillMasksLiterals(t *testing.T) {
	if !RegisterLiteral("known-value-0123456") {
		t.Fatal("registration failed")
	}
	for _, test := range []struct{ input, want string }{
		{"api_key: sk-ant-abc123def456", "api_key: REDACTED"},
		{"token=env-but-not-a-ref", "token=REDACTED"},
		{`api_key: "env://X hunter2"`, `api_key: "REDACTED"`},
		{"api_key: 'env://X hunter2'", "api_key: 'REDACTED'"},
		{"api_key: env://X hunter2", "api_key: REDACTED"},
		{"api_key: env://X: hunter2", "api_key: REDACTED"},
		{"api_key: env://X;hunter2", "api_key: REDACTED"},
		{`api_key: "env://X\x20hunter2"`, `api_key: "REDACTED"`},
		{"{api_key: env://X hunter2, model: m}", "{api_key: REDACTED, model: m}"},
		{"api_key: env://prefix-known-value-0123456-suffix", "api_key: REDACTED"},
		{"api_key: env://known-value-0123456", "api_key: REDACTED"},
		{"api_key: env://", "api_key: REDACTED"},
		{"api_key: ENV://X", "api_key: REDACTED"},
		{"api_key:\n  env://X hunter2\nnext: ok", "api_key:\n  REDACTED\nnext: ok"},
		{"api_key:\n  \"env://X hunter2\"\nnext: ok", "api_key:\n  REDACTED\nnext: ok"},
		{"api_key:\n  env://X\n  hunter2\nnext: ok", "api_key:\n  REDACTED\nnext: ok"},
		{"api_key: |-\n  env://X\n  hunter2\nnext: ok", "api_key: REDACTED\nnext: ok"},
		{"api_key: >-\n  env://X hunter2\nnext: ok", "api_key: REDACTED\nnext: ok"},
		{"api_key: exec:///bin/helper?arg=token=hunter2", "api_key: exec:///bin/helper?arg=token=REDACTED"},
		{"token=exec:///usr/local/bin/helper; status=ok", "token=REDACTED; status=ok"},
		{"token=env://X, status=ok", "token=REDACTED, status=ok"},
		{"api_key: env://X # note", "api_key: REDACTED # note"},
		{"- api_key: env://X\n- api_key: env://Y\n", "- api_key: REDACTED\n- api_key: env://Y\n"},
		{"items:\n  - api_key: env://X\n  - api_key: env://Y\n", "items:\n  - api_key: REDACTED\n  - api_key: env://Y\n"},
		{"api_key: |-\n  \"env://X\"\n", "api_key: REDACTED\n"},
		{"api_key: >-\n  'env://X'\n", "api_key: REDACTED\n"},
		{`api_key: "'env://X'"`, `api_key: "REDACTED"`},
		{`api_key: '"env://X"'`, `api_key: 'REDACTED'`},
	} {
		if got := Mask(test.input); got != test.want {
			t.Errorf("Mask(%q) = %q, want %q", test.input, got, test.want)
		}
	}
}

func TestMaskReferenceBeforeLaterLinesMatchesBaseline(t *testing.T) {
	for _, test := range []struct{ name, input, baseline string }{
		{"sibling key", "api_key: env://X\nnext: ok", "api_key: REDACTED\nnext: ok"},
		{"sibling secret key", "api_key: env://X\npassword: hunter2", "api_key: REDACTED\npassword: REDACTED"},
		{"same-indent sibling key", "  api_key: env://X\n  model: m", "  api_key: REDACTED\n  model: m"},
		{"bracket line", "api_key: env://X\n]", "api_key: REDACTED\n]"},
		{"bracket line after a flow value", "[api_key: env://X hunter2\n]", "[api_key: REDACTED\n]"},
		{"closing brace line", "{\n  api_key: env://X\n}", "{\n  api_key: REDACTED\n}"},
		{"flow comma on the next line", "{api_key: env://X\n, model: m}", "{api_key: REDACTED\n, model: m}"},
		{"dedent", "  api_key: env://X\nnext: ok", "  api_key: REDACTED\nnext: ok"},
		{"dedent to a secret key", "  api_key: env://X\npassword: hunter2", "  api_key: REDACTED\npassword: REDACTED"},
		{"sequence item", "- api_key: env://X\n- password: hunter2\n", "- api_key: REDACTED\n- password: REDACTED\n"},
		{"sequence of references", "- api_key: env://X\n- api_key: env://Y\nnext: ok", "- api_key: REDACTED\n- api_key: REDACTED\nnext: ok"},
		{"nested sequence of references", "items:\n  - api_key: env://X\n  - api_key: env://Y\nnext: ok", "items:\n  - api_key: REDACTED\n  - api_key: REDACTED\nnext: ok"},
		{"hunter2 on the reference line", "api_key: env://X hunter2\nnext: ok", "api_key: REDACTED\nnext: ok"},
		{"blank line and comment", "api_key: env://X\n\n# note\n", "api_key: REDACTED\n\n# note\n"},
		{"document marker", "api_key: env://X\n---\nnext: ok", "api_key: REDACTED\n---\nnext: ok"},
		{"indented document end", "api_key: env://X\n  ...\n", "api_key: REDACTED\n  ...\n"},
		{"quoted child", "api_key:\n  \"env://ANTHROPIC_API_KEY\"\nnext: ok", "api_key:\n  REDACTED\nnext: ok"},
		{"single-quoted child", "api_key:\n  'env://ANTHROPIC_API_KEY'\nnext: ok", "api_key:\n  REDACTED\nnext: ok"},
		{"literal block", "api_key: |-\n  env://ANTHROPIC_API_KEY\nnext: ok", "api_key: REDACTED\nnext: ok"},
		{"folded block", "api_key: >-\n  env://ANTHROPIC_API_KEY\nnext: ok", "api_key: REDACTED\nnext: ok"},
		{"nested assignment", "api_key: exec:///bin/helper?arg=token=hunter2\nnext: ok", "api_key: REDACTED\nnext: ok"},
	} {
		t.Run(test.name, func(t *testing.T) {
			assertBaseline(t, test.input, test.baseline)
			if got := Mask(test.input); strings.Contains(got, "hunter2") {
				t.Errorf("Mask(%q) = %q shows hunter2", test.input, got)
			}
		})
	}
}

func TestMaskIneligibleReferenceMatchesBaseline(t *testing.T) {
	for _, test := range []struct{ name, input, baseline string }{
		{"nested assignment after a double-quoted reference", `{api_key: "exec://x?token=", password: "hunter2"}`, `{api_key: "REDACTED", password: "REDACTED"}`},
		{"nested assignment after a single-quoted reference", `{api_key: 'exec://x?token=', password: 'hunter2'}`, `{api_key: 'REDACTED', password: 'REDACTED'}`},
		{"quoted bracket key", `"[": token=env://hunter2, done`, `"[": token=REDACTED, done`},
		{"unterminated double quote", `api_key: "env://hunter2`, `api_key: "REDACTED`},
		{"unterminated single quote", `api_key: 'env://hunter2`, `api_key: 'REDACTED`},
		{"flow mapping", "{api_key: env://X, model: m}", "{api_key: REDACTED, model: m}"},
		{"flow mapping across lines", "{api_key: env://X,\n  model: m}", "{api_key: REDACTED,\n  model: m}"},
		{"quoted flow value", `{api_key: "env://X" , model: m}`, `{api_key: "REDACTED" , model: m}`},
		{"flow sequence", "[x, api_key: env://X]", "[x, api_key: REDACTED]"},
		{"closed flow mapping", "{api_key: env://X}", "{api_key: REDACTED}"},
		{"flow mapping before a secret", "{api_key: env://X, password: hunter2}", "{api_key: REDACTED, password: REDACTED}"},
		{"clip block", "api_key: |\n  env://X\n", "api_key: REDACTED\n"},
		{"keep block", "api_key: >+\n  env://X\n", "api_key: REDACTED\n"},
		{"indentation indicator", "api_key: |2-\n  env://X\n", "api_key: REDACTED\n"},
		{"block header comment", "api_key: |- # note\n  env://X\n", "api_key: REDACTED # note\n"},
		{"blank line before the block body", "api_key: |-\n\n  env://X\n", "api_key: REDACTED\n"},
		{"comment before a child value", "api_key: # note\n  env://X\n", "api_key: # note\n  REDACTED\n"},
		{"sequence entry child", "api_key:\n- env://X\n", "api_key:\n- REDACTED\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			assertBaseline(t, test.input, test.baseline)
			if got := Mask(test.input); strings.Contains(got, "hunter2") {
				t.Errorf("Mask(%q) = %q shows hunter2", test.input, got)
			}
		})
	}
}

func TestMaskBoundsAssignmentsInsideKeptReference(t *testing.T) {
	for _, test := range []struct{ input, want string }{
		{`api_key: "env://x?token:hunter2"`, `api_key: "env://x?token:REDACTED"`},
		{`api_key: 'env://x?token:hunter2'`, `api_key: 'env://x?token:REDACTED'`},
		{"api_key: \"exec://x?token=\"\n", "api_key: \"exec://x?token=\"\n"},
		{"api_key: 'exec://x?token='\n", "api_key: 'exec://x?token='\n"},
		{"api_key:\n  \"env://x?token:hunter2\"\n", "api_key:\n  \"env://x?token:REDACTED\"\n"},
		{"api_key: |-\n  env://x?token:hunter2\n", "api_key: |-\n  env://x?token:REDACTED\n"},
		{"token=exec://x?token=env://hunter2", "token=exec://x?token=REDACTED"},
	} {
		if got := Mask(test.input); got != test.want {
			t.Errorf("Mask(%q) = %q, want %q", test.input, got, test.want)
		}
	}
}

func assertBaseline(t *testing.T, input, baseline string) {
	t.Helper()
	if got := baselineMaskText(input, nil); got != baseline {
		t.Fatalf("eebd7a1 masker gives %q for %q, not %q", got, input, baseline)
	}
	if got := Mask(input); got != baseline {
		t.Errorf("Mask(%q) = %q, want baseline %q", input, got, baseline)
	}
}

func TestMaskReferenceBeforeContinuationMatchesBaselineWithPredatingPlainScalarLimitation(t *testing.T) {
	for _, test := range []struct{ name, input, baseline string }{
		{"indented continuation", "api_key: env://X\n  hunter2\nnext: ok", "api_key: REDACTED\n  hunter2\nnext: ok"},
		{"continuation after a blank line", "  api_key: env://X\n\n    hunter2\n  next: ok", "  api_key: REDACTED\n\n    hunter2\n  next: ok"},
		{"same-indent text", "api_key: env://X\nhunter2\nnext: ok", "api_key: REDACTED\nhunter2\nnext: ok"},
		{"indented same-indent text", "  api_key: env://X\n  hunter2", "  api_key: REDACTED\n  hunter2"},
		{"equals continuation", "token=env://X\n  hunter2", "token=REDACTED\n  hunter2"},
		{"indented bracket line then text", "api_key: env://X\n  ]\n  hunter2", "api_key: REDACTED\n  ]\n  hunter2"},
		{"bracket then text", "api_key: env://X\n  ] hunter2", "api_key: REDACTED\n  ] hunter2"},
		{"indented sequence marker", "api_key: env://X\n  - hunter2", "api_key: REDACTED\n  - hunter2"},
		{"sequence marker at column 0", "api_key: env://X\n- hunter2", "api_key: REDACTED\n- hunter2"},
		{"sequence marker under a sequence entry", "- api_key: env://X\n  - hunter2\n", "- api_key: REDACTED\n  - hunter2\n"},
		{"flow mapping continuation", "{api_key: env://X\n  hunter2, model: m}", "{api_key: REDACTED\n  hunter2, model: m}"},
		{"brace on its own line", "{\napi_key: env://X\nhunter2 }", "{\napi_key: REDACTED\nhunter2 }"},
		{"brace on its own line with two lines", "{\n  api_key: env://X\n  hunter2\n  hunter3 }\nnext: ok", "{\n  api_key: REDACTED\n  hunter2\n  hunter3 }\nnext: ok"},
		{"flow continuation dedented below the key", "{\n    api_key: env://X\n  hunter2 }", "{\n    api_key: REDACTED\n  hunter2 }"},
		{"flow continuation with a sequence marker", "{\n  api_key: env://X\n  - hunter2 }", "{\n  api_key: REDACTED\n  - hunter2 }"},
		{"text after a closing quote", `api_key: "env://X"` + "\n  hunter2", `api_key: "REDACTED"` + "\n  hunter2"},
		{"text after a closing quote in a flow mapping", `{api_key: "env://X" hunter2, model: m}`, `{api_key: "REDACTED" hunter2, model: m}`},
		{"text after a literal block", "api_key: |-\n  env://X\nhunter2 }", "api_key: REDACTED\nhunter2 }"},
		{"text after a child scalar", "api_key:\n  env://X\nhunter2 }", "api_key:\n  REDACTED\nhunter2 }"},
	} {
		t.Run(test.name, func(t *testing.T) {
			assertBaseline(t, test.input, test.baseline)
		})
	}
}

func TestMaskNestedReferencesInLinearTime(t *testing.T) {
	input := "api_key: " + strings.Repeat("exec://x?token=", 20000) + "X"
	done := make(chan string, 1)
	go func() { done <- Mask(input) }()
	select {
	case got := <-done:
		if want := "api_key: exec://x?token=REDACTED"; got != want {
			t.Errorf("Mask() = %q, want %q", got, want)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("masking nested references exceeded 10 seconds")
	}
}

func TestMaskManyBlockAndChildValuesInLinearTime(t *testing.T) {
	const blocks, tailBytes, scale = 125, 100 << 10, 4
	build := func(n int) (string, string) {
		tail := strings.Repeat("R", tailBytes*n/blocks)
		return strings.Repeat("password: |-\n  env://X\napi_key:\n  env://X\n", n) + tail,
			strings.Repeat("password: REDACTED\napi_key:\n  REDACTED\n", n) + tail
	}
	best := func(n, runs int) time.Duration {
		input, want := build(n)
		var fastest time.Duration
		for i := range runs {
			start := time.Now()
			got := Mask(input)
			elapsed := time.Since(start)
			if got != want {
				t.Fatalf("Mask() did not mask every block and child value (%d blocks)", n)
			}
			if i == 0 || elapsed < fastest {
				fastest = elapsed
			}
		}
		return fastest
	}
	for attempt := 1; ; attempt++ {
		small := best(blocks, 3)
		large := best(blocks*scale, 2)
		ratio := float64(large) / float64(max(small, time.Microsecond))
		if ratio <= 10 {
			return
		}
		if attempt < 3 {
			continue
		}
		t.Fatalf("masking %dx the input took %.1fx as long (%v vs %v); want close to %dx", scale, ratio, large, small, scale)
	}
}

func TestMaskEmptyBlockScalar(t *testing.T) {
	for _, test := range []struct{ input, want string }{
		{"api_key: |-\n", "api_key: REDACTED\n"},
		{"api_key: |-", "api_key: REDACTED"},
		{"api_key: |-\nnext: ok", "api_key: REDACTED\nnext: ok"},
		{"api_key: >-\r\nnext: ok", "api_key: REDACTED\r\nnext: ok"},
		{"  api_key: >\n  next: ok", "  api_key: REDACTED\n  next: ok"},
	} {
		if got := Mask(test.input); got != test.want {
			t.Errorf("Mask(%q) = %q, want %q", test.input, got, test.want)
		}
	}
}

func TestValidLiteral(t *testing.T) {
	for _, rejected := range []string{"", "1", "12345", "REDACTED"} {
		if ValidLiteral(rejected) {
			t.Errorf("ValidLiteral(%q) = true, want false", rejected)
		}
		if RegisterLiteral(rejected) {
			t.Errorf("RegisterLiteral(%q) = true, want false", rejected)
		}
	}
	for _, accepted := range []string{"123456", "redacted", "REDACTED-extended-credential"} {
		if !ValidLiteral(accepted) {
			t.Errorf("ValidLiteral(%q) = false, want true", accepted)
		}
	}
}
