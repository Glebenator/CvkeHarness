package secrets

import (
	"strings"
	"sync"
	"testing"
	"time"
)

func TestMask(t *testing.T) {
	tests := []struct{ name, input, want string }{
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
		{"YAML block", "credentials:\n  password: |- # keep\n    words here\n    more private words\n  next: intact\n", "credentials:\n  password: REDACTED # keep\n  next: intact\n"},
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
		{"/proc/self/task/123/environ", false}, {"", false}, {"key.backup", false},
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
