// Tests doctor check results, report formatting, sanitization, and command exit codes.

package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/doctor"
	"github.com/glebenator/cvkeharness/internal/sandbox"
	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/securitypolicy"
	"github.com/glebenator/cvkeharness/state"
)

func writeDoctorFixtureConfig(t *testing.T, cfgDir, yamlBody string, dirPerm, filePerm os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := config.PathIn(cfgDir)
	if err := os.WriteFile(cfgPath, []byte(yamlBody), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(cfgPath, filePerm); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(cfgDir, dirPerm); err != nil {
		t.Fatal(err)
	}
}

func TestDoctorGoldenAllOK(t *testing.T) {
	home := privateTempBase(t)
	cfgDir := filepath.Join(home, config.DirName)
	writeDoctorFixtureConfig(t, cfgDir, `version: 2
connections:
  openrouter:
    name: OpenRouter
    provider: openrouter
    api_key: env://OPENROUTER_API_KEY
models:
  primary:
    connection: openrouter
    model: anthropic/claude-sonnet-4.6
security:
  version: 2
  profile: reasonable
sandbox: preferred
`, 0o700, 0o600)

	if err := os.WriteFile(filepath.Join(cfgDir, "authority.key"), []byte("0123456789abcdef0123456789abcdef"), 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := state.Open(filepath.Join(cfgDir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "audit.jsonl"), nil, 0o600); err != nil {
		t.Fatal(err)
	}

	const secretVal = "sk-or-v1-doctor-all-ok-secret-0123456789"
	resolver := config.NewResolver()
	t.Setenv("OPENROUTER_API_KEY", secretVal)

	report := RunDoctor(context.Background(), DoctorOptions{
		ConfigDir: cfgDir,
		HomeDir:   home,
		OS:        "darwin",
		Arch:      "arm64",
		SandboxStatus: func() sandbox.Status {
			return sandbox.Status{
				Available: true,
				Mechanism: "seatbelt",
				Version:   "darwin 25.5.0",
			}
		},
		Privileges:  func() HostPrivileges { return HostPrivileges{EUID: 501, InDockerGroup: false} },
		SocketProbe: func(string) bool { return false },
		LookPath: func(name string) (string, error) {
			return "/usr/bin/" + name, nil
		},
		TrustedPath: func() []string { return []string{"/usr/bin", "/bin"} },
		Resolver:    resolver,
		TCPProbe:    func(string) bool { return false },
	})

	if report.Summary.Problems != 0 || report.Summary.Warnings != 0 {
		t.Fatalf("unexpected non-OK summary: %+v\n%s", report.Summary, FormatDoctorText(report, false))
	}

	pol, err := securitypolicy.Resolve(securitypolicy.DefaultSelection())
	if err != nil {
		t.Fatal(err)
	}

	got := FormatDoctorText(report, false)
	if strings.Contains(got, secretVal) {
		t.Fatalf("doctor text output leaked secret value!")
	}
	if strings.Contains(got, "\x1b[") {
		t.Fatalf("doctor non-color output contained ANSI escape codes:\n%s", got)
	}

	normalized := got
	want := strings.Join([]string{
		"CvkeHarness Doctor (darwin/arm64)",
		"Note: doctor runs configured exec:// and keychain:// helpers to verify them (--no-resolve skips this)",
		"",
		"Sandbox",
		"  [OK]   Mechanism                 seatbelt (darwin 25.5.0) — Tier A confinement active",
		"  [OK]   Sandbox mode              interactive: preferred (config), unattended: required (always)",
		"  [OK]   Privileges & sockets      not root, not in docker group, no reachable container sockets",
		"  [OK]   Tier A caveat             ps, top and lsof cannot run in Tier A (setuid binaries and other processes' task information are blocked); run them as approved Tier B commands",
		"  [OK]   Scheduled service checks  launchctl cannot run under the macOS sandbox, so service_inspect is refused in scheduled jobs (unattended runs require the sandbox); interactive runs ask before running it unconfined",
		"  [OK]   Container TCP API         nothing listening on localhost ports 2375 or 2376",
		"",
		"Configuration & State",
		"  [OK]   Config directory          ~/.cvkeharness (owner-only 0700)",
		"  [OK]   Config file               ~/.cvkeharness/config.yaml (owner-only 0600, schema v2)",
		"  [OK]   State files               authority.key (0600), state.db (0600), audit.jsonl (0600)",
		"",
		"Security Policy",
		"  [OK]   Effective policy          reasonable (policy_hash: " + pol.Hash + ")",
		"",
		"Secrets",
		"  [OK]   OpenRouter API key        env://OPENROUTER_API_KEY resolves",
		"",
		"Trusted PATH",
		"  [OK]   Core binaries             sh=/usr/bin/sh, cat=/usr/bin/cat, ls=/usr/bin/ls, grep=/usr/bin/grep, find=/usr/bin/find, git=/usr/bin/git",
		"",
		"Summary: 12 ok, 0 warnings, 0 problems",
		"",
	}, "\n")
	if runtime.GOOS == "windows" {
		normalized = strings.ReplaceAll(normalized, `\`, `/`)
	}
	if normalized != want {
		t.Fatalf("golden all-ok mismatch:\n--- GOT ---\n%s--- WANT ---\n%s", normalized, want)
	}

	rawJSON, err := FormatDoctorJSON(report)
	if err != nil {
		t.Fatalf("FormatDoctorJSON: %v", err)
	}
	if strings.Contains(string(rawJSON), secretVal) {
		t.Fatalf("doctor JSON output leaked secret value!")
	}
	var decoded DoctorReport
	if err := json.Unmarshal(rawJSON, &decoded); err != nil {
		t.Fatalf("json.Unmarshal doctor output: %v\n%s", err, rawJSON)
	}
	if decoded.Platform != "darwin/arm64" {
		t.Fatalf("JSON platform = %q, want darwin/arm64", decoded.Platform)
	}
	if decoded.Summary != (doctor.Summary{OK: 12, Warnings: 0, Problems: 0}) {
		t.Fatalf("JSON summary = %+v, want 12/0/0", decoded.Summary)
	}
	if len(decoded.Checks) != 12 {
		t.Fatalf("JSON checks len = %d, want 12", len(decoded.Checks))
	}
	var shape map[string]json.RawMessage
	if err := json.Unmarshal(rawJSON, &shape); err != nil {
		t.Fatal(err)
	}
	if len(shape) != 3 || shape["platform"] == nil || shape["summary"] == nil || shape["checks"] == nil {
		t.Fatalf("JSON top-level keys changed: %s", rawJSON)
	}
	var checks []map[string]json.RawMessage
	if err := json.Unmarshal(shape["checks"], &checks); err != nil {
		t.Fatal(err)
	}
	for _, c := range checks {
		for k := range c {
			switch k {
			case "group", "id", "name", "status", "message", "next_step":
			default:
				t.Fatalf("unexpected check key %q in %s", k, rawJSON)
			}
		}
	}
}

func TestDoctorGoldenSeveralProblems(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix chmod 0755/0644 permission checks apply on Unix hosts")
	}
	home := privateTempBase(t)
	cfgDir := filepath.Join(home, config.DirName)
	writeDoctorFixtureConfig(t, cfgDir, `version: 2
connections:
  openai:
    name: OpenAI
    provider: openai
    api_key: env://MISSING_OPENAI_KEY
models:
  primary:
    connection: openai
    model: gpt-5
security:
  version: 2
  profile: llm_advisor
sandbox: required
env_passthrough:
  - HTTPS_PROXY
`, 0o700, 0o600)

	if err := os.WriteFile(filepath.Join(cfgDir, "authority.key"), []byte("keydata"), 0o644); err != nil {
		t.Fatal(err)
	}

	resolver := config.NewResolver()
	t.Setenv("MISSING_OPENAI_KEY", "")
	if err := os.Unsetenv("MISSING_OPENAI_KEY"); err != nil {
		t.Fatal(err)
	}

	report := RunDoctor(context.Background(), DoctorOptions{
		ConfigDir: cfgDir,
		HomeDir:   home,
		OS:        "linux",
		Arch:      "amd64",
		SandboxStatus: func() sandbox.Status {
			return sandbox.Status{
				Available: false,
				Mechanism: "landlock",
				Reason:    "kernel does not support Landlock",
			}
		},
		Privileges: func() HostPrivileges {
			return HostPrivileges{EUID: 1000, InDockerGroup: true}
		},
		SocketProbe: func(p string) bool { return p == "/var/run/docker.sock" },
		LookPath: func(name string) (string, error) {
			if name == "grep" {
				return "", errors.New("not found")
			}
			return "/usr/bin/" + name, nil
		},
		TrustedPath: func() []string { return []string{"/usr/bin", "/bin"} },
		Resolver:    resolver,
		TCPProbe:    func(addr string) bool { return addr == "127.0.0.1:2375" },
	})

	if report.Summary.Problems == 0 || report.Summary.Warnings == 0 {
		t.Fatalf("expected both problems and warnings, got %+v", report.Summary)
	}

	pol, err := securitypolicy.Resolve(&securitypolicy.Selection{
		Version: securitypolicy.SchemaVersion,
		Profile: securitypolicy.ProfileLLMAdvisor,
	})
	if err != nil {
		t.Fatal(err)
	}

	normalized := FormatDoctorText(report, false)

	want := strings.Join([]string{
		"CvkeHarness Doctor (linux/amd64)",
		"Note: doctor runs configured exec:// and keychain:// helpers to verify them (--no-resolve skips this)",
		"",
		"Sandbox",
		"  [FAIL] Mechanism             The read sandbox is unavailable. In required mode, commands that need it are blocked. In preferred mode, each one asks for approval before running unconfined. Unattended runs always require the sandbox.",
		"                               Next: Enable kernel Landlock (ABI v1+).",
		"  [OK]   Sandbox mode          interactive: required (config), unattended: required (always)",
		"  [WARN] Privileges & sockets  docker group ⇒ Tier A socket unconfined; reachable sockets: /var/run/docker.sock",
		"                               Next: Run CvkeHarness as an unprivileged user outside the docker group.",
		"  [OK]   no_new_privs caveat   Tier A sets PR_SET_NO_NEW_PRIVS; setuid helpers (such as ping) are unavailable in confined reads",
		"  [WARN] Container TCP API     something is listening on 127.0.0.1:2375 (container-engine API port); any command the agent runs can reach it",
		"                               Next: Turn off the engine's TCP listener and use its Unix socket, or require TLS client certificates on 2376.",
		"",
		"Configuration & State",
		"  [OK]   Config directory      ~/.cvkeharness (owner-only 0700)",
		"  [OK]   Config file           ~/.cvkeharness/config.yaml (owner-only 0600, schema v2)",
		"  [WARN] Env passthrough       PASSTHROUGH_WARNING",
		"                               Next: Remove HTTPS_PROXY from env_passthrough unless Tier B commands need it.",
		"  [FAIL] State files           authority.key ~/.cvkeharness/authority.key has permissions 0644, expected 0600",
		"                               Next: chmod 600 ~/.cvkeharness/authority.key",
		"",
		"Security Policy",
		"  [OK]   Effective policy      llm advisor (policy_hash: " + pol.Hash + ")",
		"",
		"Secrets",
		"  [FAIL] OpenAI API key        env://MISSING_OPENAI_KEY failed to resolve: environment variable MISSING_OPENAI_KEY is not set",
		"                               Next: Export MISSING_OPENAI_KEY in the environment or switch to file:// or keychain://.",
		"",
		"Trusted PATH",
		"  [FAIL] Core binaries         missing core binaries: grep (found: sh=/usr/bin/sh, cat=/usr/bin/cat, ls=/usr/bin/ls, find=/usr/bin/find, git=/usr/bin/git)",
		"                               Next: Install grep into a trusted PATH directory (/usr/bin:/bin).",
		"",
		"Summary: 5 ok, 3 warnings, 4 problems",
		"",
	}, "\n")
	passWarn := (&config.Config{EnvPassthrough: []string{"HTTPS_PROXY"}}).EnvPassthroughWarnings()
	if len(passWarn) != 1 {
		t.Fatalf("expected one passthrough warning for HTTPS_PROXY, got %q", passWarn)
	}
	want = strings.Replace(want, "PASSTHROUGH_WARNING", passWarn[0], 1)
	if normalized != want {
		t.Fatalf("golden problems mismatch:\n--- GOT ---\n%s--- WANT ---\n%s", normalized, want)
	}

	rawJSON, err := FormatDoctorJSON(report)
	if err != nil {
		t.Fatalf("FormatDoctorJSON: %v", err)
	}
	var decoded DoctorReport
	if err := json.Unmarshal(rawJSON, &decoded); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if decoded.Summary != (doctor.Summary{OK: 5, Warnings: 3, Problems: 4}) {
		t.Fatalf("JSON summary = %+v, want 5/3/4", decoded.Summary)
	}
	for _, c := range decoded.Checks {
		if c.Status != DoctorOK && c.NextStep == "" {
			t.Errorf("non-OK check %s missing next_step", c.ID)
		}
	}
}

func TestDoctorSanitizesANSIAndBidiInDynamicStrings(t *testing.T) {
	home := privateTempBase(t)
	cfgDir := filepath.Join(home, config.DirName)
	report := RunDoctor(context.Background(), DoctorOptions{
		ConfigDir: cfgDir,
		HomeDir:   home,
		OS:        "linux",
		Arch:      "amd64",
		SandboxStatus: func() sandbox.Status {
			return sandbox.Status{
				Available: false,
				Mechanism: "landlock",
				Reason:    "\x1b[31mFAKE\x1b[0m \x1b]8;;https://evil.example\x07click\x1b]8;;\x07 \u202espoof",
				Warnings:  []string{"warn\x1b[2Jclear\r\nforged"},
			}
		},
		Privileges:  func() HostPrivileges { return HostPrivileges{EUID: 1000} },
		SocketProbe: func(string) bool { return false },
		LookPath:    func(name string) (string, error) { return "/usr/bin/" + name, nil },
		TrustedPath: func() []string { return []string{"/usr/bin"} },
		TCPProbe:    func(string) bool { return false },
	})

	txt := FormatDoctorText(report, false)
	for _, forbidden := range []string{"\x1b", "\u202e", "\r"} {
		if strings.Contains(txt, forbidden) {
			t.Fatalf("doctor output contains unsanitized control/escape %q:\n%q", forbidden, txt)
		}
	}
}

func TestDoctorCLICommandExitCodesAndJSONFlag(t *testing.T) {
	home, cfgDir := setupCmdHome(t)
	_ = home
	writeDoctorFixtureConfig(t, cfgDir, `version: 2
connections:
  openrouter:
    name: OpenRouter
    provider: openrouter
    api_key: env://DOCTOR_TEST_API_KEY
models:
  primary:
    connection: openrouter
    model: anthropic/claude-sonnet-4.6
sandbox: preferred
`, 0o700, 0o600)

	const secretVal = "sk-or-v1-cli-doctor-secret-never-print"
	t.Setenv("DOCTOR_TEST_API_KEY", secretVal)
	t.Setenv("NO_COLOR", "1")

	t.Cleanup(func() {
		if dCmd, _, err := rootCmd.Find([]string{"doctor"}); err == nil && dCmd != nil {
			_ = dCmd.Flags().Set("json", "false")
			_ = dCmd.Flags().Set("no-resolve", "false")
		}
	})

	code, out, errOut := runRootCmd(t, "doctor")
	if code != 0 {
		t.Fatalf("doctor exited %d, want 0\nstdout:\n%s\nstderr:\n%s", code, out, errOut)
	}
	if strings.Contains(out, secretVal) || strings.Contains(errOut, secretVal) {
		t.Fatal("doctor CLI leaked secret value")
	}
	if !strings.Contains(out, "env://DOCTOR_TEST_API_KEY resolves\n") || strings.Contains(out, "bytes") {
		t.Fatalf("doctor CLI output must say the secret resolves without its length:\n%s", out)
	}
	if !strings.Contains(out, "Note: doctor runs configured exec:// and keychain:// helpers to verify them") {
		t.Fatalf("doctor CLI output missing the helper note:\n%s", out)
	}
	if strings.Contains(out, "\x1b[") {
		t.Fatalf("doctor CLI emitted ANSI escapes despite NO_COLOR/non-TTY:\n%s", out)
	}

	code, out, errOut = runRootCmd(t, "doctor", "--json")
	if code != 0 {
		t.Fatalf("doctor --json exited %d, want 0\nstdout:\n%s\nstderr:\n%s", code, out, errOut)
	}
	var parsed DoctorReport
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		t.Fatalf("doctor --json output invalid JSON: %v\n%s", err, out)
	}
	if parsed.Summary.Problems != 0 {
		t.Fatalf("expected 0 problems, got %+v", parsed.Summary)
	}

	t.Setenv("DOCTOR_TEST_API_KEY", "")
	code, out, _ = runRootCmd(t, "doctor", "--json")
	if code != 1 {
		t.Fatalf("doctor --json with broken secret exited %d, want 1\nstdout:\n%s", code, out)
	}
	var parsedErr DoctorReport
	if err := json.Unmarshal([]byte(out), &parsedErr); err != nil {
		t.Fatalf("doctor --json failing run emitted invalid JSON: %v\n%s", err, out)
	}
	if parsedErr.Summary.Problems == 0 {
		t.Fatalf("expected >=1 problem when secret fails to resolve, got %+v", parsedErr.Summary)
	}

	code, out, _ = runRootCmd(t, "doctor", "--json=false", "--no-resolve")
	if code != 0 || !strings.Contains(out, "env://DOCTOR_TEST_API_KEY not checked (--no-resolve)") ||
		!strings.Contains(out, "Note: secret_refs are not resolved (--no-resolve)") ||
		strings.Contains(out, "helpers to verify them") {
		t.Fatalf("doctor --no-resolve exited %d:\n%s", code, out)
	}
}

func doctorTestOptions(home, cfgDir string) DoctorOptions {
	return DoctorOptions{
		ConfigDir: cfgDir,
		HomeDir:   home,
		OS:        "darwin",
		Arch:      "arm64",
		SandboxStatus: func() sandbox.Status {
			return sandbox.Status{Available: true, Mechanism: "seatbelt", Version: "darwin 25.5.0"}
		},
		Privileges:  func() HostPrivileges { return HostPrivileges{EUID: 501} },
		SocketProbe: func(string) bool { return false },
		LookPath:    func(name string) (string, error) { return "/usr/bin/" + name, nil },
		TrustedPath: func() []string { return []string{"/usr/bin", "/bin"} },
		TCPProbe:    func(string) bool { return false },
	}
}

func findDoctorCheck(t *testing.T, report DoctorReport, id string) doctor.Check {
	t.Helper()
	for _, c := range report.Checks {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("no %s check in %+v", id, report.Checks)
	return doctor.Check{}
}

func assertShortLines(t *testing.T, text string) {
	t.Helper()
	for _, line := range strings.Split(text, "\n") {
		if n := len([]rune(line)); n > 400 {
			t.Errorf("line is %d characters: %q", n, line)
		}
	}
}

func TestDoctorMissingConfigIsOneWarning(t *testing.T) {
	home := privateTempBase(t)
	cfgDir := filepath.Join(home, config.DirName)
	report := RunDoctor(context.Background(), doctorTestOptions(home, cfgDir))
	text := FormatDoctorText(report, false)

	if report.Summary.Warnings != 1 || report.Summary.Problems != 0 {
		t.Fatalf("missing config: want exactly 1 warning, got %+v\n%s", report.Summary, text)
	}
	c := findDoctorCheck(t, report, "config.file")
	if c.Name != "Config" || c.Status != DoctorWarning || c.Message != "No configuration found. Run cvkeharness config init, then set a connection and a primary model." {
		t.Fatalf("config check = %+v", c)
	}
	for _, id := range []string{"policy.effective", "secrets.refs"} {
		if c := findDoctorCheck(t, report, id); c.Status != DoctorOK || c.Message != "skipped (no config)" {
			t.Errorf("%s = %+v, want skipped (no config)", id, c)
		}
	}
	if c := findDoctorCheck(t, report, "state.files"); c.Message != "none present yet (authority.key, state.db, audit.jsonl)" {
		t.Errorf("state.files = %+v", c)
	}
	for _, forbidden := range []string{home, "migrate", "Config directory", "Deprecation", "hmac.key", "will be created"} {
		if strings.Contains(text, forbidden) {
			t.Errorf("output contains %q:\n%s", forbidden, text)
		}
	}
}

func TestDoctorMissingConfigShowsBadDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix directory modes")
	}
	home := privateTempBase(t)
	cfgDir := filepath.Join(home, config.DirName)
	if err := os.Mkdir(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	report := RunDoctor(context.Background(), doctorTestOptions(home, cfgDir))
	if c := findDoctorCheck(t, report, "config.dir"); c.Status != DoctorProblem || c.NextStep != "chmod 700 ~/.cvkeharness" {
		t.Fatalf("config.dir = %+v", c)
	}
	if c := findDoctorCheck(t, report, "policy.effective"); c.Message != "skipped (config not loaded)" {
		t.Fatalf("policy.effective = %+v", c)
	}
}

const doctorV1Config = `api_keys:
  openrouter: sk-or-v1-doctorv1fixturesecret000000001
  tavily: tvly-doctorv1fixturesecret0003
max_tokens: 4096
routing_mode: auto_within_policy
routing_enabled: true
safety_mode: llm_judge
safety_model: fixture/safety-model
default_model: fixture/default-model
planning_model: fixture/planning-model
execution_model: fixture/execution-model
curation_model: fixture/curation-model
allowed_commands:
  - df
capability_policy: strict
memory_capture: declarations
approved_models:
  - fixture/approved-model
favorite_models:
  - fixture/favorite-model
`

func TestDoctorV1ConfigIsOneShortLine(t *testing.T) {
	home := privateTempBase(t)
	cfgDir := filepath.Join(home, config.DirName)
	writeDoctorFixtureConfig(t, cfgDir, doctorV1Config, 0o700, 0o600)
	report := RunDoctor(context.Background(), doctorTestOptions(home, cfgDir))

	c := findDoctorCheck(t, report, "config.file")
	want := doctor.Check{
		Group:    "Configuration & State",
		ID:       "config.file",
		Name:     "Config file",
		Status:   DoctorProblem,
		Message:  `~/.cvkeharness/config.yaml: 15 unknown top-level fields ("api_keys", "max_tokens", "routing_mode"). CvkeHarness v2 does not read v1 configuration; move this file aside and create a v2 config`,
		NextStep: "Review ~/.cvkeharness/config.yaml, then rerun cvkeharness doctor.",
	}
	c.Message, c.NextStep = filepath.ToSlash(c.Message), filepath.ToSlash(c.NextStep)
	if c != want {
		t.Fatalf("config.file =\n%+v\nwant\n%+v", c, want)
	}
	if report.Summary.Problems != 1 || report.Summary.Warnings != 0 {
		t.Fatalf("v1 config: want one problem and no warnings, got %+v\n%s", report.Summary, FormatDoctorText(report, false))
	}
	for _, id := range []string{"policy.effective", "secrets.refs"} {
		if c := findDoctorCheck(t, report, id); c.Message != "skipped (config not loaded)" {
			t.Errorf("%s = %+v", id, c)
		}
	}
	text := FormatDoctorText(report, false)
	assertShortLines(t, text)
	for _, forbidden := range []string{"migrate", "config.Config", "doctorv1fixturesecret", "4096", "auto_within_policy", "declarations", "fixture/", home} {
		if strings.Contains(text, forbidden) {
			t.Errorf("output contains %q:\n%s", forbidden, text)
		}
	}
}

func TestDoctorInvalidV2ConfigUsesConfigError(t *testing.T) {
	home := privateTempBase(t)
	cfgDir := filepath.Join(home, config.DirName)
	const body = `version: 2
colour: blue
connections:
  openrouter:
    name: OpenRouter
    provider: openrouter
    api_key: env://OPENROUTER_API_KEY
models:
  primary:
    connection: openrouter
    model: anthropic/claude-sonnet-4.6
`
	writeDoctorFixtureConfig(t, cfgDir, body, 0o700, 0o600)
	c := findDoctorCheck(t, RunDoctor(context.Background(), doctorTestOptions(home, cfgDir)), "config.file")
	if filepath.ToSlash(c.Message) != `~/.cvkeharness/config.yaml: 1 unknown top-level field ("colour")` ||
		filepath.ToSlash(c.NextStep) != "Review ~/.cvkeharness/config.yaml, then rerun cvkeharness doctor." {
		t.Fatalf("config.file = %+v", c)
	}

	writeDoctorFixtureConfig(t, cfgDir, strings.Replace(body, "version: 2\ncolour: blue\n", "version: 1\n", 1), 0o700, 0o600)
	c = findDoctorCheck(t, RunDoctor(context.Background(), doctorTestOptions(home, cfgDir)), "config.file")
	if !strings.Contains(c.Message, "version: unsupported config schema version 1") {
		t.Fatalf("config.file = %+v", c)
	}
}

func TestDoctorConfigErrorLinesStayShort(t *testing.T) {
	home := privateTempBase(t)
	cfgDir := filepath.Join(home, config.DirName)
	var b strings.Builder
	b.WriteString("version: 2\n")
	for i := 0; i < 200; i++ {
		b.WriteString("unknown_field_with_a_rather_long_name_" + strings.Repeat("x", 20) + "_" + string(rune('a'+i%26)) + strings.Repeat("y", i) + ": 1\n")
	}
	writeDoctorFixtureConfig(t, cfgDir, b.String(), 0o700, 0o600)
	report := RunDoctor(context.Background(), doctorTestOptions(home, cfgDir))
	assertShortLines(t, FormatDoctorText(report, false))
	if c := findDoctorCheck(t, report, "config.file"); !strings.Contains(c.Message, "200 unknown top-level fields") {
		t.Fatalf("config.file = %+v", c)
	}
}

func TestDoctorShowsEnvPassthroughWarnings(t *testing.T) {
	home := privateTempBase(t)
	cfgDir := filepath.Join(home, config.DirName)
	writeDoctorFixtureConfig(t, cfgDir, `version: 2
connections:
  local:
    name: Local
    provider: lmstudio
models:
  primary:
    connection: local
    model: local-model
env_passthrough:
  - DOCKER_HOST
  - HTTPS_PROXY
`, 0o700, 0o600)
	report := RunDoctor(context.Background(), doctorTestOptions(home, cfgDir))
	var got []string
	for _, c := range report.Checks {
		if strings.HasPrefix(c.ID, "config.env_passthrough.") {
			if c.Status != DoctorWarning || c.NextStep == "" {
				t.Errorf("passthrough check = %+v", c)
			}
			got = append(got, c.Message)
		}
	}
	cfg := &config.Config{EnvPassthrough: []string{"DOCKER_HOST", "HTTPS_PROXY"}}
	want := cfg.EnvPassthroughWarnings()
	if len(want) != 2 || strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("passthrough warnings = %q, want %q", got, want)
	}
}

func TestDoctorNoResolveRunsNoHelper(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("exec:// helper script needs a Unix shell")
	}
	home := privateTempBase(t)
	cfgDir := filepath.Join(home, config.DirName)
	helperDir := filepath.Join(home, "helpers")
	if err := os.MkdirAll(helperDir, 0o700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(helperDir, "ran")
	helper := filepath.Join(helperDir, "secret.sh")
	const secretVal = "doctor-helper-secret-value-0123456789"
	if err := os.WriteFile(helper, []byte("#!/bin/sh\n: > '"+marker+"'\necho "+secretVal+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeDoctorFixtureConfig(t, cfgDir, `version: 2
connections:
  openrouter:
    name: OpenRouter
    provider: openrouter
    api_key: exec://`+helper+`
models:
  primary:
    connection: openrouter
    model: anthropic/claude-sonnet-4.6
`, 0o700, 0o600)

	opts := doctorTestOptions(home, cfgDir)
	opts.Resolver = config.NewResolver().WithExecTimeout(10 * time.Minute)
	opts.NoResolve = true
	report := RunDoctor(context.Background(), opts)
	got := FormatDoctorText(report, false)
	if _, err := os.Stat(marker); err == nil {
		t.Fatalf("--no-resolve ran the exec:// helper:\n%s", got)
	}
	if c := findDoctorCheck(t, report, "secrets.connections.openrouter.api_key"); c.Status != DoctorOK || c.Message != "exec://.../secret.sh not checked (--no-resolve)" {
		t.Fatalf("secret check = %+v", c)
	}
	if !strings.Contains(got, "Note: secret_refs are not resolved (--no-resolve)\n") || strings.Contains(got, "helpers to verify them") {
		t.Fatalf("unexpected header:\n%s", got)
	}

	opts.NoResolve = false
	report = RunDoctor(context.Background(), opts)
	got = FormatDoctorText(report, false)
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("helper did not run without --no-resolve:\n%s", got)
	}
	if c := findDoctorCheck(t, report, "secrets.connections.openrouter.api_key"); c.Status != DoctorOK || c.Message != "exec://.../secret.sh resolves" {
		t.Fatalf("secret check = %+v\n%s", c, got)
	}
	data, err := FormatDoctorJSON(report)
	if err != nil {
		t.Fatal(err)
	}
	for _, out := range []string{got, string(data)} {
		if strings.Contains(out, secretVal) || strings.Contains(out, "bytes") || regexp.MustCompile(`\b`+strconv.Itoa(len(secretVal))+`\b`).MatchString(out) {
			t.Fatalf("output reveals the secret or its length:\n%s", out)
		}
	}
}

var doctorDarwinWarnings = []string{
	"Tier A on macOS can see other processes' command lines: Seatbelt does not mediate sysctl(KERN_PROCARGS2), so a confined program can read the arguments of other processes of the same user (pgrep and pkill are blocked because their sysmond lookup is denied)",
	"ps, top and lsof are unavailable in Tier A on macOS: setuid binaries cannot be executed and other processes' file and task information is denied",
	"Tier A on macOS can reach localhost TCP services when the command needs sockets: outbound TCP is not confined, so a container-engine API on 127.0.0.1:2375/2376 or any other unauthenticated local service is reachable",
}

func TestDoctorSurfacesDarwinSandboxWarnings(t *testing.T) {
	if runtime.GOOS == "darwin" {
		if real := sandbox.Default().Status(); real.Available && strings.Join(real.Warnings, "\n") != strings.Join(doctorDarwinWarnings, "\n") {
			t.Fatalf("macOS runner warnings changed; update doctorDarwinWarnings:\n%q", real.Warnings)
		}
	}
	home := privateTempBase(t)
	opts := doctorTestOptions(home, filepath.Join(home, config.DirName))
	opts.SandboxStatus = func() sandbox.Status {
		return sandbox.Status{Available: true, Mechanism: "seatbelt", Version: "darwin 25.5.0", Warnings: doctorDarwinWarnings}
	}
	report := RunDoctor(context.Background(), opts)

	var shown []doctor.Check
	for _, c := range report.Checks {
		if strings.HasPrefix(c.ID, "sandbox.warning.") {
			shown = append(shown, c)
		}
	}
	if len(shown) != 2 || shown[0].Message != "Confined programs can read command lines from other processes running as you. Keep secrets out of command-line arguments." || shown[0].Detail != doctorDarwinWarnings[0] || shown[1].Message != doctorDarwinWarnings[2] {
		t.Fatalf("sandbox warnings = %+v", shown)
	}
	for _, c := range shown {
		if c.Group != "Sandbox" || c.Status != DoctorWarning || c.NextStep == "" {
			t.Errorf("sandbox warning check = %+v", c)
		}
	}
	caveat := findDoctorCheck(t, report, "sandbox.tier_a_caveat")
	if caveat.Name != "Tier A caveat" || !strings.HasPrefix(caveat.Message, "ps, top and lsof cannot run in Tier A") {
		t.Fatalf("caveat = %+v", caveat)
	}
	svc := findDoctorCheck(t, report, "sandbox.unattended_services")
	if svc.Group != "Sandbox" || svc.Status != DoctorOK || !strings.Contains(svc.Message, "service_inspect is refused in scheduled jobs") || svc.NextStep == "" {
		t.Fatalf("unattended service_inspect check = %+v", svc)
	}
	text := FormatDoctorText(report, false)
	for _, forbidden := range []string{"no_new_privs", "NO_NEW_PRIVS", "ping"} {
		if strings.Contains(text, forbidden) {
			t.Errorf("macOS output mentions %q:\n%s", forbidden, text)
		}
	}
	assertShortLines(t, text)
}

func TestDoctorContainerTCPProbesBothPorts(t *testing.T) {
	home := privateTempBase(t)
	opts := doctorTestOptions(home, filepath.Join(home, config.DirName))
	var probed []string
	opts.TCPProbe = func(addr string) bool {
		probed = append(probed, addr)
		return addr == "[::1]:2376"
	}
	c := findDoctorCheck(t, RunDoctor(context.Background(), opts), "sandbox.container_tcp")
	if strings.Join(probed, " ") != "127.0.0.1:2375 127.0.0.1:2376 [::1]:2375 [::1]:2376" {
		t.Fatalf("probed %q", probed)
	}
	if c.Status != DoctorWarning || !strings.HasPrefix(c.Message, "something is listening on [::1]:2376 (container-engine API port); Tier A does not confine localhost TCP") {
		t.Fatalf("container tcp = %+v", c)
	}
}

func TestDoctorHasNoDeprecationCheck(t *testing.T) {
	home := privateTempBase(t)
	cfgDir := filepath.Join(home, config.DirName)
	writeDoctorFixtureConfig(t, cfgDir, `version: 2
connections:
  local:
    name: Local
    provider: lmstudio
models:
  primary:
    connection: local
    model: local-model
`, 0o700, 0o600)
	for _, c := range RunDoctor(context.Background(), doctorTestOptions(home, cfgDir)).Checks {
		if strings.Contains(c.ID, "deprecation") || strings.Contains(c.Name, "Deprecation") {
			t.Fatalf("unexpected deprecation check %+v", c)
		}
	}
}

func TestDoctorRejectsIncompleteSetup(t *testing.T) {
	t.Cleanup(func() {
		if doctor, _, err := rootCmd.Find([]string{"doctor"}); err == nil {
			_ = doctor.Flags().Set("no-resolve", "false")
		}
	})
	_, cfgDir := setupCmdHome(t)
	if _, err := config.Init(); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runRootCmd(t, "doctor", "--no-resolve")
	if code != 1 || !strings.Contains(out, "[FAIL] Setup incomplete") ||
		!strings.Contains(out, "set models.primary.connection and models.primary.model, then rerun cvkeharness doctor") {
		t.Fatalf("starter config returned %d\n%s\n%s", code, out, errOut)
	}
	writeDoctorFixtureConfig(t, cfgDir, `version: 2
connections:
  main:
    provider: codex
models:
  primary:
    connection: main
    model: fixture
`, 0o700, 0o600)
	t.Setenv("CODEX_HOME", "")
	code, out, errOut = runRootCmd(t, "doctor", "--no-resolve=false")
	if code != 1 || !strings.Contains(out, "[FAIL] Codex CLI login") || !strings.Contains(out, "`codex login`") {
		t.Fatalf("codex config without a login returned %d\n%s\n%s", code, out, errOut)
	}
}

func TestDoctorWindowsReportsProfileACL(t *testing.T) {
	home := privateTempBase(t)
	opts := doctorTestOptions(home, filepath.Join(home, config.DirName))
	opts.OS = "windows"
	report := RunDoctor(context.Background(), opts)
	got := findDoctorCheck(t, report, "config.privacy")
	wantMsg := "Config privacy relies on the Windows profile ACL. Store keys as env:// or file:// references."
	if got.Status != DoctorWarning || got.Message != wantMsg {
		t.Fatalf("config.privacy = %+v, want warning %q", got, wantMsg)
	}
}

func TestDoctorMasksSecretsInConnectionLabels(t *testing.T) {
	const (
		registeredSecret = "cvke-doctor-label-registered-secret-889900"
		patternSecret    = "sk-or-v1-doctorlabelpatternsecret0123456789"
	)
	secrets.RegisterLiteral(registeredSecret)

	home := privateTempBase(t)
	cfgDir := filepath.Join(home, config.DirName)
	writeDoctorFixtureConfig(t, cfgDir, `version: 2
connections:
  reg:
    name: "Prod `+registeredSecret+`"
    provider: openai
    api_key: env://KEY_REG
  pat:
    name: "Backup `+patternSecret+`"
    provider: openrouter
    api_key: env://KEY_PAT
models:
  primary:
    connection: reg
    model: gpt-5
security:
  version: 2
  profile: reasonable
`, 0o700, 0o600)

	opts := doctorTestOptions(home, cfgDir)
	opts.NoResolve = true
	report := RunDoctor(context.Background(), opts)

	regCheck := findDoctorCheck(t, report, "secrets.connections.reg.api_key")
	patCheck := findDoctorCheck(t, report, "secrets.connections.pat.api_key")
	if regCheck.ID != "secrets.connections.reg.api_key" || patCheck.ID != "secrets.connections.pat.api_key" {
		t.Fatalf("check IDs changed: %q, %q", regCheck.ID, patCheck.ID)
	}
	if strings.Contains(regCheck.Name, registeredSecret) || !strings.Contains(regCheck.Name, "REDACTED") {
		t.Errorf("registered secret not masked in Check.Name: %q", regCheck.Name)
	}
	if strings.Contains(patCheck.Name, patternSecret) || !strings.Contains(patCheck.Name, "REDACTED") {
		t.Errorf("pattern secret not masked in Check.Name: %q", patCheck.Name)
	}

	text := FormatDoctorText(report, false)
	jsonBytes, err := FormatDoctorJSON(report)
	if err != nil {
		t.Fatal(err)
	}
	jsonText := string(jsonBytes)

	for _, out := range []struct {
		kind, body string
	}{
		{"text", text},
		{"json", jsonText},
	} {
		for _, leaked := range []string{registeredSecret, patternSecret} {
			if strings.Contains(out.body, leaked) {
				t.Errorf("%s output leaked secret %q:\n%s", out.kind, leaked, out.body)
			}
		}
		if !strings.Contains(out.body, "Prod REDACTED API key") {
			t.Errorf("%s output missing masked registered label:\n%s", out.kind, out.body)
		}
		if !strings.Contains(out.body, "Backup REDACTED API key") {
			t.Errorf("%s output missing masked pattern label:\n%s", out.kind, out.body)
		}
	}
}

func TestRequiredPlatformSandbox(t *testing.T) {
	if os.Getenv("CVKE_REQUIRE_SANDBOX") != "1" {
		return
	}
	want := map[string]string{"linux": "landlock", "darwin": "seatbelt"}[runtime.GOOS]
	st := sandbox.Default().Status()
	if want == "" || !st.Available || st.Mechanism != want {
		t.Fatalf("sandbox required on %s: expected %q, got %+v", runtime.GOOS, want, st)
	}
}
