package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/sandbox"
	"github.com/glebenator/cvkeharness/securitypolicy"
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
	home := t.TempDir()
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

	if err := os.WriteFile(filepath.Join(cfgDir, "hmac.key"), []byte("0123456789abcdef0123456789abcdef"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "state.db"), []byte("sqlite"), 0o600); err != nil {
		t.Fatal(err)
	}

	const secretVal = "sk-or-v1-doctor-all-ok-secret-0123456789"
	resolver := config.NewResolver()
	resolver.LookupEnv = func(k string) (string, bool) {
		if k == "OPENROUTER_API_KEY" {
			return secretVal, true
		}
		return "", false
	}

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

	// Normalize the dynamic temp dir path for exact golden comparison.
	normalized := strings.ReplaceAll(got, cfgDir, "<CFG_DIR>")
	want := strings.Join([]string{
		"CvkeHarness Doctor (darwin/arm64)",
		"",
		"Sandbox",
		"  [OK]   Mechanism                       seatbelt (darwin 25.5.0) — Tier A confinement active",
		"  [OK]   Sandbox mode                    interactive: preferred (config), unattended: preferred (config)",
		"  [OK]   Privileges & sockets            not root, not in docker group, no reachable container sockets",
		"  [OK]   no_new_privs caveat             Seatbelt blocks setuid escalation in Tier A; setuid helpers (such as ps or ping) fail in confined reads (Linux uses PR_SET_NO_NEW_PRIVS)",
		"",
		"Configuration & State",
		"  [OK]   Config directory                <CFG_DIR> (owner-only 0700)",
		"  [OK]   Config file                     <CFG_DIR>/config.yaml (owner-only 0600, schema v2)",
		"  [OK]   State & HMAC key                hmac.key (0600), state.db (0600)",
		"",
		"Security Policy",
		"  [OK]   Effective policy                reasonable (policy_hash: " + pol.Hash + ")",
		"  [OK]   Deprecations                    no deprecated security settings",
		"",
		"Secrets",
		"  [OK]   connections.openrouter.api_key  env://OPENROUTER_API_KEY resolves (40 bytes)",
		"",
		"Trusted PATH",
		"  [OK]   Core binaries                   sh=/usr/bin/sh, cat=/usr/bin/cat, ls=/usr/bin/ls, grep=/usr/bin/grep, find=/usr/bin/find, git=/usr/bin/git",
		"",
		"Summary: 11 ok, 0 warnings, 0 problems",
		"",
	}, "\n")
	if runtime.GOOS == "windows" {
		normalized = strings.ReplaceAll(normalized, `\`, `/`)
	}
	if normalized != want {
		t.Fatalf("golden all-ok mismatch:\n--- GOT ---\n%s--- WANT ---\n%s", normalized, want)
	}

	// Verify --json shape and absence of secret material.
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
	if decoded.Summary != (DoctorSummary{OK: 11, Warnings: 0, Problems: 0}) {
		t.Fatalf("JSON summary = %+v, want 11/0/0", decoded.Summary)
	}
	if len(decoded.Checks) != 11 {
		t.Fatalf("JSON checks len = %d, want 11", len(decoded.Checks))
	}
}

func TestDoctorGoldenSeveralProblems(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix chmod 0755/0644 permission checks apply on Unix hosts")
	}
	home := t.TempDir()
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
  version: 1
  profile: llm_judge
sandbox: required
`, 0o755, 0o600)

	// Bad mode on hmac.key (0644 instead of 0600).
	if err := os.WriteFile(filepath.Join(cfgDir, "hmac.key"), []byte("keydata"), 0o644); err != nil {
		t.Fatal(err)
	}

	resolver := config.NewResolver()
	resolver.LookupEnv = func(string) (string, bool) { return "", false }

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
	})

	if report.Summary.Problems == 0 || report.Summary.Warnings == 0 {
		t.Fatalf("expected both problems and warnings, got %+v", report.Summary)
	}

	pol, err := securitypolicy.Resolve(&securitypolicy.Selection{
		Version: 1,
		Profile: securitypolicy.ProfileLLMJudge,
	})
	if err != nil {
		t.Fatal(err)
	}

	got := FormatDoctorText(report, false)
	normalized := strings.ReplaceAll(got, cfgDir, "<CFG_DIR>")

	want := strings.Join([]string{
		"CvkeHarness Doctor (linux/amd64)",
		"",
		"Sandbox",
		"  [FAIL] Mechanism                   landlock unavailable (kernel does not support Landlock) — commands will run UNCONFINED",
		"                                     Next: Enable kernel Landlock (ABI v1+) or set sandbox: preferred in config.yaml for interactive use.",
		"  [FAIL] Sandbox mode                interactive: required (config), unattended: required (config) — Tier A commands will be refused while sandbox is unavailable",
		"                                     Next: Enable the platform sandbox or set sandbox: preferred in config.yaml for interactive runs.",
		"  [WARN] Privileges & sockets        docker group ⇒ Tier A socket unconfined; reachable sockets: /var/run/docker.sock",
		"                                     Next: Run CvkeHarness as an unprivileged user outside the docker group, and use typed container tools for Docker access.",
		"  [OK]   no_new_privs caveat         Tier A sets PR_SET_NO_NEW_PRIVS; setuid helpers (such as ping) are unavailable in confined reads",
		"",
		"Configuration & State",
		"  [FAIL] Config directory            config directory <CFG_DIR> has permissions 0755, expected 0700",
		"                                     Next: chmod 700 <CFG_DIR>",
		"  [OK]   Config file                 <CFG_DIR>/config.yaml (owner-only 0600, schema v2)",
		"  [FAIL] State & HMAC key            hmac.key <CFG_DIR>/hmac.key has permissions 0644, expected 0600",
		"                                     Next: chmod 600 <CFG_DIR>/hmac.key",
		"",
		"Security Policy",
		"  [OK]   Effective policy            llm advisor + 3 overrides (policy_hash: " + pol.Hash + ")",
		"  [WARN] Deprecation                 security.profile (llm_judge -> llm_advisor): the llm_judge profile is deprecated; it now loads as llm_advisor, where the advisor model only explains and a human always decides",
		"                                     Next: Update security.profile in config.yaml to llm_advisor.",
		"  [WARN] Deprecation                 security.filesystem.create (llm_review -> ask): filesystem.create was gated under llm_judge; pinned to ask so the migration does not loosen it",
		"                                     Next: Update security.filesystem.create in config.yaml to ask.",
		"  [WARN] Deprecation                 security.filesystem.append (llm_review -> ask): filesystem.append was gated under llm_judge; pinned to ask so the migration does not loosen it",
		"                                     Next: Update security.filesystem.append in config.yaml to ask.",
		"  [WARN] Deprecation                 security.remote.read (allow -> ask): remote.read is new in v2; v1 gated SSH reads through network.outbound and remote.mutations, so it is pinned to ask to keep that behaviour",
		"                                     Next: Update security.remote.read in config.yaml to ask.",
		"",
		"Secrets",
		"  [FAIL] connections.openai.api_key  env://MISSING_OPENAI_KEY failed to resolve: environment variable MISSING_OPENAI_KEY is not set",
		"                                     Next: Export MISSING_OPENAI_KEY in the environment or switch to file:// or keychain://.",
		"",
		"Trusted PATH",
		"  [FAIL] Core binaries               missing core binaries: grep (found: sh=/usr/bin/sh, cat=/usr/bin/cat, ls=/usr/bin/ls, find=/usr/bin/find, git=/usr/bin/git)",
		"                                     Next: Install grep into a trusted PATH directory (/usr/bin:/bin).",
		"",
		"Summary: 3 ok, 5 warnings, 6 problems",
		"",
	}, "\n")
	if normalized != want {
		t.Fatalf("golden problems mismatch:\n--- GOT ---\n%s--- WANT ---\n%s", normalized, want)
	}

	// Verify JSON contains every non-OK check with a non-empty next_step.
	rawJSON, err := FormatDoctorJSON(report)
	if err != nil {
		t.Fatalf("FormatDoctorJSON: %v", err)
	}
	var decoded DoctorReport
	if err := json.Unmarshal(rawJSON, &decoded); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if decoded.Summary != (DoctorSummary{OK: 3, Warnings: 5, Problems: 6}) {
		t.Fatalf("JSON summary = %+v, want 3/5/6", decoded.Summary)
	}
	for _, c := range decoded.Checks {
		if c.Status != DoctorOK && c.NextStep == "" {
			t.Errorf("non-OK check %s missing next_step", c.ID)
		}
	}
}

func TestDoctorSanitizesANSIAndBidiInDynamicStrings(t *testing.T) {
	home := t.TempDir()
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
		}
	})

	// All checks should pass with exit code 0 (warnings allowed, 0 problems).
	code, out, errOut := runRootCmd(t, "doctor")
	if code != 0 {
		t.Fatalf("doctor exited %d, want 0\nstdout:\n%s\nstderr:\n%s", code, out, errOut)
	}
	if strings.Contains(out, secretVal) || strings.Contains(errOut, secretVal) {
		t.Fatal("doctor CLI leaked secret value")
	}
	if !strings.Contains(out, "resolves (38 bytes)") {
		t.Fatalf("doctor CLI output missing resolves byte count:\n%s", out)
	}
	if strings.Contains(out, "\x1b[") {
		t.Fatalf("doctor CLI emitted ANSI escapes despite NO_COLOR/non-TTY:\n%s", out)
	}

	// --json produces valid JSON and exit code 0.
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

	// Unset the secret env var -> problem -> exit code 1, JSON still valid on stdout.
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
}
