// Builds allowlisted child environments, validates passthrough variables, and manages temp dirs.

package proc

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/glebenator/cvkeharness/internal/osroot"
)

var DaemonSelectors = []string{
	"DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG", "DOCKER_CERT_PATH", "DOCKER_TLS_VERIFY",
	"CONTAINER_HOST", "PODMAN_HOST", "CONTAINERD_ADDRESS", "BUILDKIT_HOST",
	"KUBECONFIG",
	"DBUS_SESSION_BUS_ADDRESS", "DBUS_SYSTEM_BUS_ADDRESS",
	"SSH_AUTH_SOCK", "GPG_AGENT_INFO",
	"XDG_RUNTIME_DIR",
}

var proxyVars = []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "FTP_PROXY"}

var execHooks = map[string]string{
	"BASH_ENV":          "runs a script on non-interactive bash startup",
	"ENV":               "runs a script on POSIX sh startup",
	"IFS":               "changes shell word splitting",
	"PROMPT_COMMAND":    "runs commands in bash",
	"PS4":               "runs command substitutions under set -x",
	"SHELLOPTS":         "enables shell options (xtrace, ...) in child shells",
	"BASHOPTS":          "enables bash options in child shells",
	"CDPATH":            "redirects relative cd",
	"GLOBIGNORE":        "changes glob expansion",
	"ZDOTDIR":           "redirects zsh startup files",
	"PYTHONPATH":        "injects Python modules",
	"PYTHONSTARTUP":     "runs a Python file on startup",
	"PYTHONHOME":        "replaces the Python standard library",
	"PERL5LIB":          "injects Perl modules",
	"PERLLIB":           "injects Perl modules",
	"PERL5OPT":          "injects Perl flags or modules",
	"PERL5DB":           "runs Perl debugger code",
	"RUBYLIB":           "injects Ruby libraries",
	"RUBYOPT":           "injects Ruby flags or libraries",
	"NODE_OPTIONS":      "injects Node.js flags or preload scripts",
	"NODE_PATH":         "injects Node.js modules",
	"JAVA_TOOL_OPTIONS": "injects JVM flags or agents",
	"_JAVA_OPTIONS":     "injects JVM flags or agents",
	"JDK_JAVA_OPTIONS":  "injects JVM flags or agents",
	"SSH_ASKPASS":       "runs an askpass helper",
	"SUDO_ASKPASS":      "runs an askpass helper",
	"PAGER":             "runs a pager command",
	"EDITOR":            "runs an editor command",
	"VISUAL":            "runs an editor command",
	"LESSOPEN":          "runs an input preprocessor in less",
	"LESSCLOSE":         "runs a postprocessor in less",
	"GCONV_PATH":        "loads glibc iconv modules",
	"HOSTALIASES":       "overrides hostname resolution",
}

var execHookPrefixes = []struct{ prefix, why string }{
	{"LD_", "dynamic loader injection"},
	{"DYLD_", "dynamic loader injection"},
	{"BASH_FUNC_", "exports an executable bash function"},
	{"GIT_", "git execution/config override"},
}

var gitIdentity = []string{
	"GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_AUTHOR_DATE",
	"GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL", "GIT_COMMITTER_DATE",
}

var ErrPassthroughDenied = errors.New("proc: env_passthrough name denied")

func managedNames() []string {
	out := append([]string{"PATH", "TMPDIR", "TEMP", "TMP"}, identityNames...)
	return append(out, fixedNames...)
}

func containsFold(list []string, name string) bool {
	for _, n := range list {
		if strings.EqualFold(n, name) {
			return true
		}
	}
	return false
}

func ValidatePassthrough(names, scrub []string) (warnings []string, err error) {
	scrubbed := map[string]bool{}
	for _, n := range scrub {
		scrubbed[envKey(n)] = true
	}
	var errs []error
	for _, name := range names {
		why, warn := classifyPassthrough(name, scrubbed)
		if why != "" {
			errs = append(errs, fmt.Errorf("%w: %s (%s)", ErrPassthroughDenied, name, why))
		} else if warn != "" {
			warnings = append(warnings, name+": "+warn)
		}
	}
	return warnings, errors.Join(errs...)
}

func classifyPassthrough(name string, scrubbed map[string]bool) (deny, warn string) {
	upper := strings.ToUpper(name)
	switch {
	case !validEnvName(name):
		return "invalid name", ""
	case scrubbed[envKey(name)]:
		return "holds an env:// secret", ""
	case containsFold(managedNames(), name):
		return "managed by the harness", ""
	case execHooks[upper] != "":
		return execHooks[upper], ""
	}
	for _, p := range execHookPrefixes {
		if strings.HasPrefix(upper, p.prefix) && !(p.prefix == "GIT_" && containsFold(gitIdentity, name)) {
			return p.why, ""
		}
	}
	switch {
	case containsFold(proxyVars, name):
		return "", "routes the child's network traffic through a proxy"
	case containsFold(DaemonSelectors, name):
		return "", "selects a privileged daemon, cluster or agent endpoint"
	}
	return "", ""
}

func validEnvName(name string) bool {
	if name == "" {
		return false
	}
	for i, c := range name {
		switch {
		case c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'):
		case i > 0 && ((c >= '0' && c <= '9') || strings.ContainsRune(envNameExtra, c)):
		default:
			return false
		}
	}
	return true
}

type EnvOptions struct {
	Passthrough []string
	Scrub       []string
	TempDir     string
	TempRoot    string
	UserPath    []string
	LookupEnv   func(string) (string, bool)
}

type Environment struct {
	Vars     []string
	TempDir  string
	Warnings []string
	Cleanup  func() error
}

func Env(tier Tier, opts EnvOptions) (*Environment, error) {
	if !tier.valid() {
		return nil, fmt.Errorf("proc: unknown tier %q", tier)
	}
	lookup := opts.LookupEnv
	if lookup == nil {
		lookup = os.LookupEnv
	}
	scrub := map[string]bool{}
	for _, n := range opts.Scrub {
		if containsFold(managedNames(), n) {
			return nil, fmt.Errorf("proc: scrub names harness-managed variable %s", n)
		}
		scrub[envKey(n)] = true
	}
	warnings, err := ValidatePassthrough(opts.Passthrough, opts.Scrub)
	if err != nil {
		return nil, err
	}
	fixed, err := fixedVars()
	if err != nil {
		return nil, err
	}

	env := &Environment{Vars: []string{}, Cleanup: func() error { return nil }}
	if opts.TempDir != "" {
		if err := checkCallerTempDir(opts.TempDir); err != nil {
			return nil, fmt.Errorf("proc: TempDir %s: %w", opts.TempDir, err)
		}
		env.TempDir = opts.TempDir
	} else {
		dir, cleanup, err := makeTempDir(opts.TempRoot)
		if err != nil {
			return nil, err
		}
		env.TempDir, env.Cleanup = dir, cleanup
	}

	seen := map[string]bool{}
	add := func(k, v string) {
		key := envKey(k)
		if seen[key] || scrub[key] {
			return
		}
		seen[key] = true
		env.Vars = append(env.Vars, k+"="+v)
	}
	add("PATH", trustedPathEnv(opts.UserPath...))
	for _, k := range tempVars {
		add(k, env.TempDir)
	}
	for _, kv := range fixed {
		add(kv[0], kv[1])
	}
	for _, kv := range identityVars() {
		add(kv[0], kv[1])
	}
	for _, k := range inheritVars {
		if v, ok := lookup(k); ok {
			add(k, v)
		}
	}
	if tier == TierB {
		for _, k := range opts.Passthrough {
			if v, ok := lookup(k); ok {
				add(k, v)
			}
		}
		env.Warnings = warnings
	} else {
		env.Vars = without(env.Vars, DaemonSelectors)
	}
	return env, nil
}

func makeTempDir(root string) (string, func() error, error) {
	fail := func(err error) (string, func() error, error) {
		return "", nil, fmt.Errorf("proc: private TMPDIR: %w", err)
	}
	if root == "" {
		root = osroot.TempDir()
	}
	real, err := filepath.EvalSymlinks(root)
	if err != nil {
		return fail(err)
	}
	if real, err = filepath.Abs(real); err != nil {
		return fail(err)
	}
	if err := checkTempRoot(real); err != nil {
		return fail(fmt.Errorf("TempRoot %s: %w", real, err))
	}
	r, err := os.OpenRoot(real)
	if err != nil {
		return fail(err)
	}
	dir, err := os.MkdirTemp(real, "cvkeharness-")
	if err != nil {
		_ = r.Close()
		return fail(err)
	}
	name := filepath.Base(dir)
	cleanup := sync.OnceValue(func() error {
		defer r.Close()
		return r.RemoveAll(name)
	})
	return dir, cleanup, nil
}

func without(vars, names []string) []string {
	drop := map[string]bool{}
	for _, n := range names {
		drop[envKey(n)] = true
	}
	out := vars[:0]
	for _, kv := range vars {
		k, _, _ := strings.Cut(kv, "=")
		if !drop[envKey(k)] {
			out = append(out, kv)
		}
	}
	return out
}
