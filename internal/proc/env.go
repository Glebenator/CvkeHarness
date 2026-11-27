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

// DaemonSelectors are variables that point a client at a privileged daemon
// socket or at credentials for one. They never reach Tier A; in Tier B
// passthrough they are allowed but reported as warnings (see
// ValidatePassthrough):
//
//   - DOCKER_HOST, DOCKER_CONTEXT, DOCKER_CONFIG, DOCKER_CERT_PATH,
//     DOCKER_TLS_VERIFY, CONTAINER_HOST, PODMAN_HOST, CONTAINERD_ADDRESS,
//     BUILDKIT_HOST: select a Docker, Podman, containerd or BuildKit
//     endpoint (root-equivalent), or the config/cert dir that holds its auth.
//   - KUBECONFIG: selects a cluster and its credentials.
//   - DBUS_SESSION_BUS_ADDRESS, DBUS_SYSTEM_BUS_ADDRESS: select a D-Bus
//     bus (systemd, polkit and desktop services).
//   - SSH_AUTH_SOCK, GPG_AGENT_INFO: hand out a signing agent.
//   - XDG_RUNTIME_DIR: locates the per-user socket directory (rootless
//     docker/podman, systemd --user, dbus, pipewire).
var DaemonSelectors = []string{
	"DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG", "DOCKER_CERT_PATH", "DOCKER_TLS_VERIFY",
	"CONTAINER_HOST", "PODMAN_HOST", "CONTAINERD_ADDRESS", "BUILDKIT_HOST",
	"KUBECONFIG",
	"DBUS_SESSION_BUS_ADDRESS", "DBUS_SYSTEM_BUS_ADDRESS",
	"SSH_AUTH_SOCK", "GPG_AGENT_INFO",
	"XDG_RUNTIME_DIR",
}

// proxyVars route a child's network traffic; Tier B passthrough only, with
// a warning.
var proxyVars = []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "FTP_PROXY"}

// execHooks make a shell, interpreter, loader or tool run code or read
// configuration the command line does not show. Never passed through.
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

// execHookPrefixes deny whole families; GIT_* is denied except gitIdentity
// (GIT_SSH, GIT_SSH_COMMAND, GIT_ASKPASS, GIT_EXEC_PATH, GIT_CONFIG*,
// GIT_EXTERNAL_DIFF, GIT_PAGER, GIT_EDITOR, GIT_DIR, GIT_TRACE*, ...).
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

// ErrPassthroughDenied is returned when env_passthrough names a variable
// that may never be passed (a scrubbed secret, a harness-managed variable,
// a loader or execution hook).
var ErrPassthroughDenied = errors.New("proc: env_passthrough name denied")

// managedNames are always set by the harness itself.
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

// ValidatePassthrough is the single authority on env_passthrough names. It
// returns an error (wrapping ErrPassthroughDenied, one per bad name, joined)
// for: an invalid name, a name in scrub (env:// secret variables), a
// harness-managed variable (PATH, TMPDIR/TEMP/TMP, HOME/USER or the Windows
// identity and system variables), a loader variable (LD_*, DYLD_*) or an
// execution hook (shell startup and option variables, interpreter
// module/option variables, askpass/pager/editor commands, GIT_* other than
// author/committer identity, ...). Proxy variables and DaemonSelectors are
// allowed and returned as warnings, because they redirect network traffic
// or hand the child a privileged endpoint; the UI should show them.
//
// Classification ignores case on every platform (stricter than Unix
// needs); scrub matching ignores case on Windows only, where variable names
// are case-insensitive.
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

// validEnvName accepts a POSIX identifier (plus envNameExtra characters on
// Windows, e.g. the parentheses in ProgramFiles(x86)).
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

// EnvOptions configures Env.
type EnvOptions struct {
	// Passthrough is the operator's env_passthrough list; Tier B only.
	Passthrough []string
	// Scrub names variables that must never reach a child (the names
	// behind env:// secret refs). Naming a harness-managed variable here is
	// an error: the harness sets those itself, and dropping them would let
	// exec fall back to parent values (SYSTEMROOT on Windows).
	Scrub []string
	// TempDir, if set, is used as the private TMPDIR and left in place by
	// Cleanup. On Unix it must be a real directory (not a symlink) owned by
	// the current uid with mode 0700. Otherwise Env creates one under
	// TempRoot.
	TempDir string
	// TempRoot is the parent for a created TMPDIR; "" means osroot.TempDir().
	// On Unix it must be owned by the current uid and not group/other-
	// writable, or be sticky and owned by root or the current uid. On
	// Windows privacy relies on the per-user TEMP directory's ACL.
	TempRoot string
	// LookupEnv reads the parent environment; nil means os.LookupEnv.
	LookupEnv func(string) (string, bool)
}

// Environment is a sanitized child environment.
type Environment struct {
	// Vars is the KEY=VALUE list for exec.Cmd.Env. It is never nil.
	Vars []string
	// TempDir is the private TMPDIR.
	TempDir string
	// Warnings lists Tier B passthrough variables the UI should surface
	// (proxies, daemon selectors), as "NAME: reason".
	Warnings []string
	// Cleanup removes a TempDir that Env created, without following
	// symlinks; call it after Wait. It is a no-op for a caller's TempDir.
	Cleanup func() error
}

// Env builds a child environment from an allowlist: a fixed trusted PATH,
// a private 0700 TMPDIR, HOME/USER from the launch identity (the user
// database, not the parent environment), a few locale variables copied from
// the parent, Windows system variables from the OS, and, for Tier B only,
// the operator's passthrough names. Nothing else from the parent
// environment is inherited.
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
	add("PATH", trustedPathEnv())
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

// makeTempDir creates a 0700 directory under root (MkdirTemp creates it
// with that mode atomically) and returns a cleanup bound to an os.Root
// opened on root, so removal neither follows symlinks nor re-resolves a
// path that could have been swapped.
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
