package config

import (
	"fmt"
	"os"
	"runtime"
	"slices"
	"strings"
)

// dangerousEnvVars lists environment variables that must never be passed
// through to child commands via env_passthrough (plan 2.1): container/daemon
// socket overrides, dynamic linker injection, shell/interpreter startup hooks,
// and git/ssh/sudo execution hijack variables.
var dangerousEnvVars = map[string]string{
	"DOCKER_HOST":           "redirects Docker clients to an arbitrary daemon socket",
	"DOCKER_CERT_PATH":      "overrides Docker client TLS credentials",
	"DOCKER_TLS_VERIFY":     "alters Docker client TLS verification",
	"DOCKER_CONTEXT":        "switches Docker daemon target context",
	"CONTAINER_HOST":        "redirects container clients to an arbitrary daemon socket",
	"PODMAN_HOST":           "redirects Podman clients to an arbitrary daemon socket",
	"BASH_ENV":              "executes an arbitrary script on non-interactive bash startup",
	"ENV":                   "executes an arbitrary script on POSIX sh startup",
	"CDPATH":                "redirects relative cd commands",
	"IFS":                   "alters shell word splitting",
	"PROMPT_COMMAND":        "executes arbitrary commands in bash",
	"ZDOTDIR":               "redirects zsh startup files",
	"PYTHONSTARTUP":         "executes an arbitrary Python file on startup",
	"PYTHONPATH":            "injects Python modules into child processes",
	"NODE_OPTIONS":          "injects Node.js flags or preload scripts",
	"PERL5OPT":              "injects Perl flags or modules",
	"RUBYOPT":               "injects Ruby flags or libraries",
	"GIT_SSH_COMMAND":       "executes an arbitrary command for git SSH operations",
	"GIT_EXEC_PATH":         "overrides git subcommand lookup directory",
	"GIT_CONFIG_PARAMETERS": "injects git configuration overrides",
	"GIT_CONFIG_COUNT":      "injects git configuration overrides",
	"GIT_EXTERNAL_DIFF":     "executes an arbitrary external diff command",
	"SSH_AUTH_SOCK":         "exposes the operator's SSH agent socket",
	"SSH_ASKPASS":           "executes an arbitrary askpass helper",
	"SUDO_ASKPASS":          "executes an arbitrary sudo askpass helper",
	"GCONV_PATH":            "overrides glibc gconv module search path",
	"HOSTALIASES":           "overrides hostname resolution",
	"TMPDIR":                "overrides the private per-invocation temporary directory",
}

// dangerousEnvPrefixes block dynamic linker and exported shell function families.
var dangerousEnvPrefixes = []struct {
	prefix string
	reason string
}{
	{"LD_", "controls the Unix dynamic linker"},
	{"DYLD_", "controls the macOS dynamic linker"},
	{"BASH_FUNC_", "exports an executable bash function"},
}

// isValidEnvVarName checks POSIX-portable env var identifier syntax.
func isValidEnvVarName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if i == 0 {
			if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_') {
				return false
			}
		} else {
			if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_') {
				return false
			}
		}
	}
	return true
}

// DangerousEnvVar reports whether name is blocked from env_passthrough and
// returns a plain-language explanation of why.
func DangerousEnvVar(name string) (reason string, dangerous bool) {
	upper := strings.ToUpper(strings.TrimSpace(name))
	if r, ok := dangerousEnvVars[upper]; ok {
		return r, true
	}
	for _, p := range dangerousEnvPrefixes {
		if strings.HasPrefix(upper, p.prefix) {
			return p.reason, true
		}
	}
	return "", false
}

// ValidateEnvPassthrough validates operator env_passthrough entries against
// naming rules, the config's env:// secret variables, and dangerous env vars.
func ValidateEnvPassthrough(passthrough []string, secretEnvVars []string) error {
	secretSet := make(map[string]string, len(secretEnvVars))
	for _, v := range secretEnvVars {
		secretSet[strings.ToUpper(v)] = v
	}
	for _, raw := range passthrough {
		name := strings.TrimSpace(raw)
		if !isValidEnvVarName(name) {
			return fmt.Errorf("env_passthrough entry %q is not a valid environment variable name (must match [A-Za-z_][A-Za-z0-9_]*); remove or fix it", raw)
		}
		if refVar, isSecret := secretSet[strings.ToUpper(name)]; isSecret {
			return fmt.Errorf("env_passthrough cannot include %s because it is referenced by an env:// secret_ref (%s); secret variables are always scrubbed from child processes — remove %s from env_passthrough", name, refVar, name)
		}
		if reason, dangerous := DangerousEnvVar(name); dangerous {
			return fmt.Errorf("env_passthrough cannot include %s (%s); remove %s from env_passthrough", name, reason, name)
		}
	}
	return nil
}

// sanitizedExecEnv returns a minimal baseline environment for exec:// and
// keychain:// secret helpers, excluding ambient secrets and loader variables.
func sanitizedExecEnv() []string {
	allow := []string{"PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "TERM", "TZ", "TMPDIR"}
	if runtime.GOOS == "windows" {
		allow = append(allow, "SYSTEMROOT", "WINDIR", "COMSPEC", "TEMP", "TMP", "USERPROFILE", "PATHEXT", "APPDATA", "LOCALAPPDATA")
	}
	allowSet := make(map[string]struct{}, len(allow))
	for _, k := range allow {
		allowSet[k] = struct{}{}
	}
	var out []string
	for _, kv := range os.Environ() {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		key := k
		if runtime.GOOS == "windows" {
			key = strings.ToUpper(k)
		}
		if _, permitted := allowSet[key]; permitted {
			out = append(out, kv)
		}
	}
	slices.Sort(out)
	return out
}
