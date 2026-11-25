package proc

import (
	"errors"
	"fmt"
	"os"
	"strings"
)

// DaemonSelectors are variables that point a client at a privileged daemon
// socket or at credentials for one. They never reach Tier A, and are listed
// so config validation (S1-04) and doctor can name them:
//
//   - DOCKER_HOST, DOCKER_CONTEXT, DOCKER_CONFIG, DOCKER_CERT_PATH,
//     CONTAINER_HOST, CONTAINERD_ADDRESS, BUILDKIT_HOST: select a Docker,
//     Podman, containerd or BuildKit endpoint (root-equivalent), or the
//     config/cert dir that holds its auth.
//   - KUBECONFIG: selects a cluster and its credentials.
//   - DBUS_SESSION_BUS_ADDRESS, DBUS_SYSTEM_BUS_ADDRESS: select a D-Bus
//     bus (systemd, polkit and desktop services).
//   - SSH_AUTH_SOCK, GPG_AGENT_INFO: hand out a signing agent.
//   - XDG_RUNTIME_DIR: locates the per-user socket directory (rootless
//     docker/podman, systemd --user, dbus, pipewire).
var DaemonSelectors = []string{
	"DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG", "DOCKER_CERT_PATH",
	"CONTAINER_HOST", "CONTAINERD_ADDRESS", "BUILDKIT_HOST",
	"KUBECONFIG",
	"DBUS_SESSION_BUS_ADDRESS", "DBUS_SYSTEM_BUS_ADDRESS",
	"SSH_AUTH_SOCK", "GPG_AGENT_INFO",
	"XDG_RUNTIME_DIR",
}

// ErrPassthroughDenied is returned when env_passthrough names a variable
// that may never be passed (a scrubbed secret, a managed or loader var).
var ErrPassthroughDenied = errors.New("proc: env_passthrough name denied")

// EnvOptions configures Env.
type EnvOptions struct {
	// Passthrough is the operator's env_passthrough list; Tier B only.
	Passthrough []string
	// Scrub names variables that must never reach a child (the names
	// behind env:// secret refs). Scrub wins over everything.
	Scrub []string
	// TempDir, if set, is used as the private TMPDIR as is (the caller
	// owns it). Otherwise Env creates one under TempRoot.
	TempDir string
	// TempRoot is the parent for a created TMPDIR; "" means os.TempDir().
	TempRoot string
	// LookupEnv reads the parent environment; nil means os.LookupEnv.
	LookupEnv func(string) (string, bool)
}

// Environment is a sanitized child environment.
type Environment struct {
	// Vars is the KEY=VALUE list for exec.Cmd.Env.
	Vars []string
	// TempDir is the private TMPDIR.
	TempDir string
	// Cleanup removes a TempDir that Env created; call it after Wait.
	Cleanup func() error
}

// Env builds a child environment from an allowlist: a fixed trusted PATH,
// a private 0700 TMPDIR, a few locale/identity variables copied from the
// parent and, for Tier B, the operator's passthrough names. Nothing else
// from the parent environment is inherited.
func Env(tier Tier, opts EnvOptions) (*Environment, error) {
	if tier != TierA && tier != TierB {
		return nil, fmt.Errorf("proc: unknown tier %q", tier)
	}
	lookup := opts.LookupEnv
	if lookup == nil {
		lookup = os.LookupEnv
	}
	scrub := map[string]bool{}
	for _, n := range opts.Scrub {
		scrub[envKey(n)] = true
	}
	for _, n := range opts.Passthrough {
		if err := checkPassthrough(n, scrub); err != nil {
			return nil, err
		}
	}

	env := &Environment{TempDir: opts.TempDir, Cleanup: func() error { return nil }}
	if env.TempDir == "" {
		dir, err := os.MkdirTemp(opts.TempRoot, "cvkeharness-")
		if err != nil {
			return nil, fmt.Errorf("proc: private TMPDIR: %w", err)
		}
		// MkdirTemp already uses 0700; Chmod defends against odd umask paths.
		if err := os.Chmod(dir, 0o700); err != nil {
			_ = os.RemoveAll(dir)
			return nil, fmt.Errorf("proc: private TMPDIR: %w", err)
		}
		env.TempDir = dir
		env.Cleanup = func() error { return os.RemoveAll(dir) }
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
	}
	if tier == TierA {
		env.Vars = without(env.Vars, DaemonSelectors)
	}
	return env, nil
}

func checkPassthrough(name string, scrub map[string]bool) error {
	key := envKey(name)
	deny := func(why string) error {
		return fmt.Errorf("%w: %s (%s)", ErrPassthroughDenied, name, why)
	}
	switch {
	case name == "" || strings.ContainsAny(name, "=\x00"):
		return deny("invalid name")
	case scrub[key]:
		return deny("holds an env:// secret")
	case key == envKey("PATH"):
		return deny("managed by the harness")
	case strings.HasPrefix(key, "LD_") || strings.HasPrefix(key, "DYLD_"):
		return deny("dynamic loader injection")
	}
	for _, t := range []string{"TMPDIR", "TEMP", "TMP"} {
		if key == envKey(t) {
			return deny("managed by the harness")
		}
	}
	return nil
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
