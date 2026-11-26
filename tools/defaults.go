package tools

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/proc"
	"github.com/glebenator/cvkeharness/internal/protected"
	"github.com/glebenator/cvkeharness/internal/sandbox"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

// DefaultsConfig is what NewDefaultRegistry needs beyond the loaded
// configuration. Config and Authority are required.
type DefaultsConfig struct {
	Config    *config.Config
	Authority authority.Authority
	// Sandbox is the Tier A runner; nil means sandbox.Default().
	Sandbox sandbox.Runner
	// Unattended selects the sandbox mode default (required when unset in
	// config.yaml) via Config.EffectiveSandboxMode.
	Unattended bool
	// Home and WorkDir default to os.UserHomeDir and os.Getwd.
	Home, WorkDir string
	// Principal binds shell grants; empty means the OS user.
	Principal string
	// Host is the session's host label, shown on the typed mutating tools'
	// approval cards; it must match the label the agent loop uses. Empty
	// means "localhost".
	Host string
	// OutputBytes caps every tool's output, the shell's included; 0 means
	// the policy's limits.output_bytes.
	OutputBytes int
	// TavilyBaseURL overrides the Tavily endpoint (tests).
	TavilyBaseURL string
	// LogDir overrides log_inspect's /var/log root (tests).
	LogDir string
}

// NewDefaultRegistry builds the v2.0 tool set from a loaded configuration:
// file_read, file_search, log_inspect, service_inspect, shell,
// service_manage and package_manage, plus web_search and web_fetch when
// tools.tavily_api_key is configured (it is resolved through the
// Authority). All tools share one protected set anchored at Home and one
// output cap.
//
// The read tools get the sandbox runner and the effective sandbox mode, so
// a diagnostic command that cannot be confined either fails closed
// (required) or declares the extra effect that makes the policy ask
// (preferred), and the env:// secret variables to scrub from every child
// environment.
func NewDefaultRegistry(ctx context.Context, cfg DefaultsConfig) (*Registry, error) {
	if cfg.Config == nil || cfg.Authority == nil {
		return nil, errors.New("default tools: configuration and Authority are required")
	}
	policy := cfg.Authority.Policy()
	if policy.Hash == "" {
		return nil, errors.New("default tools: the Authority has no effective policy")
	}
	runner := cfg.Sandbox
	if runner == nil {
		runner = sandbox.Default()
	}
	if cfg.Home == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("default tools: home directory: %w", err)
		}
		cfg.Home = home
	}
	if cfg.WorkDir == "" {
		wd, err := os.Getwd()
		if err != nil {
			return nil, fmt.Errorf("default tools: working directory: %w", err)
		}
		cfg.WorkDir = wd
	}
	if !filepath.IsAbs(cfg.Home) || !filepath.IsAbs(cfg.WorkDir) {
		return nil, errors.New("default tools: home and working directory must be absolute")
	}
	if cfg.Host == "" {
		cfg.Host = "localhost"
	}
	outputBytes := cfg.OutputBytes
	if outputBytes <= 0 {
		outputBytes = policy.Int(sp.SettingMaxOutputBytes)
	}
	set := protected.New(cfg.Home)
	mode := cfg.Config.EffectiveSandboxMode(cfg.Unattended)
	scrub := cfg.Config.ReferencedEnvVars()

	read := ReadConfig{
		Home: cfg.Home, WorkDir: cfg.WorkDir, Protected: &set, OutputBytes: outputBytes, LogDir: cfg.LogDir,
		Sandbox: runner, Mode: mode, Scrub: slices.Clone(scrub),
	}
	reg := NewRegistry()
	register := func(t Tool, err error) error {
		if err != nil {
			return fmt.Errorf("default tools: %w", err)
		}
		return reg.Register(t)
	}
	for _, build := range []func(ReadConfig) (Tool, error){NewFileRead, NewFileSearch, NewLogInspect, NewServiceInspect} {
		if err := register(build(read)); err != nil {
			return nil, err
		}
	}

	sh, err := NewShellTool(ShellConfig{
		Policy: policy, Mode: mode, Sandbox: runner, Home: cfg.Home, WorkDir: cfg.WorkDir, Protected: &set,
		Env:       proc.EnvOptions{Passthrough: cfg.Config.EnvPassthrough, Scrub: slices.Clone(scrub)},
		Authority: cfg.Authority, Principal: cfg.Principal, OutputBytes: outputBytes,
	})
	if err := register(sh, err); err != nil {
		return nil, err
	}
	// service_manage reads its unit allow/deny lists from this policy
	// snapshot (it has no live-policy hook); the policy's decision on each
	// call is still made live by the agent loop.
	if err := register(NewServiceManage(ServiceManageConfig{Policy: policy, OutputBytes: outputBytes, Host: cfg.Host})); err != nil {
		return nil, err
	}
	if err := register(NewPackageManage(PackageManageConfig{OutputBytes: outputBytes, Host: cfg.Host}), nil); err != nil {
		return nil, err
	}

	if ref := cfg.Config.Tools.TavilyAPIKey; !ref.IsZero() {
		key, err := cfg.Authority.ResolveSecret(ctx, string(ref))
		if err != nil {
			return nil, fmt.Errorf("default tools: resolve tools.tavily_api_key (%s): %w", ref.SafeDisplay(), err)
		}
		web, err := NewWebTools(WebConfig{APIKey: key, BaseURL: cfg.TavilyBaseURL, MaxOutputBytes: outputBytes})
		if err != nil {
			return nil, fmt.Errorf("default tools: %w", err)
		}
		for _, t := range web {
			if err := reg.Register(t); err != nil {
				return nil, err
			}
		}
	}
	return reg, nil
}
