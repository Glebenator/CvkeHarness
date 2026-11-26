package tools

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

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
	// OutputBytes caps every tool's output; 0 means the policy's
	// limits.output_bytes.
	OutputBytes int
	// TavilyBaseURL overrides the Tavily endpoint (tests).
	TavilyBaseURL string
	// LogDir overrides log_inspect's /var/log root (tests).
	LogDir string
}

// NewDefaultRegistry builds the v2.0 tool set from a loaded configuration:
// file_read, file_search, log_inspect, service_inspect and shell, plus
// web_search and web_fetch when tools.tavily_api_key is configured (it is
// resolved through the Authority). All tools share one protected set
// anchored at Home, the policy's output cap, and the sandbox runner.
//
// The read tools get the runner whenever confinement is available or the
// mode is required (an unavailable sandbox then fails their diagnostic
// commands closed); in preferred mode without a sandbox they run their
// fixed, allowlisted argv with process hygiene only, matching the
// UNCONFINED degradation of plan 2.2.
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
	outputBytes := cfg.OutputBytes
	if outputBytes <= 0 {
		outputBytes = policy.Int(sp.SettingMaxOutputBytes)
	}
	set := protected.New(cfg.Home)
	mode := cfg.Config.EffectiveSandboxMode(cfg.Unattended)

	read := ReadConfig{
		Home: cfg.Home, WorkDir: cfg.WorkDir, Protected: &set, OutputBytes: outputBytes, LogDir: cfg.LogDir,
	}
	if mode == config.SandboxRequired || runner.Status().Available {
		read.Sandbox = runner
	}
	reg := NewRegistry()
	for _, build := range []func(ReadConfig) (Tool, error){NewFileRead, NewFileSearch, NewLogInspect, NewServiceInspect} {
		t, err := build(read)
		if err != nil {
			return nil, fmt.Errorf("default tools: %w", err)
		}
		if err := reg.Register(t); err != nil {
			return nil, err
		}
	}

	sh, err := NewShellTool(ShellConfig{
		Policy: policy, Mode: mode, Sandbox: runner, Home: cfg.Home, WorkDir: cfg.WorkDir, Protected: &set,
		Env:       proc.EnvOptions{Passthrough: cfg.Config.EnvPassthrough, Scrub: cfg.Config.ReferencedEnvVars()},
		Authority: cfg.Authority, Principal: cfg.Principal,
	})
	if err != nil {
		return nil, fmt.Errorf("default tools: %w", err)
	}
	if err := reg.Register(sh); err != nil {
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
