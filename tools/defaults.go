// Builds the default tool registry with read, shell, DevOps, recovery, memory, and web tools.

package tools

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/osroot"
	"github.com/glebenator/cvkeharness/internal/proc"
	"github.com/glebenator/cvkeharness/internal/protected"
	"github.com/glebenator/cvkeharness/internal/sandbox"
	"github.com/glebenator/cvkeharness/recovery"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

type DefaultsConfig struct {
	Config        *config.Config
	Authority     authority.Authority
	Recovery      *recovery.Engine
	Memory        MemoryToolsConfig
	Sandbox       sandbox.Runner
	Unattended    bool
	Home, WorkDir string
	Principal     string
	Host          string
	OutputBytes   int
	ToolTimeout   time.Duration
	TavilyBaseURL string
	LogDir        string
	TrustedPath   []string
}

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
		home, err := osroot.Home()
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
	cfg.Home, cfg.WorkDir = filepath.Clean(cfg.Home), filepath.Clean(cfg.WorkDir)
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
		Sandbox: runner, Mode: mode, Scrub: slices.Clone(scrub), UntrustedRoots: policy.UntrustedRoots(), TrustedPath: slices.Clone(cfg.TrustedPath),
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

	env := proc.EnvOptions{Passthrough: cfg.Config.EnvPassthrough, Scrub: slices.Clone(scrub)}
	if err := register(NewShellTool(ShellConfig{
		Mode: mode, Sandbox: runner, Home: cfg.Home, WorkDir: cfg.WorkDir, Protected: &set, Env: env,
		Authority: cfg.Authority, Principal: cfg.Principal, OutputBytes: outputBytes, Host: cfg.Host,
	})); err != nil {
		return nil, err
	}
	if err := register(NewServiceManage(ServiceManageConfig{Authority: cfg.Authority, OutputBytes: outputBytes, Host: cfg.Host, TrustedPath: slices.Clone(cfg.TrustedPath)})); err != nil {
		return nil, err
	}
	if err := register(NewComposeManage(ComposeManageConfig{
		Authority: cfg.Authority, Policy: policy, Home: cfg.Home, Protected: &set, OutputBytes: outputBytes,
		Env: env, Allow: composeAllowlist(policy), Host: cfg.Host, TrustedPath: slices.Clone(cfg.TrustedPath),
	})); err != nil {
		return nil, err
	}
	var snapshotter Snapshotter
	if cfg.Recovery != nil && cfg.Recovery.RootSnapshotAvailable() {
		snapshotter = cfg.Recovery
	}
	if err := register(NewSystemCronManage(SystemCronConfig{
		Authority: cfg.Authority, Home: cfg.Home, WorkDir: cfg.WorkDir, Protected: &set, Host: cfg.Host,
		OutputBytes: outputBytes, Env: proc.EnvOptions{Scrub: slices.Clone(scrub)}, Mode: mode, TrustedPath: slices.Clone(cfg.TrustedPath),
	})); err != nil {
		return nil, err
	}
	if err := register(NewPackageManage(PackageManageConfig{OutputBytes: outputBytes, Host: cfg.Host, Snapshotter: snapshotter, Mode: mode, TrustedPath: slices.Clone(cfg.TrustedPath)}), nil); err != nil {
		return nil, err
	}
	registerAll := func(built []Tool, err error) error {
		if err != nil {
			return fmt.Errorf("default tools: %w", err)
		}
		for _, tool := range built {
			if err := reg.Register(tool); err != nil {
				return err
			}
		}
		return nil
	}
	if cfg.Recovery != nil {
		if err := registerAll(NewRecoveryTools(RecoveryToolsConfig{
			Engine: cfg.Recovery, Session: RecoverySession{Host: cfg.Host, Local: true, Home: cfg.Home, WorkDir: cfg.WorkDir},
			Authority: cfg.Authority, OutputBytes: outputBytes, RunBudget: cfg.ToolTimeout,
		})); err != nil {
			return nil, err
		}
	}
	if cfg.Memory.Store != nil {
		cfg.Memory.OutputBytes = outputBytes
		if err := registerAll(NewMemoryTools(cfg.Memory)); err != nil {
			return nil, err
		}
	}

	if ref := cfg.Config.Tools.TavilyAPIKey; !ref.IsZero() {
		key, err := cfg.Authority.ResolveSecret(ctx, string(ref))
		if err != nil {
			return nil, fmt.Errorf("default tools: resolve tools.tavily_api_key (%s): %w", ref.SafeDisplay(), err)
		}
		if err := registerAll(NewWebTools(WebConfig{APIKey: key, BaseURL: cfg.TavilyBaseURL, MaxOutputBytes: outputBytes})); err != nil {
			return nil, err
		}
	}
	return reg, nil
}
