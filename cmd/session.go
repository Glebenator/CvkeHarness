package cmd

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"github.com/glebenator/cvkeharness/internal/osroot"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/glebenator/cvkeharness/agent"
	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/protected"
	"github.com/glebenator/cvkeharness/internal/sandbox"
	"github.com/glebenator/cvkeharness/memory"
	"github.com/glebenator/cvkeharness/provider"
	"github.com/glebenator/cvkeharness/recovery"
	"github.com/glebenator/cvkeharness/scheduler"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
	"github.com/glebenator/cvkeharness/state"
	"github.com/glebenator/cvkeharness/tools"
)

// sessionHost labels the local machine when its hostname is unknown.
const sessionHost = "localhost"

// localHostName is the host label every local session uses (run, tui and
// daemon alike): the OS hostname, or sessionHost when it is unavailable.
func localHostName() string {
	if h, err := os.Hostname(); err == nil && strings.TrimSpace(h) != "" {
		return strings.TrimSpace(h)
	}
	return sessionHost
}

// closeWait bounds how long closing a session waits for a cancelled turn
// to unwind before it leaves the state store to process exit (a variable
// for tests).
var closeWait = 5 * time.Second

// newSandboxRunner is the Tier A runner (a test seam).
var newSandboxRunner = sandbox.Default

// newRegistry builds the tool registry (a test seam).
var newRegistry = tools.NewDefaultRegistry

var newSessionProvider = providerFactory

type session struct {
	agent   *agent.Agent
	store   *state.Store // owned by the session, if it opened the store
	auth    authority.Authority
	target  approval.Target
	sandbox sandbox.Status
	mode    config.SandboxMode
	policy  sp.EffectivePolicy
	model   string
	notices []string
	// turns tracks running turn goroutines; close waits for them.
	turns sync.WaitGroup
	// auditLost is the automatic audit failure count already reported.
	auditLost uint64
	// targetVerified is set when the configured target is enrolled in
	// memory and its record's MAC verifies.
	targetVerified bool
}

// close releases the session. A turn abandoned by a second Ctrl-C may
// still be unwinding; the agent and the state store are closed only once
// it has returned, and otherwise left to process exit.
func (s *session) close() {
	finished := make(chan struct{})
	go func() {
		s.turns.Wait()
		close(finished)
	}()
	select {
	case <-finished:
	case <-time.After(closeWait):
		return
	}
	if s.agent != nil {
		_ = s.agent.Close()
	}
	if s.store != nil {
		_ = s.store.Close()
	}
}

// collectAuditFailures reports automatic audit events lost since the last check.
func (s *session) collectAuditFailures() []string {
	rep, ok := s.auth.(authority.AuditFailureReporter)
	if !ok {
		return nil
	}
	count, last := rep.AuditFailures()
	if count <= s.auditLost {
		return nil
	}
	msg := fmt.Sprintf("%d audit events could not be recorded", count-s.auditLost)
	if last != nil {
		msg += ": " + last.Error()
	}
	s.auditLost = count
	return []string{msg + "; run \"cvkeharness doctor\""}
}

type sessionOptions struct {
	workDir, host, promptDump string
	maxSteps, tokenBudget     int
	unattended                bool
	observer                  agent.Observer
	broker                    approval.Broker
	// Scheduled sessions borrow the daemon store and bind approvals to the claim.
	store       *state.Store
	pinnedTools []string
	bindQueue   func(authority.Authority) (*scheduler.QueueBroker, authority.Authority)
}

func openAgentSession(ctx context.Context, cfg *config.Config, o sessionOptions) (_ *session, err error) {
	policy, err := cfg.EffectiveSecurity()
	if err != nil {
		return nil, fmt.Errorf("security policy: %w; fix the security: section of config.yaml", err)
	}
	// Refuse an unusable configuration before creating any state or the
	// grant key.
	if err := cfg.CheckReady(); err != nil {
		return nil, fmt.Errorf("%w; fix connections: or models: in config.yaml and check it with \"cvkeharness doctor\"", err)
	}
	home, err := osroot.Home()
	if err != nil {
		return nil, fmt.Errorf("home directory: %w", err)
	}
	set := protected.New(home)
	workDir, err := resolveWorkDir(o.workDir, set)
	if err != nil {
		return nil, err
	}
	s := &session{}
	defer func() {
		if err != nil {
			s.close()
		}
	}()
	db := o.store
	if db == nil {
		dir, err := config.Dir()
		if err != nil {
			return nil, err
		}
		db, err = state.Open(filepath.Join(dir, "state.db"))
		if err != nil {
			return nil, fmt.Errorf("open state: %w; run \"cvkeharness doctor\"", err)
		}
		s.store = db
	}
	auth, err := authority.New(ctx, db, authority.Options{Policy: policy, ResolveSecret: cfg.SecretResolver().ResolveSecret})
	if err != nil {
		return nil, fmt.Errorf("authority: %w; run \"cvkeharness doctor\"", err)
	}
	s.auth = auth
	broker := o.broker
	var resume func(context.Context, approval.Request) (string, error)
	if o.bindQueue != nil {
		queue, bound := o.bindQueue(auth)
		broker, auth, resume = queue, bound, queue.Resume
	}
	if o.bindQueue == nil {
		appendPolicyNotice(ctx, s, db, auth)
	}
	runner := newSandboxRunner()
	host := o.host
	if strings.TrimSpace(host) == "" {
		host = localHostName()
	}
	reg, env, reference, err := s.buildRegistry(ctx, db, cfg, auth, runner, home, workDir, host, o.unattended)
	if err != nil {
		return nil, err
	}
	if o.pinnedTools != nil {
		reg, err = selectRegistry(reg, o.pinnedTools)
		if err != nil {
			return nil, err
		}
	}
	bindings, err := cfg.BuildProviderBindings(ctx, newSessionProvider(auth))
	if err != nil {
		return nil, fmt.Errorf("%w; fix connections: or models: in config.yaml", err)
	}
	for _, w := range cfg.EnvPassthroughWarnings() {
		s.notices = append(s.notices, "env_passthrough: "+w)
	}
	s.agent, err = agent.New(agent.Options{
		Model: bindings.Primary, Advisor: bindings.Fast, Registry: reg, Authority: auth, Broker: broker,
		ResumeApproval: resume, Observer: o.observer, Host: host, Environment: env, TargetVerified: s.targetVerified, Reference: reference, WorkDir: workDir, Unattended: o.unattended, MaxSteps: o.maxSteps,
		MaxOutputBytes: policy.Int(sp.SettingMaxOutputBytes), PromptDumpPath: o.promptDump, Protected: &set,
		ToolTimeout: sessionToolTimeout, TokenBudget: o.tokenBudget,
	})
	if err != nil {
		return nil, err
	}
	s.target = approval.Target{Host: host, Environment: env, Verified: s.targetVerified}
	s.sandbox, s.mode = runner.Status(), cfg.EffectiveSandboxMode(o.unattended)
	s.policy, s.model = policy, bindings.Primary.ID
	return s, nil
}

// sessionToolTimeout is the agent's deadline on one tool run. The registry
// gets the same value so tools that plan long work (recovery_fleet) size it
// to the deadline that will actually apply.
const sessionToolTimeout = agent.DefaultToolTimeout

func (s *session) buildRegistry(ctx context.Context, db *state.Store, cfg *config.Config,
	auth authority.Authority, runner sandbox.Runner, home, workDir, host string, unattended bool,
) (*tools.Registry, string, func(context.Context) (string, error), error) {
	defaults := tools.DefaultsConfig{
		Config: cfg, Authority: auth, Sandbox: runner, Unattended: unattended,
		Home: home, WorkDir: workDir, Host: host, ToolTimeout: sessionToolTimeout,
	}
	if cfg.Recovery != nil && !recovery.Supported() {
		s.notices = append(s.notices, "recovery is unavailable on this platform")
	} else if cfg.Recovery != nil {
		engine, recoveryErr := recovery.New(ctx, db, cfg.Recovery.Options(auth.Policy().Hash))
		if recoveryErr != nil {
			s.notices = append(s.notices, "recovery unavailable: "+recoveryErr.Error())
		} else {
			defaults.Recovery = engine
		}
	}
	var env string
	var reference func(context.Context) (string, error)
	if cfg.Target == nil {
		s.notices = append(s.notices, "operational memory is disabled. Enroll a target with cvkeharness memory targets add and set target.id and target.environment in config.yaml")
	} else {
		env = cfg.Target.Environment
		target := memory.TargetRef{ID: cfg.Target.ID, Environment: env}
		mem, err := memory.New(ctx, db, auth, memory.Options{})
		if err != nil {
			return nil, "", nil, fmt.Errorf("operational memory: %w", err)
		}
		s.targetVerified = enrolledAndVerified(ctx, mem, target)
		id := make([]byte, 16)
		if _, err := rand.Read(id); err != nil {
			return nil, "", nil, fmt.Errorf("generate memory session ID: %w", err)
		}
		output := auth.Policy().Int(sp.SettingMaxOutputBytes)
		defaults.Memory = tools.MemoryToolsConfig{
			Store: mem, Target: target, SessionID: hex.EncodeToString(id), OutputBytes: output,
			Taint: func() []approval.TaintSource { return s.agent.Taint() },
		}
		reference = func(ctx context.Context) (string, error) {
			recall, err := mem.Retrieve(ctx, target, memory.RetrieveOptions{MaxBytes: min(output, memory.DefaultRecallBytes)})
			return recall.Prompt, err
		}
	}
	reg, err := newRegistry(ctx, defaults)
	return reg, env, reference, err
}

// enrolledAndVerified reports whether target is enrolled in memory with
// exactly this ID and environment and its stored record's MAC verifies.
func enrolledAndVerified(ctx context.Context, mem *memory.Store, target memory.TargetRef) bool {
	enrolled, err := mem.Targets(ctx)
	if err != nil {
		return false
	}
	for _, t := range enrolled {
		if t.ID == target.ID && t.Environment == target.Environment {
			return t.Usable
		}
	}
	return false
}

func resolveWorkDir(dir string, set protected.Set) (string, error) {
	if dir == "" {
		wd, err := os.Getwd()
		if err != nil {
			return "", fmt.Errorf("working directory: %w; pass --workdir", err)
		}
		dir = wd
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", usageError("--workdir: %v", err)
	}
	if real, err := filepath.EvalSymlinks(abs); err == nil {
		abs = real
	}
	if info, err := os.Stat(abs); err != nil || !info.IsDir() {
		return "", usageError("--workdir %s is not a directory", abs)
	}
	if reason, denied := set.Denied(abs); denied {
		return "", usageError("--workdir %s is a protected location (%s); choose a directory the tools may read", abs, reason)
	}
	return abs, nil
}

// providerFactory builds providers for config connections, resolving API
// keys through the Authority (which registers them for masking).
func providerFactory(auth authority.Authority) func(context.Context, string, config.Connection) (provider.Provider, error) {
	return func(ctx context.Context, id string, conn config.Connection) (provider.Provider, error) {
		var key string
		if !conn.APIKey.IsZero() {
			var err error
			key, err = auth.ResolveSecret(ctx, string(conn.APIKey))
			if err != nil {
				return nil, fmt.Errorf("connection %q api_key (%s): %w", id, conn.APIKey.SafeDisplay(), err)
			}
		}
		base := conn.BaseURL
		switch conn.Provider {
		case "openai":
			return provider.NewOpenAI(provider.OpenAIConfig{Name: "openai", BaseURL: base, APIKey: key}), nil
		case "openrouter":
			if base == "" {
				base = "https://openrouter.ai/api/v1"
			}
			return provider.NewOpenAI(provider.OpenAIConfig{Name: "openrouter", BaseURL: base, APIKey: key}), nil
		case "lmstudio":
			if base == "" {
				base = "http://localhost:1234/v1"
			}
			return provider.NewOpenAI(provider.OpenAIConfig{Name: "lmstudio", BaseURL: base, APIKey: key, AllowMissingDone: true}), nil
		case "anthropic":
			return provider.NewAnthropic(provider.AnthropicConfig{BaseURL: base, APIKey: key}), nil
		case "codex":
			return nil, fmt.Errorf("connection %q: the codex provider is not supported in v2; use an anthropic, openai, openrouter or lmstudio connection", id)
		default:
			return nil, fmt.Errorf("connection %q: provider %q is not supported by \"cvkeharness run\"; use an anthropic, openai, openrouter or lmstudio connection", id, conn.Provider)
		}
	}
}
