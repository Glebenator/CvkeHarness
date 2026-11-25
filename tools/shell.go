package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/proc"
	"github.com/glebenator/cvkeharness/internal/protected"
	"github.com/glebenator/cvkeharness/internal/sandbox"
	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/internal/shell"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

// ShellConfig comes from the agent's resolved policy and operator settings.
// In particular, use Config.EffectiveSandboxMode for the invocation's context.
type ShellConfig struct {
	Policy        sp.EffectivePolicy
	Mode          config.SandboxMode
	Sandbox       sandbox.Runner
	Home, WorkDir string
	Protected     *protected.Set
	ReadRoots     []string
	Env           proc.EnvOptions
}

type ShellTool struct{ engine shell.Engine }

var _ Tool = (*ShellTool)(nil)
var _ Reviewer = (*ShellTool)(nil)

func NewShellTool(cfg ShellConfig) *ShellTool {
	if cfg.Home == "" {
		cfg.Home, _ = os.UserHomeDir()
	}
	if cfg.WorkDir == "" {
		cfg.WorkDir, _ = os.Getwd()
	}
	set := protected.Host()
	if cfg.Protected != nil {
		set = *cfg.Protected
	} else if home, _ := os.UserHomeDir(); home != cfg.Home {
		set = protected.New(cfg.Home)
	}
	cfg.Env.Passthrough = slices.Clone(cfg.Env.Passthrough)
	cfg.Env.Scrub = slices.Clone(cfg.Env.Scrub)
	return &ShellTool{engine: shell.Engine{
		Options: shell.Options{Dir: cfg.WorkDir, Home: cfg.Home, Protected: set},
		Policy:  cfg.Policy, Sandbox: cfg.Sandbox, AllowUnconfined: cfg.Mode == config.SandboxPreferred,
		ReadRoots: slices.Clone(cfg.ReadRoots), Env: cfg.Env,
	}}
}

func (*ShellTool) Name() string { return "shell" }

func (*ShellTool) Description() string {
	return "Run a shell command under the operator's policy. Simple read-only commands and pipelines can run directly. Other commands may require human approval."
}

func (*ShellTool) Schema() json.RawMessage {
	return json.RawMessage(`{"type":"object","required":["command"],"additionalProperties":false,"properties":{"command":{"type":"string","minLength":1}}}`)
}

func shellCommand(raw json.RawMessage) (string, error) {
	const invalid = "shell arguments must be an object with exactly one non-empty command string"
	if !utf8.Valid(raw) {
		return "", errors.New(invalid)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	open, err := dec.Token()
	if err != nil || open != json.Delim('{') {
		return "", errors.New(invalid)
	}
	key, err := dec.Token()
	if err != nil || key != "command" {
		return "", errors.New(invalid)
	}
	value, err := dec.Token()
	command, ok := value.(string)
	if err != nil || !ok || strings.TrimSpace(command) == "" || strings.ContainsRune(command, utf8.RuneError) {
		return "", errors.New(invalid)
	}
	close, err := dec.Token()
	if err != nil || close != json.Delim('}') {
		return "", errors.New(invalid)
	}
	if _, err := dec.Token(); err != io.EOF {
		return "", errors.New(invalid)
	}
	return command, nil
}

// ShellReview binds the effects and card the agent reviews to the execution
// digest it includes in the Authority grant scope.
type ShellReview struct {
	Assessment      shell.Assessment
	Card            approval.EffectCard
	ExecutionDigest [32]byte
	NeedsApproval   bool
}

// Preflight is the S1-13 seam. Use the returned assessment and card together.
// Bind the digest, exact arguments, and usual principal/host/cwd/policy
// fields into the grant scope. After consuming the matching grant, supply
// WithShellApproval when calling Run. Use the same args for every step.
func (t *ShellTool) Preflight(args json.RawMessage) (ShellReview, error) {
	command, err := shellCommand(args)
	if err != nil {
		return ShellReview{}, err
	}
	x, err := t.engine.Preflight(command)
	a := x.Assessment()
	card := t.card(command, a, x.Confined(), err)
	return ShellReview{
		Assessment: a, Card: card, ExecutionDigest: x.Digest(),
		NeedsApproval: x.NeedsApproval(),
	}, err
}

// WithShellApproval passes a trusted, single-use authorization to Run.
// Call only after the broker and Authority authorize the exact digest.
// Nothing in the JSON schema can create or modify this authorization.
func WithShellApproval(ctx context.Context, digest [32]byte) context.Context {
	return shell.WithApproval(ctx, digest)
}

func (t *ShellTool) Effects(args json.RawMessage) ([]sp.Effect, error) {
	review, err := t.Preflight(args)
	if len(review.Assessment.Effects) == 0 || review.Assessment.Blocked {
		return review.Assessment.Effects, err
	}
	return review.Assessment.Effects, nil
}

func (t *ShellTool) Review(_ context.Context, args json.RawMessage) (approval.EffectCard, error) {
	review, err := t.Preflight(args)
	return review.Card, err
}

func (t *ShellTool) card(command string, a shell.Assessment, confined bool, err error) approval.EffectCard {
	card := approval.EffectCard{
		Action: t.Name(), Command: secrets.Mask(command), Effects: a.Effects,
		Target: approval.Target{Host: secrets.Mask(a.Host)}, Confined: confined,
	}
	switch {
	case err != nil:
		card.Summary = "Shell execution unavailable"
	case confined:
		card.Summary = "Confined shell read"
	default:
		card.Summary = "UNCONFINED shell execution"
	}
	readOnly := len(a.Effects) != 0
	for _, effect := range a.Effects {
		kind, action := changeFromEffect(effect.Setting)
		if effect.Setting != sp.SettingReadCommands && effect.Setting != sp.SettingRemoteRead {
			readOnly = false
		}
		if action != "" {
			subject := effect.Target
			if subject == "" && kind == approval.ChangeRemote {
				subject = card.Target.Host
			}
			card.Changes = append(card.Changes, approval.Change{Kind: kind, Subject: subject, Action: action})
		}
	}
	if readOnly {
		card.Reversibility = approval.Reversible
	}
	card.SalientTarget = approval.SalientTarget(card)
	card.Tier = approval.MinimumTier(card)
	return card
}

func changeFromEffect(setting string) (approval.ChangeKind, string) {
	switch setting {
	case sp.SettingFileCreate:
		return approval.ChangeFile, "create"
	case sp.SettingFileOverwrite:
		return approval.ChangeFile, "overwrite"
	case sp.SettingFileAppend:
		return approval.ChangeFile, "append"
	case sp.SettingFileDelete:
		return approval.ChangeFile, "delete"
	case sp.SettingRemoteMutation, sp.SettingCloudChanges:
		return approval.ChangeRemote, "change"
	case sp.SettingPackageChanges:
		return approval.ChangePackage, "change"
	case sp.SettingServiceChanges:
		return approval.ChangeService, "change"
	case sp.SettingContainerChanges:
		return approval.ChangeContainer, "change"
	case sp.SettingScheduledChanges:
		return approval.ChangeSchedule, "change"
	case sp.SettingRawDeviceAccess:
		return approval.ChangeOther, "access device"
	case sp.SettingDatabaseDestructive:
		return approval.ChangeOther, "delete"
	default:
		return "", ""
	}
}

func (t *ShellTool) Run(ctx context.Context, args json.RawMessage) (Result, error) {
	command, err := shellCommand(args)
	if err != nil {
		return Result{}, err
	}
	x, err := t.engine.Preflight(command)
	if err != nil {
		return Result{}, err
	}
	out, err := x.Run(ctx)
	return Result{Output: out.Text, Truncated: out.Truncated, Taint: out.Taint}, err
}
