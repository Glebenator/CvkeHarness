// Implements the shell tool bridging command preflight, effect cards, grants, and execution.

package tools

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/osroot"
	"github.com/glebenator/cvkeharness/internal/proc"
	"github.com/glebenator/cvkeharness/internal/protected"
	"github.com/glebenator/cvkeharness/internal/sandbox"
	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/internal/shell"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

const ShellActionKind = "shell"

type ShellConfig struct {
	Mode          config.SandboxMode
	Sandbox       sandbox.Runner
	Home, WorkDir string
	Protected     *protected.Set
	ReadRoots     []string
	Env           proc.EnvOptions
	Authority     authority.Authority
	Principal     string
	Host          string
	OutputBytes   int
	Scene         *shell.Scene
}

type ShellTool struct {
	engine    shell.Engine
	authority authority.Authority
	principal string
	host      string
	outputCap int
	pushURLs  shell.PushURLs
	cache     sessionCache
}

var _ Tool = (*ShellTool)(nil)
var _ Reviewer = (*ShellTool)(nil)
var _ Prechecker = (*ShellTool)(nil)

func NewShellTool(cfg ShellConfig) (*ShellTool, error) {
	if cfg.Authority == nil {
		return nil, errors.New("shell tool requires an Authority to consume approval grants")
	}
	if cfg.Home == "" {
		cfg.Home, _ = osroot.Home()
	}
	if cfg.WorkDir == "" {
		cfg.WorkDir, _ = os.Getwd()
	}
	if !filepath.IsAbs(cfg.WorkDir) {
		return nil, errors.New("shell tool requires an absolute working directory")
	}
	cfg.WorkDir = filepath.Clean(cfg.WorkDir)
	if cfg.Home != "" {
		cfg.Home = filepath.Clean(cfg.Home)
	}
	var set protected.Set
	switch {
	case cfg.Protected != nil:
		set = *cfg.Protected
	case filepath.IsAbs(cfg.Home):
		set = protected.New(cfg.Home)
	}
	if set.Home() == "" {
		return nil, errors.New("shell tool requires a protected set with a home directory")
	}
	if cfg.Principal == "" {
		u, err := user.Current()
		if err != nil || u.Username == "" {
			return nil, fmt.Errorf("shell tool: no principal configured and the OS user is unknown: %v", err)
		}
		cfg.Principal = u.Username
	}
	cfg.Env.Passthrough = slices.Clone(cfg.Env.Passthrough)
	cfg.Env.Scrub = slices.Clone(cfg.Env.Scrub)
	t := &ShellTool{
		engine: shell.Engine{
			Options: shell.Options{Dir: cfg.WorkDir, Home: cfg.Home, Protected: set},
			Sandbox: cfg.Sandbox, AllowUnconfined: cfg.Mode == config.SandboxPreferred,
			ReadRoots: slices.Clone(cfg.ReadRoots), Env: cfg.Env,
		},
		authority: cfg.Authority,
		principal: cfg.Principal,
		host:      cfg.Host,
		outputCap: cfg.OutputBytes,
	}
	if cfg.Scene != nil {
		t.engine.Scene, t.engine.Options.GOOS = cfg.Scene, cfg.Scene.GOOS
		t.engine.Options.Glob = func(string, string) ([]string, error) { return nil, nil }
	}
	if t.auto() {
		t.engine.UserPath = proc.UserToolPath(os.Getenv("PATH"), cfg.WorkDir)
		t.pushURLs, _ = t.engine.PushURLs()
	}
	return t, nil
}

func (t *ShellTool) auto() bool { return t.authority.Policy().AutoReview() }

func (t *ShellTool) Close() error { return t.cache.close() }

func (*ShellTool) LocalReadOnly() bool { return false }

func (*ShellTool) Name() string { return ShellActionKind }

type grantRequiredKey struct{}

func WithGrantRequired(ctx context.Context) context.Context {
	return context.WithValue(ctx, grantRequiredKey{}, true)
}

type allowedChangeKey struct{}

func WithAllowedChange(ctx context.Context, digest [32]byte) context.Context {
	return context.WithValue(ctx, allowedChangeKey{}, digest)
}

func allowedChange(ctx context.Context) [32]byte {
	v, _ := ctx.Value(allowedChangeKey{}).([32]byte)
	return v
}

func grantRequired(ctx context.Context) bool {
	v, _ := ctx.Value(grantRequiredKey{}).(bool)
	return v
}

type preapprovalKey struct{}

func WithPreapprovalGate(ctx context.Context, allows func(sp.Effect) bool) context.Context {
	return context.WithValue(ctx, preapprovalKey{}, allows)
}

func preapproved(ctx context.Context, effect sp.Effect) bool {
	if grantRequired(ctx) {
		return true
	}
	allows, ok := ctx.Value(preapprovalKey{}).(func(sp.Effect) bool)
	return !ok || allows(effect)
}

func (t *ShellTool) preflight(args json.RawMessage) (*shell.Execution, string, error) {
	command, access, err := shellArgs(args, t.auto())
	if err != nil {
		return nil, "", err
	}
	engine := t.engine
	engine.Policy = t.authority.Policy()
	if engine.Policy.AutoReview() {
		if engine.CacheDir, err = t.cache.open(); err != nil {
			return nil, "", fmt.Errorf("session cache folder: %w", err)
		}
	}
	x, err := engine.PreflightAccess(command, access)
	return x, command, err
}

func (t *ShellTool) Description() string {
	const description = "Run a shell command under the operator's policy. Simple read-only commands and pipelines can run directly. Other commands may require human approval."
	if t.auto() {
		return description + ` Project commands run in a sandbox without outside network. Use access only after a sandboxed command failed because of the sandbox: "network" adds network access, "full" runs the command without the sandbox. Both are reviewed first.`
	}
	return description
}

func (t *ShellTool) Schema() json.RawMessage {
	if t.auto() {
		return json.RawMessage(`{"type":"object","required":["command"],"additionalProperties":false,"properties":{"command":{"type":"string","minLength":1},"access":{"type":"string","enum":["network","full"]}}}`)
	}
	return json.RawMessage(`{"type":"object","required":["command"],"additionalProperties":false,"properties":{"command":{"type":"string","minLength":1}}}`)
}

func shellArgs(raw json.RawMessage, auto bool) (string, shell.Access, error) {
	invalid := errors.New("shell arguments must be an object with exactly one non-empty command string")
	if auto {
		invalid = errors.New(`shell arguments must be an object with one non-empty command string and, if needed, access set to "network" or "full"`)
	}
	if !utf8.Valid(raw) {
		return "", "", invalid
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	open, err := dec.Token()
	if err != nil || open != json.Delim('{') {
		return "", "", invalid
	}
	values := make(map[string]string)
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return "", "", invalid
		}
		name, _ := key.(string)
		if _, repeated := values[name]; repeated || name != "command" && (name != "access" || !auto) {
			return "", "", invalid
		}
		token, err := dec.Token()
		value, ok := token.(string)
		if err != nil || !ok {
			return "", "", invalid
		}
		values[name] = value
	}
	if _, err := dec.Token(); err != nil {
		return "", "", invalid
	}
	if _, err := dec.Token(); err != io.EOF {
		return "", "", invalid
	}
	command := values["command"]
	if strings.TrimSpace(command) == "" || strings.ContainsRune(command, utf8.RuneError) {
		return "", "", invalid
	}
	text, given := values["access"]
	access := shell.Access(text)
	if given && access != shell.AccessNetwork && access != shell.AccessFull {
		return "", "", invalid
	}
	return command, access, nil
}

type ShellReview struct {
	Assessment      shell.Assessment
	Card            approval.EffectCard
	ExecutionDigest [32]byte
	NeedsApproval   bool
	Scope           authority.GrantScope
	Interpreter     string
	Taint           string
	Route           shell.Route
	RouteReason     string
	Facts           []string
	Sandbox         string
}

func (t *ShellTool) Preflight(args json.RawMessage) (ShellReview, error) {
	x, command, err := t.preflight(args)
	if x == nil {
		return ShellReview{}, err
	}
	a := x.Assessment()
	review := ShellReview{
		Assessment: a, ExecutionDigest: x.Digest(), NeedsApproval: x.NeedsApproval(),
		Interpreter: x.Interpreter(),
		Scope:       t.scope(args, a.Host, x.Digest()),
		Taint:       x.OutputTaint(),
		Sandbox:     x.SandboxName(),
	}
	review.Route, review.RouteReason = x.Route()
	if err == nil {
		review.Facts = t.facts(x)
	}
	review.Card = t.card(command, review, x, err)
	return review, refusal(err)
}

func (t *ShellTool) GrantScope(args json.RawMessage) (authority.GrantScope, error) {
	review, err := t.Preflight(args)
	if err != nil {
		return authority.GrantScope{}, err
	}
	return review.Scope, nil
}

func (t *ShellTool) scope(args json.RawMessage, host string, digest [32]byte) authority.GrantScope {
	return authority.GrantScope{
		AnalyzerVersion: shell.AnalyzerVersion,
		ActionKind:      ShellActionKind,
		Host:            t.targetHost(host),
		Principal:       t.principal,
		Cwd:             t.engine.Options.Dir,
		EffectDigest:    hex.EncodeToString(digest[:]),
		Payload:         bytes.Clone(args),
	}
}

func (t *ShellTool) targetHost(analyzed string) string {
	if analyzed == "localhost" && t.host != "" {
		return t.host
	}
	return analyzed
}

func refusal(err error) error {
	if err == nil {
		return nil
	}
	return &RefusalError{Tool: ShellActionKind, Reason: secrets.Mask(err.Error()), Cause: err}
}

func (t *ShellTool) Precheck(args json.RawMessage) error {
	_, err := t.Preflight(args)
	return err
}

func (t *ShellTool) Effects(args json.RawMessage) ([]sp.Effect, error) {
	review, err := t.Preflight(args)
	return review.Assessment.Effects, err
}

func (t *ShellTool) Review(_ context.Context, args json.RawMessage) (approval.EffectCard, error) {
	review, err := t.Preflight(args)
	return review.Card, err
}

func (t *ShellTool) card(command string, review ShellReview, x *shell.Execution, err error) approval.EffectCard {
	confined, resolved := x.Confined(), x.ResolvedPaths()
	a := review.Assessment
	card := approval.EffectCard{
		Action: t.Name(), Command: secrets.Mask(command), Effects: a.Effects,
		Target: approval.Target{Host: secrets.Mask(t.targetHost(a.Host))}, Confined: confined,
	}
	via := ""
	if review.Interpreter != "" {
		via = " via " + review.Interpreter
	}
	readOnly := a.ReadOnly()
	for _, effect := range a.Effects {
		kind, action := changeFromEffect(effect)
		if action != "" {
			readOnly = false
			change := approval.Change{Kind: kind, Subject: t.subject(effect, kind, a.Host, card.Target.Host), Action: action}
			if real, ok := resolved[effect.Target]; ok && kind == approval.ChangeFile && a.Host == "localhost" {
				change.Via, change.Subject = change.Subject, shortPath(real, t.engine.Options.Dir)
			}
			card.Changes = append(card.Changes, change)
		}
	}
	switch {
	case err != nil:
		card.Summary = "Shell execution refused"
	case confined && review.NeedsApproval:
		card.Summary = "Confined shell read (policy requires approval)"
	case confined:
		card.Summary = "Confined shell read"
	case x.SandboxNote() != "":
		card.Summary = "Shell execution " + x.SandboxNote()
	case readOnly && a.Host != "localhost":
		card.Summary = "UNCONFINED read on " + card.Target.Host + via
	case readOnly:
		card.Summary = "UNCONFINED read" + via
	case a.Host != "localhost":
		card.Summary = "UNCONFINED shell execution on " + card.Target.Host + via
	default:
		card.Summary = "UNCONFINED shell execution" + via
	}
	if readOnly {
		card.Reversibility = approval.Reversible
		if !confined && x.SandboxNote() == "" {
			card.ReversibilityNote = "Read-only — runs unconfined"
		}
	}
	if a.Host == "localhost" {
		card.Effects = slices.Clone(a.Effects)
		for i, effect := range card.Effects {
			if !filepath.IsAbs(effect.Target) {
				continue
			}
			if real, ok := resolved[effect.Target]; ok {
				card.Effects[i].Target = shortPath(real, t.engine.Options.Dir)
			} else {
				card.Effects[i].Target = shortPath(effect.Target, t.engine.Options.Dir)
			}
		}
	}
	card.SalientTarget = approval.SalientTarget(card)
	card.Tier = approval.MinimumTier(card)
	if review.NeedsApproval && card.Tier < approval.Tier1 {
		card.Tier = approval.Tier1
	}
	return card
}

const maxSubjectBytes = 64

func (t *ShellTool) subject(effect sp.Effect, kind approval.ChangeKind, host, maskedHost string) string {
	target := effect.Target
	if kind == approval.ChangeFile && host == "localhost" {
		if target == "" {
			target = t.engine.Options.Dir
		}
		return shortPath(target, t.engine.Options.Dir)
	}
	if target != "" {
		if kind == approval.ChangeFile && len(target) > maxSubjectBytes {
			return shortPath(target, "")
		}
		return target
	}
	return maskedHost
}

func shortPath(p, dir string) string {
	if dir != "" {
		if rel, err := filepath.Rel(dir, p); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			s := "./" + filepath.ToSlash(rel)
			if rel == "." {
				s = "."
			}
			if len(s) <= maxSubjectBytes && s != "." {
				return s
			}
		}
	}
	if len(p) <= maxSubjectBytes {
		return p
	}
	parts := strings.Split(filepath.ToSlash(p), "/")
	tail := parts[len(parts)-1]
	for i := len(parts) - 2; i > 0; i-- {
		next := parts[i] + "/" + tail
		if len(".../"+next) > maxSubjectBytes {
			break
		}
		tail = next
	}
	if len(parts) > 2 && parts[0] == "" && tail != parts[1] && !strings.HasPrefix(tail, parts[1]+"/") &&
		approval.RiskRank("/"+parts[1], false) == approval.RankSystemPath {
		if rooted := "/" + parts[1] + "/.../" + tail; len(rooted) <= maxSubjectBytes {
			return rooted
		}
		for t := tail; strings.Contains(t, "/"); {
			t = t[strings.IndexByte(t, '/')+1:]
			if rooted := "/" + parts[1] + "/.../" + t; len(rooted) <= maxSubjectBytes {
				return rooted
			}
		}
	}
	if len(".../"+tail) <= maxSubjectBytes {
		return ".../" + tail
	}
	return tail
}

func changeFromEffect(effect sp.Effect) (approval.ChangeKind, string) {
	switch effect.Setting {
	case sp.SettingFileCreate:
		return approval.ChangeFile, "create"
	case sp.SettingFileOverwrite:
		return approval.ChangeFile, "overwrite"
	case sp.SettingFileAppend:
		return approval.ChangeFile, "append"
	case sp.SettingFileDelete:
		if effect.Detail == shell.ContainerStorageDeletion {
			return approval.ChangeContainer, "delete"
		}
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
	x, _, err := t.preflight(args)
	if x == nil {
		return Result{}, err
	}
	if err != nil {
		return Result{}, refusal(err)
	}
	if grantRequired(ctx) {
		x.RequireApproval()
	}
	assessment := x.Assessment()
	host := assessment.Host
	var silent [32]byte
	if reviewed := allowedChange(ctx); !grantRequired(ctx) && reviewed != silent && reviewed == x.Digest() &&
		!assessment.Blocked && assessment.Verdict.Decision == sp.DecisionAllow && t.authority.Policy().RunsAllowedChanges() {
		silent = reviewed
	}
	out, err := x.Run(ctx, func(ctx context.Context, digest [32]byte) (bool, error) {
		if silent != ([32]byte{}) && digest == silent {
			return true, nil
		}
		return t.authority.ConsumeGrant(ctx, t.scope(args, host, digest))
	})
	text, truncated := out.Text, out.Truncated
	if t.outputCap > 0 && len(text) > t.outputCap {
		text, truncated = clipHead(text, t.outputCap), true
	}
	return Result{Output: text, Truncated: truncated, Taint: out.Taint, Failed: out.Failed, FailDetail: out.FailDetail}, err
}
