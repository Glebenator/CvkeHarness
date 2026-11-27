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

// ShellActionKind is the Authority action kind of every shell grant.
const ShellActionKind = "shell"

// ShellConfig comes from the agent's resolved policy and operator settings.
// In particular, use Config.EffectiveSandboxMode for the invocation's context.
type ShellConfig struct {
	Mode          config.SandboxMode
	Sandbox       sandbox.Runner
	Home, WorkDir string
	Protected     *protected.Set
	ReadRoots     []string
	Env           proc.EnvOptions
	// Authority consumes the grant that authorizes each execution needing
	// approval. Required.
	Authority authority.Authority
	// Principal is the identity grants are bound to (GrantScope.Principal).
	// Empty means the current OS user name.
	Principal string
	// Host labels local approvals and their grant scopes. Empty uses localhost.
	Host string
	// OutputBytes, when positive, caps Result.Output below the policy's
	// own output limit.
	OutputBytes int
}

// ShellTool runs shell commands under the operator's policy.
//
// # Contract with the agent loop
//
// For one model tool call with argument bytes args (pass the same bytes to
// every step; GrantScope.Payload is those exact bytes):
//
//  1. Preflight(args) (or Precheck/Effects/Review, which call it). An error
//     wrapping ErrNotApprovable (a *RefusalError) is a final refusal:
//     report it to the model and never show an approval card. Any other
//     error is an argument error, reported the same way.
//  2. If ShellReview.NeedsApproval is false and the caller's own decision
//     is allow, call Run(ctx, args): it is a confined read the policy
//     allows outright (Card.Tier is Tier 0). When the caller's decision is
//     ask anyway (a taint lock escalated it), approve and mint as in steps
//     3-4 and call Run(WithGrantRequired(ctx), args): Run then consumes a
//     grant for its fresh scope whatever its own preflight says.
//  3. Otherwise show ShellReview.Card with GrantDigest set to
//     Authority.ScopeDigest(ctx, ShellReview.Scope) and ask the broker. The
//     card's Tier is at least Tier 1 whenever approval is needed.
//  4. Only after the broker approves, Authority.MintGrant(ctx,
//     ShellReview.Scope, ttl), then call Run(ctx, args).
//  5. Run preflights args again, rebuilds the scope from that fresh
//     preflight and consumes the matching grant exactly once
//     (Authority.ConsumeGrant); only a consumed grant lets it execute. If
//     anything the digest binds changed between review and run (the
//     filesystem a path resolves through, the sandbox mode, the policy, the
//     working directory or the bytes of args), the scope differs, nothing
//     is consumed and Run returns shell.ErrApprovalRequired: start again at
//     step 1 with a fresh review. A grant is single-use: a second Run, or a
//     concurrent one, finds it spent and gets shell.ErrApprovalRequired.
//
// Nothing the model controls can supply or alter an approval: Run accepts
// only a grant the Authority minted for the scope it derives itself.
//
// The effective policy is read from Authority.Policy() at every step, so a
// reload changes decisions, limits and path protections immediately (and,
// through the digest, invalidates grants minted under the old policy).
type ShellTool struct {
	engine    shell.Engine
	authority authority.Authority
	principal string
	host      string
	outputCap int
}

var _ Tool = (*ShellTool)(nil)
var _ Reviewer = (*ShellTool)(nil)
var _ Prechecker = (*ShellTool)(nil)

// NewShellTool builds the shell tool. It refuses a configuration without an
// Authority or whose protected set has no home directory (the set would
// silently lack ~/.ssh, ~/.aws and the harness state).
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
	// The classifier compares paths with these roots lexically.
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
	return &ShellTool{
		engine: shell.Engine{
			Options: shell.Options{Dir: cfg.WorkDir, Home: cfg.Home, Protected: set},
			Sandbox: cfg.Sandbox, AllowUnconfined: cfg.Mode == config.SandboxPreferred,
			ReadRoots: slices.Clone(cfg.ReadRoots), Env: cfg.Env,
		},
		authority: cfg.Authority,
		principal: cfg.Principal,
		host:      cfg.Host,
		outputCap: cfg.OutputBytes,
	}, nil
}

func (*ShellTool) LocalReadOnly() bool { return false }

func (*ShellTool) Name() string { return ShellActionKind }

type grantRequiredKey struct{}

// WithGrantRequired marks ctx so that ShellTool.Run consumes an Authority
// grant for the scope of its fresh preflight even when that preflight says
// no approval is needed. The agent loop sets it whenever its final decision
// for the call was ask. The marker can only make Run stricter: without it
// Run still consumes a grant whenever its own preflight needs approval.
//
// The typed read tools (log_inspect, service_inspect) also read it: a
// diagnostic command that would run unconfined runs only when the call was
// approved (see ReadConfig.Mode).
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

// grantRequired reports whether ctx carries WithGrantRequired.
func grantRequired(ctx context.Context) bool {
	v, _ := ctx.Value(grantRequiredKey{}).(bool)
	return v
}

// preflight runs the engine under the Authority's current policy.
func (t *ShellTool) preflight(command string) (*shell.Execution, error) {
	engine := t.engine
	engine.Policy = t.authority.Policy()
	return engine.Preflight(command)
}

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

// ShellReview binds the effects and card the agent reviews to the grant
// scope Run will consume.
type ShellReview struct {
	Assessment shell.Assessment
	Card       approval.EffectCard
	// ExecutionDigest binds command bytes, expanded argv, execution mode,
	// policy and resolved host paths; Scope.EffectDigest is its hex form.
	ExecutionDigest [32]byte
	NeedsApproval   bool
	// Scope is the Authority grant scope an approval must be minted for.
	// It is meaningful whenever Preflight returned no error: an approval is
	// needed when NeedsApproval is set, or when the caller marks Run with
	// WithGrantRequired.
	Scope authority.GrantScope
	// Interpreter is the shell that interprets the approved bytes, or ""
	// when the command is executed directly (no shell) or through sudo.
	Interpreter string
	// Taint is the taint label the command's output will carry once it
	// runs as prepared ("" for none).
	Taint string
}

// Preflight classifies args against the host and builds the card and grant
// scope. It never runs anything. See ShellTool for the full contract.
func (t *ShellTool) Preflight(args json.RawMessage) (ShellReview, error) {
	command, err := shellCommand(args)
	if err != nil {
		return ShellReview{}, err
	}
	x, err := t.preflight(command)
	a := x.Assessment()
	review := ShellReview{
		Assessment: a, ExecutionDigest: x.Digest(), NeedsApproval: x.NeedsApproval(),
		Interpreter: x.Interpreter(),
		Scope:       t.scope(args, a.Host, x.Digest()),
		Taint:       x.OutputTaint(),
	}
	review.Card = t.card(command, review, x.Confined(), x.ResolvedPaths(), err)
	return review, refusal(err)
}

// GrantScope returns the Authority scope an approval of args must be minted
// for: the agent loop shows Authority.ScopeDigest(scope) on the card and
// calls Authority.MintGrant(scope) once the operator approves.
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

// refusal turns a preflight failure into the final, never-approvable
// refusal the agent loop must not put on an approval card: policy denial
// or hard stop, unavailable required sandbox, command missing from the
// trusted PATH, refused privilege launcher, unavailable shell dialect.
func refusal(err error) error {
	if err == nil {
		return nil
	}
	return &RefusalError{Tool: ShellActionKind, Reason: secrets.Mask(err.Error()), Cause: err}
}

// Precheck implements Prechecker: a non-nil error wrapping ErrNotApprovable
// is a refusal no approval can lift.
func (t *ShellTool) Precheck(args json.RawMessage) error {
	_, err := t.Preflight(args)
	return err
}

// Effects returns the classified effects. A refusal is returned as a
// *RefusalError (see Precheck) together with the effects that caused it.
func (t *ShellTool) Effects(args json.RawMessage) ([]sp.Effect, error) {
	review, err := t.Preflight(args)
	return review.Assessment.Effects, err
}

func (t *ShellTool) Review(_ context.Context, args json.RawMessage) (approval.EffectCard, error) {
	review, err := t.Preflight(args)
	return review.Card, err
}

func (t *ShellTool) card(command string, review ShellReview, confined bool, resolved map[string]string, err error) approval.EffectCard {
	a := review.Assessment
	card := approval.EffectCard{
		Action: t.Name(), Command: secrets.Mask(command), Effects: a.Effects,
		Target: approval.Target{Host: secrets.Mask(t.targetHost(a.Host))}, Confined: confined,
	}
	via := ""
	if review.Interpreter != "" {
		via = " via " + review.Interpreter
	}
	switch {
	case err != nil:
		card.Summary = "Shell execution refused"
	case confined && review.NeedsApproval:
		card.Summary = "Confined shell read (policy requires approval)"
	case confined:
		card.Summary = "Confined shell read"
	case a.Host != "localhost":
		card.Summary = "UNCONFINED shell execution on " + card.Target.Host + via
	default:
		card.Summary = "UNCONFINED shell execution" + via
	}
	readOnly := len(a.Effects) != 0
	for _, effect := range a.Effects {
		kind, action := changeFromEffect(effect)
		if effect.Setting != sp.SettingReadCommands && effect.Setting != sp.SettingRemoteRead {
			readOnly = false
		}
		if action != "" {
			change := approval.Change{Kind: kind, Subject: t.subject(effect, kind, a.Host, card.Target.Host), Action: action}
			if real, ok := resolved[effect.Target]; ok && kind == approval.ChangeFile && a.Host == "localhost" {
				// A symlink: the card names what is really changed, and
				// the spelling the command uses.
				change.Via, change.Subject = change.Subject, shortPath(real, t.engine.Options.Dir)
			}
			card.Changes = append(card.Changes, change)
		}
	}
	if readOnly {
		card.Reversibility = approval.Reversible
	}
	// The card spells each local path once, the way its Change does
	// (./x, or the real path behind a symlink), so Changes and Effects
	// name one target and the re-type rule ranks the real location.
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
		// An execution that needs approval must never be auto-approved by
		// a broker, whatever its confinement evidence says.
		card.Tier = approval.Tier1
	}
	return card
}

// maxSubjectBytes matches the broker's limit on a Tier 2 re-type target.
const maxSubjectBytes = 64

// subject names what a change affects in a form the operator can re-type:
// a working-directory-relative path ("./name") or a shortened absolute path
// for files, the working directory for repository-wide changes without a
// path, the classified unit/package/container name otherwise, and the host
// only when nothing better exists.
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

// shortPath spells an absolute local path within maxSubjectBytes when it
// can: relative to dir ("./x"), as is, for a path under a system root as
// that root, "/.../" and its final components ("/etc/.../conf.d/x", so the
// Tier 2 re-type rule still sees the root), as ".../" plus its final
// components, or just its base name.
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
		// Drop leading components of tail until the rooted form fits.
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

// Run executes args. An execution that needs approval (or any execution,
// under WithGrantRequired) runs only after it consumes, exactly once, the
// Authority grant for the scope rebuilt from a fresh preflight of args
// (see ShellTool). A refusal is a *RefusalError; a
// missing, mismatched or spent grant is shell.ErrApprovalRequired; a sudo
// that wanted a password is proc.ErrSudoPassword.
func (t *ShellTool) Run(ctx context.Context, args json.RawMessage) (Result, error) {
	command, err := shellCommand(args)
	if err != nil {
		return Result{}, err
	}
	x, err := t.preflight(command)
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
