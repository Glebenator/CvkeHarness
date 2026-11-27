package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/internal/shell"
	"github.com/glebenator/cvkeharness/recovery"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

// Recovery tool names.
const (
	RecoveryManageName = "recovery_manage"
	RecoveryFleetName  = "recovery_fleet"
)

// RecoverySession is the execution target of the session the recovery
// tools serve, supplied by whoever builds the registry from trusted session
// state (never from model text).
type RecoverySession struct {
	// Host is the session's host label. It is shown as the target host on
	// every recovery card.
	Host string
	// Home is the session account's home directory, for the critical-path
	// rule. WorkDir is the interactive working directory; when it is empty
	// (the target side of a fleet session, or any caller without one) every
	// mutated path carries the unknown/critical effect.
	Home, WorkDir string
	// Local reports that the session's active target is this machine, the
	// one the recovery engine runs on. When false (a remote or ambiguous
	// target), recovery_manage refuses every mutating action in Precheck:
	// its journal binds a plan to this executor and cannot know which host
	// the operator meant. recovery_fleet is the tool for enrolled remote
	// hosts and is not gated on it.
	Local bool
}

// RecoveryToolsConfig configures recovery_manage and recovery_fleet.
type RecoveryToolsConfig struct {
	// Engine is the local executor/controller. Required.
	Engine *recovery.Engine
	// Session is the session's execution target.
	Session RecoverySession
	// Authority, when set, receives a recovery.outcome audit event for
	// every mutation the tools run (the agent loop already audits the
	// approval itself).
	Authority authority.Authority
	// OutputBytes caps the model-facing output; 0 means 256 KiB.
	OutputBytes int
	// RunBudget is the deadline the caller puts on one tool run (the agent
	// loop's tool timeout); 0 means DefaultRecoveryRunBudget. recovery_fleet
	// refuses, before approval, a rollout whose soaks and transport
	// timeouts cannot fit inside it.
	RunBudget time.Duration
}

// DefaultRecoveryRunBudget is RecoveryToolsConfig.RunBudget's default: the
// agent loop's default tool timeout.
const DefaultRecoveryRunBudget = 5 * time.Minute

// NewRecoveryTools returns recovery_manage and recovery_fleet. Both are
// ordinary tools: the agent loop's dispatcher runs Precheck, evaluates their
// Effects under the effective policy, asks the approval broker (with the
// Review card) and mints/consumes a grant before Run. Inside, the engine's
// own prepare -> apply -> verify -> recover rules still bind every mutation
// to an exact reviewed digest.
func NewRecoveryTools(cfg RecoveryToolsConfig) ([]Tool, error) {
	if cfg.Engine == nil {
		return nil, errors.New("recovery tools: engine is required")
	}
	if cfg.OutputBytes <= 0 {
		cfg.OutputBytes = 256 << 10
	}
	if cfg.RunBudget <= 0 {
		cfg.RunBudget = DefaultRecoveryRunBudget
	}
	return []Tool{&RecoveryManageTool{cfg: cfg}, &RecoveryFleetTool{cfg: cfg}}, nil
}

var errRecoveryUnconstructed = errors.New("recovery tool used without NewRecoveryTools; refusing to run without an engine")

// Refusal causes (wrapped with ErrNotApprovable by Precheck).
var (
	errRemoteTarget  = errors.New("recovery_manage only changes the machine it runs on")
	errRecoveryScope = errors.New("outside the operator-configured recovery scope")
)

// RecoveryManageTool exposes the local recovery executor to the model.
type RecoveryManageTool struct{ cfg RecoveryToolsConfig }

var (
	_ Tool       = (*RecoveryManageTool)(nil)
	_ Reviewer   = (*RecoveryManageTool)(nil)
	_ Prechecker = (*RecoveryManageTool)(nil)
)

func (*RecoveryManageTool) LocalReadOnly() bool { return false }

// ReadOnlyCall implements ReadOnlyCall: listing and inspecting the private
// recovery journal and the operator's adapter configuration happen in
// process and change nothing.
func (*RecoveryManageTool) ReadOnlyCall(raw json.RawMessage) bool {
	a, err := decodeRecovery(raw)
	if err != nil {
		return false
	}
	switch a.Action {
	case "list", "services", "snapshot_targets", "ssh_services", "inspect":
		return true
	}
	return false
}

func (t *RecoveryManageTool) Name() string { return RecoveryManageName }
func (t *RecoveryManageTool) Description() string {
	return "Prepare, inspect, apply or recover exact bounded file changes on this host (the machine the harness runs on). Prefer this tool over shell writes when supported. prepare saves private backups and an immutable plan with an exact id and digest; every later action needs both. " +
		"services lists operator-defined NGINX instances. prepare with service selects one: changes must be exactly one replacement of its main config. The adapter accepts production reverse-proxy and static-site configs (upstreams, proxy/FastCGI passes, TLS, logging, rate limits, maps, method limits, symlink policy, rewrites, nested and regex locations, includes inside the service prefix, also in map and types bodies) and refuses unknown directives, code execution, module loading, process control, stream/mail and any file or socket outside the operator's certificate, content, log and upstream-socket lists; those references are resolved through symlinks, must sit in directories only root or the executor can change, and are rechecked before validation and reload. Service plans MUST use apply_service/recover_service, which validate with nginx -t, reload and verify worker health; failure triggers one bounded rollback. " +
		"snapshot_targets lists native Btrfs targets. snapshot_prepare plans a checkpoint; apply_snapshot creates it. snapshot_restore_prepare plans whole-tree restoration from a checkpoint id/digest; review that new plan before apply_snapshot. recover_snapshot finishes an interrupted native operation. Native snapshots retain displaced trees, exclude nested mounts/subvolumes and do not recover service state. " +
		"ssh_services lists dedicated managed SSH instances; prepare with ssh_service selects the fixed port-change workflow. Use apply_ssh to arm target-local timed rollback, confirm_ssh only through a newly authenticated connection, or recover_ssh to restore. Awaiting confirmation is not committed. " +
		"All mutations need scoped approval; recovery cards show a short op-xxxxxxxx identifier to confirm. Roots, budgets, protected paths and service health criteria are operator-configured. This tool refuses to mutate while the session targets another host: remote hosts are reached only through recovery_fleet and their own executor. Arbitrary shell actions have no recovery coverage. Never claim recovery until status is recovered."
}
func (t *RecoveryManageTool) Schema() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"action":{"type":"string","enum":["prepare","list","services","inspect","apply","recover","apply_service","recover_service","reconcile","snapshot_targets","snapshot_prepare","snapshot_restore_prepare","apply_snapshot","recover_snapshot","ssh_services","apply_ssh","recover_ssh","confirm_ssh"]},"id":{"type":"string","pattern":"^[0-9a-f]{32}$"},"digest":{"type":"string","pattern":"^[0-9a-f]{64}$"},"service":{"type":"string"},"ssh_service":{"type":"string"},"snapshot":{"type":"string"},"changes":{"type":"array","items":{"type":"object","properties":{"action":{"type":"string","enum":["replace","create","delete"]},"path":{"type":"string"},"content":{"type":"string"},"expected_sha256":{"type":"string"},"mode":{"type":"integer"}},"required":["action","path"],"additionalProperties":false}}},"required":["action"],"additionalProperties":false}`)
}

// RecoveryArguments are recovery_manage's arguments. The operator CLI builds
// the same value to evaluate the same effects.
type RecoveryArguments struct {
	Action     string            `json:"action"`
	ID         string            `json:"id,omitempty"`
	Digest     string            `json:"digest,omitempty"`
	Changes    []recovery.Change `json:"changes,omitempty"`
	Service    string            `json:"service,omitempty"`
	Snapshot   string            `json:"snapshot,omitempty"`
	SSHService string            `json:"ssh_service,omitempty"`
}

// decodeRecoveryStrict decodes exactly one JSON object into v: duplicate keys (at
// any depth), unknown fields and trailing data are errors, so the value
// every check sees is the value the engine runs.
func decodeRecoveryStrict(raw json.RawMessage, limit int, v any) error {
	if len(raw) > limit {
		return fmt.Errorf("request exceeds %d bytes", limit)
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return errors.New("arguments must be a JSON object")
	}
	if err := recovery.NoDuplicateKeys(trimmed); err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(trimmed))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return errors.New("unexpected trailing arguments")
	}
	return nil
}

func hexString(s string, n int) bool {
	return len(s) == n && strings.Trim(s, "0123456789abcdef") == ""
}

// consumesOperation reports actions that act on one journaled operation
// and therefore need its exact id and digest.
func consumesOperation(action string) bool {
	switch action {
	case "apply", "recover", "apply_service", "recover_service", "reconcile", "snapshot_restore_prepare", "apply_snapshot", "recover_snapshot", "apply_ssh", "recover_ssh", "confirm_ssh":
		return true
	}
	return false
}

func decodeRecovery(raw json.RawMessage) (RecoveryArguments, error) {
	var a RecoveryArguments
	if err := decodeRecoveryStrict(raw, 12<<20, &a); err != nil {
		return a, fmt.Errorf("recovery arguments: %w", err)
	}
	if a.SSHService != "" && (a.Action != "prepare" || a.Service != "") {
		return a, fmt.Errorf("ssh_service selects exactly one adapter during preparation")
	}
	switch {
	case a.Action == "prepare":
		if a.ID != "" || a.Digest != "" || a.Snapshot != "" {
			return a, fmt.Errorf("prepare cannot select an existing operation")
		}
	case a.Action == "snapshot_prepare":
		if a.Snapshot == "" || a.ID != "" || a.Digest != "" || len(a.Changes) != 0 || a.Service != "" {
			return a, fmt.Errorf("snapshot_prepare takes only an operator-defined snapshot target")
		}
	case a.Action == "list" || a.Action == "services" || a.Action == "snapshot_targets" || a.Action == "ssh_services":
		if a.ID != "" || a.Digest != "" || len(a.Changes) != 0 || a.Service != "" || a.Snapshot != "" {
			return a, fmt.Errorf("list takes no operation or changes")
		}
	case a.Action == "inspect" || consumesOperation(a.Action):
		if len(a.Changes) != 0 || a.Service != "" || a.Snapshot != "" {
			return a, fmt.Errorf("action cannot alter prepared changes")
		}
		if !hexString(a.ID, 32) {
			return a, fmt.Errorf("%s requires the exact 32-hex-digit operation id", a.Action)
		}
		if a.Action == "inspect" && a.Digest != "" {
			return a, fmt.Errorf("inspect takes only an operation id")
		}
		if consumesOperation(a.Action) && !hexString(a.Digest, 64) {
			return a, fmt.Errorf("%s requires the exact 64-hex-digit operation digest", a.Action)
		}
	default:
		return a, fmt.Errorf("unknown recovery action")
	}
	return a, nil
}

// recoveryMutation reports actions that change a target (and therefore are
// audited and reviewed against the journal).
func recoveryMutation(action string) bool {
	switch action {
	case "apply", "recover", "apply_service", "recover_service", "apply_snapshot", "recover_snapshot", "apply_ssh", "recover_ssh", "confirm_ssh":
		return true
	}
	return false
}

// localOnly reports actions refused when the session targets another host:
// everything that writes the executor's journal, private store or targets.
func localOnly(action string) bool {
	switch action {
	case "prepare", "snapshot_prepare", "snapshot_restore_prepare", "reconcile":
		return true
	}
	return recoveryMutation(action)
}

func effect(setting, detail string) sp.Effect { return sp.Effect{Setting: setting, Detail: detail} }

// recoveryArgumentEffects classifies the actions whose effects do not
// depend on a journaled manifest.
func recoveryArgumentEffects(action string) []sp.Effect {
	switch action {
	case "list", "services", "snapshot_targets", "ssh_services", "inspect":
		return []sp.Effect{effect(sp.SettingReadCommands, "recovery journal inspection/reconciliation")}
	case "prepare", "snapshot_prepare", "snapshot_restore_prepare":
		return []sp.Effect{effect(sp.SettingReadCommands, "preview target changes and store plan and backups privately")}
	case "reconcile":
		return []sp.Effect{effect(sp.SettingFileOverwrite, "update the private recovery journal and clean up interrupted preparations")}
	}
	return nil
}

// fileEffect is the policy setting of one manifest entry: what apply does
// to it, or, for restoration, what undoing that does.
func fileEffect(en recovery.Entry, restore bool) sp.Effect {
	type kind struct{ setting, detail string }
	m := map[string]kind{
		"create":  {sp.SettingFileCreate, "prepared file creation"},
		"replace": {sp.SettingFileOverwrite, "prepared file replacement"},
		"delete":  {sp.SettingFileDelete, "prepared file quarantine/removal"},
	}
	if restore {
		m = map[string]kind{
			"create":  {sp.SettingFileDelete, "removal of the file this operation created"},
			"replace": {sp.SettingFileOverwrite, "restoration of the original file"},
			"delete":  {sp.SettingFileCreate, "restoration of the file this operation removed"},
		}
	}
	k, ok := m[en.Action]
	if !ok {
		// An unknown action in a verified manifest cannot occur; classify it
		// as the most destructive file effect.
		k = kind{sp.SettingFileDelete, "unrecognized manifest action"}
	}
	return sp.Effect{Setting: k.setting, Detail: k.detail, Target: en.Path}
}

// RecoveryOperationEffects classifies action on the journaled operation op
// from its verified manifest: one file effect per entry (create, overwrite
// or delete as the manifest does, inverted for restoration) plus the
// adapter's service, network or native snapshot effects. The operator CLI
// evaluates the same effects.
func RecoveryOperationEffects(action string, op recovery.Operation) []sp.Effect {
	return withPathEffects(manifestEffects(action, op), func(p string) bool { return shell.CriticalMutation(p, "") })
}

// recoveryOperationEffects is RecoveryOperationEffects for session: a path
// that is critical, outside its working directory, or mutated without one
// carries the unknown/critical effect.
func recoveryOperationEffects(action string, op recovery.Operation, session RecoverySession) []sp.Effect {
	return withPathEffects(manifestEffects(action, op), func(p string) bool {
		return shell.CriticalMutation(p, session.Home) || session.WorkDir == "" || !pathWithin(p, session.WorkDir)
	})
}

// RecoverySessionEffects is the effect set the operator CLI and the fleet
// dispatcher evaluate for action on op in session (the agent's tools
// evaluate the same through Effects).
func RecoverySessionEffects(action string, op recovery.Operation, session RecoverySession) []sp.Effect {
	return recoveryOperationEffects(action, op, session)
}

// withPathEffects adds one unknown-commands effect per distinct file target
// flagged reports.
func withPathEffects(out []sp.Effect, flagged func(string) bool) []sp.Effect {
	seen := make(map[string]bool)
	for _, e := range out {
		switch e.Setting {
		case sp.SettingFileCreate, sp.SettingFileOverwrite, sp.SettingFileDelete:
		default:
			continue
		}
		if e.Target == "" || seen[e.Target] {
			continue
		}
		seen[e.Target] = true
		if flagged(e.Target) {
			out = append(out, sp.Effect{Setting: sp.SettingUnknownCommands, Target: e.Target, Detail: "mutation targets a critical path, a path outside the working directory, or runs without one"})
		}
	}
	return out
}

func manifestEffects(action string, op recovery.Operation) []sp.Effect {
	restore := strings.HasPrefix(action, "recover")
	var out []sp.Effect
	if s := op.Plan.Snapshot; s != nil {
		if s.Action == "checkpoint" {
			return []sp.Effect{{Setting: sp.SettingFileCreate, Detail: "native read-only subvolume checkpoint", Target: s.Config.Path}}
		}
		return []sp.Effect{
			{Setting: sp.SettingFileCreate, Detail: "native subvolume restore clone", Target: s.Config.Path},
			{Setting: sp.SettingFileOverwrite, Detail: "whole reviewed subvolume namespace replacement", Target: s.Config.Path},
			{Setting: sp.SettingFileDelete, Detail: "current tree displaced into the retained private recovery store", Target: s.Config.Path},
		}
	}
	if action != "confirm_ssh" {
		for _, en := range op.Plan.Entries {
			out = append(out, fileEffect(en, restore))
		}
	}
	switch {
	case op.Plan.Service != nil:
		out = append(out, effect(sp.SettingServiceChanges, "prepared NGINX validation, reload and bounded rollback"), effect(sp.SettingNetworkAccess, "operator-defined loopback health verification"))
	case op.Plan.SSH != nil:
		out = append(out, effect(sp.SettingServiceChanges, "SSH reload, revert-unless-confirmed deadline or explicit commit"), effect(sp.SettingNetworkAccess, "fixed SSH listener and new authenticated connection verification"))
	}
	return out
}

// Precheck refuses, before any approval is sought, every call that no
// approval could let run: a mutating action while the session targets
// another host, and a preparation outside the operator's roots, budgets,
// protected paths or service scopes. Malformed arguments are argument
// errors.
func (t *RecoveryManageTool) Precheck(raw json.RawMessage) error {
	a, err := decodeRecovery(raw)
	if err != nil {
		return err
	}
	if t.cfg.Engine == nil {
		return errRecoveryUnconstructed
	}
	if localOnly(a.Action) && !t.cfg.Session.Local {
		host := t.cfg.Session.Host
		if host == "" {
			host = "unknown"
		}
		return &RefusalError{Tool: RecoveryManageName, Target: host, Cause: errRemoteTarget,
			Reason: fmt.Sprintf("%s changes the machine this harness runs on, but the session's active target is %s (remote or ambiguous); use recovery_fleet for an enrolled remote host", a.Action, host)}
	}
	switch a.Action {
	case "prepare":
		req := recovery.Request{Changes: a.Changes, Service: a.Service, SSHService: a.SSHService}
		if err := t.cfg.Engine.CheckRequest(req); err != nil {
			return &RefusalError{Tool: RecoveryManageName, Cause: errRecoveryScope, Reason: err.Error()}
		}
	case "snapshot_prepare":
		if !t.cfg.Engine.SnapshotConfigured(a.Snapshot) {
			return &RefusalError{Tool: RecoveryManageName, Target: a.Snapshot, Cause: errRecoveryScope, Reason: "snapshot target is not operator-configured"}
		}
	}
	return nil
}

// operation reads and verifies the journaled operation a call acts on,
// refusing a digest or adapter-kind mismatch.
func (t *RecoveryManageTool) operation(ctx context.Context, a RecoveryArguments) (recovery.Operation, error) {
	op, err := t.cfg.Engine.Inspect(ctx, a.ID)
	if err != nil {
		return op, err
	}
	if a.Action == "snapshot_restore_prepare" {
		if op.Digest != a.Digest {
			return op, fmt.Errorf("reviewed operation digest does not match")
		}
		return op, nil
	}
	return op, checkRecoveryKind(a, op)
}

// Effects classifies the call; invalid arguments fail closed. For an
// action on a journaled operation the effects come from its verified
// manifest (see RecoveryOperationEffects).
func (t *RecoveryManageTool) Effects(raw json.RawMessage) ([]sp.Effect, error) {
	a, err := decodeRecovery(raw)
	if err != nil {
		return nil, err
	}
	if effects := recoveryArgumentEffects(a.Action); effects != nil {
		return effects, nil
	}
	if t.cfg.Engine == nil {
		return nil, errRecoveryUnconstructed
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	op, err := t.operation(ctx, a)
	if err != nil {
		return nil, err
	}
	return recoveryOperationEffects(a.Action, op, t.cfg.Session), nil
}

// Review builds the approval card. For actions on an existing operation it
// re-reads the journaled manifest and refuses a digest or kind mismatch, so
// the card shows exactly what the engine will execute.
func (t *RecoveryManageTool) Review(ctx context.Context, raw json.RawMessage) (approval.EffectCard, error) {
	a, err := decodeRecovery(raw)
	if err != nil {
		return approval.EffectCard{}, err
	}
	if t.cfg.Engine == nil {
		return approval.EffectCard{}, errRecoveryUnconstructed
	}
	if err := t.Precheck(raw); err != nil {
		return approval.EffectCard{}, err
	}
	card := approval.EffectCard{Action: RecoveryManageName, Reversibility: approval.Recoverable, Effects: recoveryArgumentEffects(a.Action)}
	switch {
	case a.Action == "prepare":
		card.Summary = fmt.Sprintf("prepare a recovery plan for %d file change(s); backups and candidates are written to the private recovery store only", len(a.Changes))
		if a.Service != "" {
			card.Summary += "; NGINX service " + a.Service
		}
		if a.SSHService != "" {
			card.Summary += "; managed SSH " + a.SSHService
		}
		card.DryRun = true
		for _, ch := range a.Changes {
			card.Changes = append(card.Changes, recoveryCandidate("", ch))
		}
	case !recoveryMutation(a.Action):
		card.Summary = "recovery " + a.Action
		if a.Action == "snapshot_prepare" || a.Action == "snapshot_restore_prepare" {
			card.DryRun = true
			card.Summary += "; record plan in the private recovery store"
		}
		if consumesOperation(a.Action) {
			op, err := t.operation(ctx, a)
			if err != nil {
				return approval.EffectCard{}, err
			}
			card.Summary += " of operation " + OperationLabel(op.Digest)
		}
	default:
		op, err := t.operation(ctx, a)
		if err != nil {
			return approval.EffectCard{}, err
		}
		card = RecoveryCard(a.Action, op)
		card.Effects = recoveryOperationEffects(a.Action, op, t.cfg.Session)
	}
	card.Target.Host = t.cfg.Session.Host
	card.Tier = approval.MinimumTier(card)
	return card, nil
}

func checkRecoveryKind(a RecoveryArguments, op recovery.Operation) error {
	if a.Digest != op.Digest {
		return fmt.Errorf("reviewed operation digest does not match")
	}
	if a.Action == "reconcile" {
		return nil
	}
	if (op.Plan.Service != nil) != strings.HasSuffix(a.Action, "_service") {
		return fmt.Errorf("operation kind mismatch; service plans require apply_service/recover_service")
	}
	if (op.Plan.Snapshot != nil) != strings.HasSuffix(a.Action, "_snapshot") {
		return fmt.Errorf("snapshot plans require apply_snapshot/recover_snapshot authorization")
	}
	if (op.Plan.SSH != nil) != strings.HasSuffix(a.Action, "_ssh") {
		return fmt.Errorf("SSH plans require explicit guarded SSH action authorization")
	}
	return nil
}

// OperationLabel is the short, digest-bound identifier recovery cards carry
// ("op-" and the first 8 hex digits of the operation digest), so a Tier 2
// confirmation can always be typed, whatever the affected paths.
func OperationLabel(digest string) string { return "op-" + prefix(digest, 8) }

// BatchLabel is OperationLabel for a fleet batch.
func BatchLabel(digest string) string { return "batch-" + prefix(digest, 8) }

func prefix(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// RecoveryCard is the minimal honest Effect Card for an action on a
// journaled operation: a short digest-bound operation identifier (the Tier 2
// confirmation target), then every file entry with its before/after digests
// and sizes, plus the service, snapshot or SSH adapter it drives. The agent
// loop and the operator CLI show the same card. (S2-09 refines these cards.)
func RecoveryCard(action string, op recovery.Operation) approval.EffectCard {
	card := approval.EffectCard{Action: RecoveryManageName, Reversibility: approval.Recoverable, Tier: approval.Tier1}
	restore := strings.HasPrefix(action, "recover")
	label := OperationLabel(op.Digest)
	card.Summary = fmt.Sprintf("%s operation %s (%s): %d file(s)", action, label, op.Status, len(op.Plan.Entries))
	card.Operation = &approval.OperationBinding{Digest: op.Digest}
	card.Command = action + " " + op.ID + " " + op.Digest
	undoAction := "recover" + strings.TrimPrefix(action, "apply")
	card.Undo = "Use " + undoAction + " with this operation ID and digest to restore the captured state."
	if restore {
		card.Undo = "Restores the captured state. To reapply changes, prepare a fresh operation."
	}
	if action == "confirm_ssh" {
		card.Summary = "Commit the armed SSH change " + label + " and disarm its automatic rollback"
		card.Undo = "Run recover_ssh with this operation ID and digest."
	} else {
		for _, en := range op.Plan.Entries {
			card.Changes = append(card.Changes, recoveryFileChange("", en, restore))
		}
	}
	if s := op.Plan.Service; s != nil {
		card.Changes = append(card.Changes, approval.Change{Kind: approval.ChangeService, Subject: "nginx:" + s.Config.Name, Action: "reload",
			After: fmt.Sprintf("validate, SIGHUP master %d, health %s status %d; one bounded rollback on failure", s.Master.PID, s.Config.HealthURL, s.Config.HealthStatus)})
	}
	if s := op.Plan.Snapshot; s != nil {
		ch := approval.Change{Kind: approval.ChangeFile, Subject: s.Config.Path, Action: "btrfs " + s.Action,
			Before: fmt.Sprintf("%d entries / %d bytes", s.Before.Entries, s.Before.LogicalBytes),
			After:  fmt.Sprintf("%d entries / %d bytes; displaced tree retained in %s", s.Desired.Entries, s.Desired.LogicalBytes, s.Config.Store)}
		if s.Action == "checkpoint" {
			ch.Subject, ch.Before = s.Config.Store, "no checkpoint for this operation"
			ch.After = "read-only checkpoint of " + s.Config.Path
			card.Undo = "Remove the read-only checkpoint through operator-managed Btrfs maintenance."
		} else {
			card.Undo = "Prepare and authorize a separate restore from the displaced subvolume."
		}
		if action == "recover_snapshot" {
			card.Summary = "Resume and verify the interrupted Btrfs " + s.Action + " " + label
		}
		card.Changes = append(card.Changes, ch)
	}
	if s := op.Plan.SSH; s != nil && action == "confirm_ssh" {
		card.Changes = append(card.Changes, approval.Change{Kind: approval.ChangeService, Subject: "sshd:" + s.Config.Name, Action: "commit", Before: "armed", After: fmt.Sprintf("committed on port %d", s.NewPort)})
	} else if s != nil {
		change := approval.Change{Kind: approval.ChangeService, Subject: "sshd:" + s.Config.Name, Action: "port change", Before: fmt.Sprintf("port %d", s.OldPort), After: fmt.Sprintf("port %d; target-local rollback unless a new connection confirms within %ds", s.NewPort, s.Config.ConfirmationSeconds)}
		if restore {
			change.Before, change.After = fmt.Sprintf("port %d", s.NewPort), fmt.Sprintf("port %d", s.OldPort)
		}
		card.Changes = append(card.Changes, change)
	}
	card.Effects = RecoveryOperationEffects(action, op)
	card.Tier = approval.MinimumTier(card)
	return card
}

func recoveryFileChange(host string, entry recovery.Entry, restore bool) approval.Change {
	before, after := entry.Before, entry.After
	if restore {
		before, after = after, before
	}
	action := "modify"
	switch {
	case !before.Exists:
		action = "create"
	case !after.Exists:
		action = "delete"
	}
	return approval.Change{Kind: approval.ChangeFile, Subject: host + entry.Path, Action: action, Before: fingerprintLine(before), After: fingerprintLine(after)}
}

func recoveryCandidate(host string, ch recovery.Change) approval.Change {
	before, after := "captured at preparation", "absent"
	if ch.ExpectedSHA256 != "" {
		before = "expected sha256:" + ch.ExpectedSHA256
	}
	if ch.Action != "delete" {
		after = fmt.Sprintf("%d bytes sha256:%s", len(ch.Content), sha256Hex(ch.Content))
	}
	if ch.Action == "create" {
		before = "absent"
		mode := ch.Mode
		if mode == 0 {
			mode = 0o600
		}
		after += fmt.Sprintf(" mode %04o", mode)
	}
	return approval.Change{Kind: approval.ChangeFile, Subject: host + ch.Path, Action: "plan " + ch.Action, Before: before, After: after}
}

func fingerprintLine(f recovery.Fingerprint) string {
	if !f.Exists {
		return "absent"
	}
	return fmt.Sprintf("%d bytes sha256:%s mode %04o", f.Bytes, f.SHA256, f.Mode)
}

func short(s string) string { return prefix(s, 12) }

// operationSucceeded reports whether a mutating action reached its success
// status.
func operationSucceeded(action, status string) bool {
	switch action {
	case "apply_ssh":
		return status == recovery.AwaitingConfirmation || status == recovery.Committed
	case "prepare", "snapshot_prepare", "snapshot_restore_prepare":
		return status == recovery.Ready
	}
	if strings.HasPrefix(action, "recover") {
		return status == recovery.Recovered
	}
	return status == recovery.Committed
}

// Run executes an authorized call. The persisted status is returned even
// when execution failed: an error is never proof that nothing changed.
func (t *RecoveryManageTool) Run(ctx context.Context, raw json.RawMessage) (Result, error) {
	if err := t.Precheck(raw); err != nil {
		return Result{}, err
	}
	a, err := decodeRecovery(raw)
	if err != nil {
		return Result{}, err
	}
	e := t.cfg.Engine
	if strings.HasPrefix(a.Action, "recover") {
		if err = e.ReserveModelRepair(ctx, a.ID, a.Digest); err != nil {
			return Result{}, err
		}
	}
	var result any
	switch a.Action {
	case "ssh_services":
		result = e.SSHServices()
	case "apply_ssh":
		result, err = e.ApplySSH(ctx, a.ID, a.Digest)
	case "recover_ssh":
		result, err = e.RecoverSSH(ctx, a.ID, a.Digest)
	case "confirm_ssh":
		result, err = e.ConfirmSSH(ctx, a.ID, a.Digest)
	case "snapshot_targets":
		result = e.SnapshotTargets()
	case "snapshot_prepare":
		result, err = e.PrepareSnapshot(ctx, a.Snapshot)
	case "snapshot_restore_prepare":
		result, err = e.PrepareSnapshotRestore(ctx, a.ID, a.Digest)
	case "apply_snapshot":
		result, err = e.ApplySnapshot(ctx, a.ID, a.Digest)
	case "recover_snapshot":
		// The agent loop authorizes every call like apply (policy, approval,
		// audit), so the model's recover_snapshot may finish forward work.
		result, err = e.ResumeSnapshot(ctx, a.ID, a.Digest)
	case "prepare":
		result, err = e.Prepare(ctx, recovery.Request{Changes: a.Changes, Service: a.Service, SSHService: a.SSHService})
	case "services":
		result = e.Services()
	case "list":
		result, err = e.List(ctx)
	case "inspect":
		result, err = e.Inspect(ctx, a.ID)
	case "apply":
		result, err = e.Apply(ctx, a.ID, a.Digest)
	case "recover":
		result, err = e.Recover(ctx, a.ID, a.Digest)
	case "apply_service":
		result, err = e.ApplyService(ctx, a.ID, a.Digest)
	case "recover_service":
		result, err = e.RecoverService(ctx, a.ID, a.Digest)
	case "reconcile":
		var op recovery.Operation
		if op, err = e.Inspect(ctx, a.ID); err == nil && op.Digest != a.Digest {
			err = fmt.Errorf("reviewed operation digest does not match")
		}
		if err == nil {
			result, err = e.Reconcile(ctx, a.ID)
		}
	}
	taint := recoveryTaint(a.Action, result, err)
	failed, detail := err != nil, ""
	var auditErr error
	if op, ok := result.(recovery.Operation); ok {
		if recoveryMutation(a.Action) {
			auditErr = auditRecovery(ctx, t.cfg.Authority, RecoveryManageName, a.Action, op.ID, op.Status, err)
		}
		if op.ID != "" && (recoveryMutation(a.Action) || strings.Contains(a.Action, "prepare")) && !operationSucceeded(a.Action, op.Status) {
			failed, detail = true, "operation "+OperationLabel(op.Digest)+" is "+op.Status
		}
		if recoveryMutation(a.Action) || a.Action == "reconcile" {
			result = struct {
				ID      string `json:"id"`
				Label   string `json:"label"`
				Status  string `json:"status"`
				Digest  string `json:"digest"`
				Target  string `json:"target"`
				Files   int    `json:"files"`
				Problem string `json:"problem,omitempty"`
			}{op.ID, OperationLabel(op.Digest), op.Status, op.Digest, op.Target, len(op.Plan.Entries), op.Problem}
		} else {
			result = struct {
				ID     string            `json:"id"`
				Label  string            `json:"label"`
				Status string            `json:"status"`
				Digest string            `json:"digest"`
				Target string            `json:"target"`
				Plan   recovery.Manifest `json:"plan"`
				Checks []recovery.Check  `json:"checks,omitempty"`
			}{op.ID, OperationLabel(op.Digest), op.Status, op.Digest, op.Target, op.Plan, op.Checks}
		}
	}
	if failed && detail == "" {
		detail = a.Action + " failed: " + err.Error()
	}
	out, mErr := recoveryResult(result, t.cfg.OutputBytes, err)
	if failed {
		out.Failed, out.FailDetail = true, oneLineDetail(detail)
	}
	out.Taint = taint
	return withAuditWarning(ctx, out, auditErr), mErr
}

// recoveryTaintNGINXInclude labels output that carries NGINX include names
// or fragments.
const recoveryTaintNGINXInclude = RecoveryManageName + ":nginx_include"

// recoveryTaint is the taint label of what Run shows for action. Plans and
// journal records show managed file paths, digests and sizes, never file
// content, and are untainted, with one exception: an NGINX plan lists the
// files a glob include matched, names anyone who can write that directory
// chose. An error that quotes an included file (recovery.NGINXIncludeError,
// already sanitised and bounded) taints too. Mutations and reconcile show
// only the operation's status, never the plan.
func recoveryTaint(action string, result any, err error) string {
	var inc *recovery.NGINXIncludeError
	if errors.As(err, &inc) {
		return recoveryTaintNGINXInclude
	}
	switch r := result.(type) {
	case recovery.Operation:
		if !recoveryMutation(action) && action != "reconcile" && r.Plan.ListsGlobIncludes() {
			return recoveryTaintNGINXInclude
		}
	case []recovery.OperationRecord:
		for _, rec := range r {
			if rec.ListsGlobIncludes() {
				return recoveryTaintNGINXInclude
			}
		}
	}
	return ""
}

// recoveryResult renders result for the model: masked first, then cut to
// limit, so truncation never splits a secret the mask would have caught.
func recoveryResult(result any, limit int, runErr error) (Result, error) {
	b, err := json.Marshal(result)
	if err != nil {
		return Result{}, errors.Join(runErr, err)
	}
	out := Result{Output: secrets.Mask(string(b))}
	if len(out.Output) > limit {
		cut := limit
		for cut > 0 && !utf8.RuneStart(out.Output[cut]) {
			cut--
		}
		out.Output, out.Truncated = out.Output[:cut], true
	}
	return out, runErr
}

// oneLineDetail is a short, masked, single-line FailDetail.
func oneLineDetail(s string) string {
	s = strings.Join(strings.Fields(secrets.Mask(s)), " ")
	if len(s) > 200 {
		cut := 200
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut] + "..."
	}
	return s
}

// auditRecovery records the journaled outcome of a mutation. A missing
// Authority (tests, or a caller that audits elsewhere) records nothing.
// Decision is the last durable status; the execution error, if any, is
// carried separately in Reason.
func auditRecovery(ctx context.Context, auth authority.Authority, tool, action, id, status string, runErr error) error {
	if auth == nil {
		return nil
	}
	reason := action
	if runErr != nil {
		reason += ": " + runErr.Error()
	}
	return auth.Audit(context.WithoutCancel(ctx), authority.AuditEvent{Time: time.Now(), Kind: authority.AuditRecoveryOutcome, ActionKind: tool, Target: id, Decision: status, Reason: reason})
}
