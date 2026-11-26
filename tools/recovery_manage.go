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

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/recovery"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

// Recovery tool names.
const (
	RecoveryManageName = "recovery_manage"
	RecoveryFleetName  = "recovery_fleet"
)

// RecoveryToolsConfig configures recovery_manage and recovery_fleet.
type RecoveryToolsConfig struct {
	// Engine is the local executor/controller. Required.
	Engine *recovery.Engine
	// Authority, when set, receives a recovery.outcome audit event for
	// every mutation the tools run (the agent loop already audits the
	// approval itself).
	Authority authority.Authority
	// OutputBytes caps the model-facing output; 0 means 256 KiB.
	OutputBytes int
}

// NewRecoveryTools returns recovery_manage and recovery_fleet. Both are
// ordinary tools: the agent loop's dispatcher evaluates their Effects under
// the effective policy, asks the approval broker (with the Review card) and
// mints/consumes a grant before Run. Inside, the engine's own
// prepare -> apply -> verify -> recover rules still bind every mutation to
// an exact reviewed digest.
func NewRecoveryTools(cfg RecoveryToolsConfig) ([]Tool, error) {
	if cfg.Engine == nil {
		return nil, errors.New("recovery tools: engine is required")
	}
	if cfg.OutputBytes <= 0 {
		cfg.OutputBytes = 256 << 10
	}
	return []Tool{&RecoveryManageTool{cfg: cfg}, &RecoveryFleetTool{cfg: cfg}}, nil
}

// RecoveryManageTool exposes the local recovery executor to the model.
type RecoveryManageTool struct{ cfg RecoveryToolsConfig }

var (
	_ Tool     = (*RecoveryManageTool)(nil)
	_ Reviewer = (*RecoveryManageTool)(nil)
)

func (t *RecoveryManageTool) Name() string { return RecoveryManageName }
func (t *RecoveryManageTool) Description() string {
	return "Prepare, inspect, apply or recover exact bounded file changes on this host. Prefer this tool over shell writes when supported. prepare saves private backups and an immutable plan/digest. services lists operator-defined NGINX instances; prepare with service selects one and requires a supported standalone config replacement. Service plans MUST use apply_service/recover_service, which validate, reload and verify health; failure triggers one bounded rollback. snapshot_targets lists native Btrfs targets. snapshot_prepare plans a checkpoint; apply_snapshot creates it. snapshot_restore_prepare plans whole-tree restoration from a checkpoint ID/digest; review that new plan before apply_snapshot. recover_snapshot resumes an interrupted native operation. Native snapshots retain displaced trees, exclude nested mounts/subvolumes and do not recover service state. ssh_services lists dedicated managed SSH instances; prepare with ssh_service selects the fixed port-change workflow. Use apply_ssh to arm target-local timed rollback, confirm_ssh only through a newly authenticated connection, or recover_ssh to restore. Awaiting confirmation is not committed. All mutations need scoped approval. Roots, budgets and service health criteria are operator-configured. Remote hosts are reached only through recovery_fleet and their own executor; arbitrary shell actions have no recovery coverage. Never claim recovery until status is recovered."
}
func (t *RecoveryManageTool) Schema() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"action":{"type":"string","enum":["prepare","list","services","inspect","apply","recover","apply_service","recover_service","reconcile","snapshot_targets","snapshot_prepare","snapshot_restore_prepare","apply_snapshot","recover_snapshot","ssh_services","apply_ssh","recover_ssh","confirm_ssh"]},"id":{"type":"string"},"digest":{"type":"string"},"service":{"type":"string"},"ssh_service":{"type":"string"},"snapshot":{"type":"string"},"changes":{"type":"array","items":{"type":"object","properties":{"action":{"type":"string","enum":["replace","create","delete"]},"path":{"type":"string"},"content":{"type":"string"},"expected_sha256":{"type":"string"},"mode":{"type":"integer"}},"required":["action","path"],"additionalProperties":false}}},"required":["action"],"additionalProperties":false}`)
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

func decodeRecovery(raw json.RawMessage) (RecoveryArguments, error) {
	var a RecoveryArguments
	if len(raw) > 12<<20 {
		return a, fmt.Errorf("recovery request exceeds 12 MiB")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&a); err != nil {
		return a, err
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return a, fmt.Errorf("unexpected trailing recovery arguments")
	}
	if a.SSHService != "" && (a.Action != "prepare" || a.Service != "") {
		return a, fmt.Errorf("ssh_service selects exactly one adapter during preparation")
	}
	switch a.Action {
	case "prepare":
		if a.ID != "" || a.Digest != "" || a.Snapshot != "" {
			return a, fmt.Errorf("prepare cannot select an existing operation")
		}
	case "snapshot_prepare":
		if a.Snapshot == "" || a.ID != "" || a.Digest != "" || len(a.Changes) != 0 || a.Service != "" {
			return a, fmt.Errorf("snapshot_prepare takes only an operator-defined snapshot target")
		}
	case "list", "services", "snapshot_targets", "ssh_services":
		if a.ID != "" || a.Digest != "" || len(a.Changes) != 0 || a.Service != "" || a.Snapshot != "" {
			return a, fmt.Errorf("list takes no operation or changes")
		}
	case "inspect", "reconcile", "apply", "recover", "apply_service", "recover_service", "snapshot_restore_prepare", "apply_snapshot", "recover_snapshot", "apply_ssh", "recover_ssh", "confirm_ssh":
		if a.ID == "" || len(a.Changes) != 0 || a.Service != "" || a.Snapshot != "" {
			return a, fmt.Errorf("action requires id and cannot alter prepared changes")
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

func effect(setting, detail string) sp.Effect { return sp.Effect{Setting: setting, Detail: detail} }

// recoveryManageEffects is the v1 mapping of each action to policy settings.
func recoveryManageEffects(action string) []sp.Effect {
	switch action {
	case "list", "services", "snapshot_targets", "ssh_services", "inspect", "reconcile":
		return []sp.Effect{effect(sp.SettingReadCommands, "recovery journal inspection/reconciliation")}
	case "prepare", "snapshot_prepare", "snapshot_restore_prepare":
		return []sp.Effect{effect(sp.SettingFileCreate, "bounded private recovery backup and candidate preparation")}
	case "apply_service", "recover_service":
		return []sp.Effect{effect(sp.SettingFileCreate, "service configuration staging"), effect(sp.SettingFileOverwrite, "service configuration replacement or restoration"), effect(sp.SettingServiceChanges, "prepared service validation, reload and bounded rollback"), effect(sp.SettingNetworkAccess, "operator-defined loopback health verification")}
	case "apply_ssh", "recover_ssh", "confirm_ssh":
		return []sp.Effect{effect(sp.SettingFileCreate, "SSH configuration and durable watchdog staging"), effect(sp.SettingFileOverwrite, "SSH configuration application or restoration"), effect(sp.SettingServiceChanges, "SSH reload, revert-unless-confirmed deadline or explicit commit"), effect(sp.SettingNetworkAccess, "fixed SSH listener and new authenticated connection verification")}
	case "apply_snapshot", "recover_snapshot":
		return []sp.Effect{effect(sp.SettingFileCreate, "native subvolume checkpoint/restore clone"), effect(sp.SettingFileOverwrite, "whole reviewed subvolume namespace replacement"), effect(sp.SettingFileDelete, "current tree displaced into retained private recovery store")}
	default: // apply, recover
		return []sp.Effect{effect(sp.SettingFileCreate, "prepared recovery file creation"), effect(sp.SettingFileOverwrite, "prepared recovery file replacement"), effect(sp.SettingFileDelete, "prepared recovery file quarantine/removal")}
	}
}

// Effects classifies the call; invalid arguments fail closed.
func (t *RecoveryManageTool) Effects(raw json.RawMessage) ([]sp.Effect, error) {
	a, err := decodeRecovery(raw)
	if err != nil {
		return nil, err
	}
	return recoveryManageEffects(a.Action), nil
}

// Review builds the approval card. For actions on an existing operation it
// re-reads the journaled manifest and refuses a digest or kind mismatch, so
// the card shows exactly what the engine will execute.
func (t *RecoveryManageTool) Review(ctx context.Context, raw json.RawMessage) (approval.EffectCard, error) {
	a, err := decodeRecovery(raw)
	if err != nil {
		return approval.EffectCard{}, err
	}
	card := approval.EffectCard{Action: RecoveryManageName, Reversibility: approval.Recoverable, Tier: approval.Tier1}
	switch {
	case a.Action == "prepare":
		card.Summary = fmt.Sprintf("prepare a recovery plan for %d file change(s); backups and candidates are written to the private recovery store only", len(a.Changes))
		if a.Service != "" {
			card.Summary += "; NGINX service " + a.Service
		}
		if a.SSHService != "" {
			card.Summary += "; managed SSH " + a.SSHService
		}
		for _, ch := range a.Changes {
			card.Changes = append(card.Changes, approval.Change{Kind: approval.ChangeFile, Subject: ch.Path, Action: "plan " + ch.Action, After: fmt.Sprintf("%d bytes", len(ch.Content))})
		}
		return card, nil
	case !recoveryMutation(a.Action):
		card.Summary = "recovery " + a.Action
		return card, nil
	}
	op, err := t.cfg.Engine.Inspect(ctx, a.ID)
	if err != nil {
		return approval.EffectCard{}, err
	}
	if err := checkRecoveryKind(a, op); err != nil {
		return approval.EffectCard{}, err
	}
	return RecoveryCard(a.Action, op), nil
}

func checkRecoveryKind(a RecoveryArguments, op recovery.Operation) error {
	if a.Digest != op.Digest {
		return fmt.Errorf("reviewed operation digest does not match")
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

// RecoveryCard is the minimal honest Effect Card for an action on a
// journaled operation: every file entry with its before/after digests and
// sizes, plus the service, snapshot or SSH adapter it drives. The agent loop
// and the operator CLI show the same card. (S2-09 refines these cards.)
func RecoveryCard(action string, op recovery.Operation) approval.EffectCard {
	card := approval.EffectCard{Action: RecoveryManageName, Reversibility: approval.Recoverable, Tier: approval.Tier1}
	restore := strings.HasPrefix(action, "recover")
	card.Summary = fmt.Sprintf("%s operation %s (%s): %d file(s)", action, short(op.ID), op.Status, len(op.Plan.Entries))
	for _, en := range op.Plan.Entries {
		ch := approval.Change{Kind: approval.ChangeFile, Subject: en.Path, Action: map[string]string{"replace": "modify", "create": "create", "delete": "delete"}[en.Action], Before: fingerprintLine(en.Before), After: fingerprintLine(en.After)}
		if restore {
			ch.Action, ch.Before, ch.After = "restore", ch.After, ch.Before
		}
		card.Changes = append(card.Changes, ch)
	}
	if s := op.Plan.Service; s != nil {
		card.Changes = append(card.Changes, approval.Change{Kind: approval.ChangeService, Subject: "nginx:" + s.Config.Name, Action: "reload",
			After: fmt.Sprintf("validate, SIGHUP master %d, health %s status %d; one bounded rollback on failure", s.Master.PID, s.Config.HealthURL, s.Config.HealthStatus)})
	}
	if s := op.Plan.Snapshot; s != nil {
		card.Changes = append(card.Changes, approval.Change{Kind: approval.ChangeFile, Subject: s.Config.Path, Action: "btrfs " + s.Action,
			Before: fmt.Sprintf("%d entries / %d bytes", s.Before.Entries, s.Before.LogicalBytes), After: fmt.Sprintf("%d entries / %d bytes; displaced tree retained in %s", s.Desired.Entries, s.Desired.LogicalBytes, s.Config.Store)})
	}
	if s := op.Plan.SSH; s != nil {
		card.Changes = append(card.Changes, approval.Change{Kind: approval.ChangeService, Subject: "sshd:" + s.Config.Name, Action: "port change",
			Before: fmt.Sprintf("port %d", s.OldPort), After: fmt.Sprintf("port %d; target-local rollback unless a new connection confirms within %ds", s.NewPort, s.Config.ConfirmationSeconds)})
	}
	return card
}

func fingerprintLine(f recovery.Fingerprint) string {
	if !f.Exists {
		return "absent"
	}
	return fmt.Sprintf("%d bytes sha256:%s mode %04o", f.Bytes, short(f.SHA256), f.Mode)
}

func short(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

// Run executes an authorized call. The persisted status is returned even
// when execution failed: an error is never proof that nothing changed.
func (t *RecoveryManageTool) Run(ctx context.Context, raw json.RawMessage) (Result, error) {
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
		result, err = e.Reconcile(ctx, a.ID)
	}
	if op, ok := result.(recovery.Operation); ok {
		if recoveryMutation(a.Action) {
			auditRecovery(ctx, t.cfg.Authority, RecoveryManageName, a.Action, op.ID, op.Status, err)
		}
		if recoveryMutation(a.Action) || a.Action == "reconcile" {
			result = struct {
				ID      string `json:"id"`
				Status  string `json:"status"`
				Digest  string `json:"digest"`
				Target  string `json:"target"`
				Files   int    `json:"files"`
				Problem string `json:"problem,omitempty"`
			}{op.ID, op.Status, op.Digest, op.Target, len(op.Plan.Entries), op.Problem}
		} else {
			result = struct {
				ID     string            `json:"id"`
				Status string            `json:"status"`
				Digest string            `json:"digest"`
				Target string            `json:"target"`
				Plan   recovery.Manifest `json:"plan"`
				Checks []recovery.Check  `json:"checks,omitempty"`
			}{op.ID, op.Status, op.Digest, op.Target, op.Plan, op.Checks}
		}
	}
	return recoveryResult(result, t.cfg.OutputBytes, err)
}

func recoveryResult(result any, limit int, runErr error) (Result, error) {
	b, err := json.Marshal(result)
	if err != nil {
		return Result{}, errors.Join(runErr, err)
	}
	out := Result{Output: string(b)}
	if len(out.Output) > limit {
		out.Output, out.Truncated = out.Output[:limit], true
	}
	return out, runErr
}

// auditRecovery records the journaled outcome of a mutation. A missing
// Authority (tests, or a caller that audits elsewhere) records nothing.
func auditRecovery(ctx context.Context, auth authority.Authority, tool, action, id, status string, runErr error) {
	if auth == nil {
		return
	}
	reason := action
	if runErr != nil {
		reason += ": " + runErr.Error()
	}
	_ = auth.Audit(context.WithoutCancel(ctx), authority.AuditEvent{Time: time.Now(), Kind: authority.AuditRecoveryOutcome, ActionKind: tool, Target: id, Decision: status, Reason: reason})
}
