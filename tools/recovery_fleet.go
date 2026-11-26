package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/recovery"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

// RecoveryFleetTool is the controller for operator-enrolled remote
// executors. It never applies a change locally.
type RecoveryFleetTool struct{ cfg RecoveryToolsConfig }

var (
	_ Tool     = (*RecoveryFleetTool)(nil)
	_ Reviewer = (*RecoveryFleetTool)(nil)
)

func (t *RecoveryFleetTool) Name() string { return RecoveryFleetName }
func (t *RecoveryFleetTool) Description() string {
	return "Controller for operator-enrolled remote CvkeHarness executors. hosts lists pinned SSH targets. prepare takes exact host/id/digest references already prepared on each target, inspects their immutable file or NGINX manifests, and enforces aggregate host/file/byte/service limits. Review the returned batch and exact digest before apply. Hosts run serially; any uncertain or failed outcome stops rollout. Never retry apply on a dispatched batch. reconcile only inspects remote journals and never resumes. recover restores dispatched operations in reverse order with a durable per-target repair-attempt ceiling; conflicting writers are preserved. inspect/list show saved evidence without contacting targets. No model/provider is needed for the same recovery fleet CLI. This tool explicitly names enrolled remote hosts and never applies their changes locally. SSH listener changes and snapshots are currently outside batch coverage."
}
func (t *RecoveryFleetTool) Schema() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"action":{"type":"string","enum":["hosts","list","prepare","inspect","apply","recover","reconcile"]},"id":{"type":"string"},"digest":{"type":"string"},"operations":{"type":"array","minItems":1,"maxItems":32,"items":{"type":"object","properties":{"host":{"type":"string"},"id":{"type":"string"},"digest":{"type":"string"}},"required":["host","id","digest"],"additionalProperties":false}}},"required":["action"],"additionalProperties":false}`)
}

// FleetArguments are recovery_fleet's arguments.
type FleetArguments struct {
	Action     string                    `json:"action"`
	ID         string                    `json:"id,omitempty"`
	Digest     string                    `json:"digest,omitempty"`
	Operations []recovery.FleetReference `json:"operations,omitempty"`
}

func decodeFleet(raw json.RawMessage) (FleetArguments, error) {
	var a FleetArguments
	if len(raw) > 64<<10 {
		return a, fmt.Errorf("fleet request exceeds 64 KiB")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&a); err != nil {
		return a, err
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return a, fmt.Errorf("unexpected trailing fleet arguments")
	}
	switch a.Action {
	case "hosts", "list":
		if a.ID != "" || a.Digest != "" || len(a.Operations) != 0 {
			return a, fmt.Errorf("discovery takes no operation arguments")
		}
	case "prepare":
		if a.ID != "" || a.Digest != "" || len(a.Operations) < 1 || len(a.Operations) > 32 {
			return a, fmt.Errorf("prepare takes only bounded exact target references")
		}
	case "inspect", "reconcile":
		if a.ID == "" || a.Digest != "" || len(a.Operations) != 0 {
			return a, fmt.Errorf("inspection requires only a batch ID")
		}
	case "apply", "recover":
		if a.ID == "" || a.Digest == "" || len(a.Operations) != 0 {
			return a, fmt.Errorf("dispatch requires only exact batch ID and digest")
		}
	default:
		return a, fmt.Errorf("unknown fleet action")
	}
	return a, nil
}

// recoveryFleetEffects is the v1 mapping, kept as-is for this transplant:
// it still lists data.credential_access for the operator-pinned SSH
// identity, which S2-06 replaces with remote.read / remote.mutations.
func recoveryFleetEffects(action string) []sp.Effect {
	switch action {
	case "hosts", "list", "inspect":
		return []sp.Effect{effect(sp.SettingReadCommands, "saved fleet manifest and operator transport inspection")}
	case "prepare", "reconcile":
		return []sp.Effect{effect(sp.SettingReadCommands, "exact remote operation inspection"), effect(sp.SettingNetworkAccess, "operator-pinned SSH executor connections"), effect(sp.SettingCredentialAccess, "operator-configured SSH identity authentication"), effect(sp.SettingFileCreate, "durable bounded batch evidence")}
	default: // apply, recover
		return []sp.Effect{effect(sp.SettingRemoteMutation, "exact enrolled remote executor mutation"), effect(sp.SettingFileCreate, "remote recovery staging"), effect(sp.SettingFileOverwrite, "prepared remote file replacement/restoration"), effect(sp.SettingFileDelete, "prepared remote quarantine/removal"), effect(sp.SettingServiceChanges, "prepared remote service transaction/rollback"), effect(sp.SettingNetworkAccess, "operator-pinned SSH dispatch and health checks"), effect(sp.SettingCredentialAccess, "operator-configured SSH identity authentication")}
	}
}

// Effects classifies the call; invalid arguments fail closed.
func (t *RecoveryFleetTool) Effects(raw json.RawMessage) ([]sp.Effect, error) {
	a, err := decodeFleet(raw)
	if err != nil {
		return nil, err
	}
	return recoveryFleetEffects(a.Action), nil
}

// Review builds the approval card from the saved batch for apply/recover,
// refusing a digest mismatch.
func (t *RecoveryFleetTool) Review(ctx context.Context, raw json.RawMessage) (approval.EffectCard, error) {
	a, err := decodeFleet(raw)
	if err != nil {
		return approval.EffectCard{}, err
	}
	if a.Action != "apply" && a.Action != "recover" {
		card := approval.EffectCard{Action: RecoveryFleetName, Summary: "recovery fleet " + a.Action, Reversibility: approval.Recoverable, Tier: approval.Tier1}
		for _, ref := range a.Operations {
			card.Changes = append(card.Changes, approval.Change{Kind: approval.ChangeRemote, Subject: ref.Host, Action: "inspect", After: "operation " + short(ref.ID)})
		}
		return card, nil
	}
	b, err := t.cfg.Engine.InspectBatch(ctx, a.ID)
	if err != nil {
		return approval.EffectCard{}, err
	}
	if a.Digest != b.Digest {
		return approval.EffectCard{}, fmt.Errorf("reviewed batch digest does not match")
	}
	return FleetCard(a.Action, b), nil
}

// FleetCard is the minimal honest card for dispatching a saved batch.
func FleetCard(action string, b recovery.FleetBatch) approval.EffectCard {
	card := approval.EffectCard{
		Action: RecoveryFleetName, Reversibility: approval.Recoverable, Tier: approval.Tier1,
		Summary: fmt.Sprintf("%s batch %s (%s): %d host(s), %d file(s), %d bytes, %d service(s); serial dispatch, at most %d repair attempts per target",
			action, short(b.ID), b.Status, b.Plan.Impact.Hosts, b.Plan.Impact.Files, b.Plan.Impact.Bytes, b.Plan.Impact.Services, b.Plan.Limits.MaxRepairAttempts),
	}
	for i, en := range b.Plan.Entries {
		host := en.Host.Config
		card.Changes = append(card.Changes, approval.Change{Kind: approval.ChangeRemote, Subject: host.Name, Action: action,
			Before: b.Outcomes[i].State, After: fmt.Sprintf("%s:%d executor %s operation %s", host.Address, host.Port, short(en.Operation.Target), short(en.Operation.ID))})
		for _, file := range en.Operation.Plan.Entries {
			card.Changes = append(card.Changes, approval.Change{Kind: approval.ChangeFile, Subject: host.Name + ":" + file.Path, Action: file.Action, Before: fingerprintLine(file.Before), After: fingerprintLine(file.After)})
		}
		if s := en.Operation.Plan.Service; s != nil {
			card.Changes = append(card.Changes, approval.Change{Kind: approval.ChangeService, Subject: host.Name + ":nginx:" + s.Config.Name, Action: "reload", After: "target-local validation, health check and bounded rollback"})
		}
	}
	return card
}

// Run executes an authorized call.
func (t *RecoveryFleetTool) Run(ctx context.Context, raw json.RawMessage) (Result, error) {
	a, err := decodeFleet(raw)
	if err != nil {
		return Result{}, err
	}
	e := t.cfg.Engine
	var result any
	switch a.Action {
	case "hosts":
		result = e.FleetHosts()
	case "list":
		result, err = e.ListBatches(ctx)
	case "prepare":
		result, err = e.PrepareBatch(ctx, a.Operations)
	case "inspect":
		result, err = e.InspectBatch(ctx, a.ID)
	case "apply":
		result, err = e.ApplyBatch(ctx, a.ID, a.Digest)
	case "recover":
		result, err = e.RecoverBatch(ctx, a.ID, a.Digest)
	case "reconcile":
		result, err = e.ReconcileBatch(ctx, a.ID)
	}
	if b, ok := result.(recovery.FleetBatch); ok && (a.Action == "apply" || a.Action == "recover") {
		auditRecovery(ctx, t.cfg.Authority, RecoveryFleetName, a.Action, b.ID, b.Status, err)
	}
	return recoveryResult(result, t.cfg.OutputBytes, err)
}
