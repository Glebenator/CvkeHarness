package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/recovery"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

// RecoveryFleetTool is the controller for operator-enrolled remote
// executors. It never applies a change locally.
type RecoveryFleetTool struct{ cfg RecoveryToolsConfig }

var (
	_ Tool       = (*RecoveryFleetTool)(nil)
	_ Reviewer   = (*RecoveryFleetTool)(nil)
	_ Prechecker = (*RecoveryFleetTool)(nil)
)

func (t *RecoveryFleetTool) Name() string { return RecoveryFleetName }
func (t *RecoveryFleetTool) Description() string {
	return "Controller for operator-enrolled remote CvkeHarness executors. hosts lists pinned SSH targets. prepare takes exact host/id/digest references already prepared on each target, inspects their immutable file or NGINX manifests, and enforces aggregate host/file/byte/service limits. Review the returned batch and exact digest before apply. Hosts run serially; any uncertain or failed outcome stops rollout. Never retry apply on a dispatched batch. reconcile (exact batch id and digest) only inspects remote journals and never resumes. recover restores dispatched operations in reverse order with a durable per-target repair-attempt ceiling; conflicting writers are preserved. inspect/list show saved evidence without contacting targets. No model/provider is needed for the same recovery fleet CLI. This tool explicitly names enrolled remote hosts and never applies their changes locally. Each target runs only its own executor through a forced fleet-dispatch command that accepts a fixed request grammar; the target re-checks every rule. The operator-configured SSH identity file is used by path for authentication and is never read into output. SSH listener changes and snapshots are currently outside batch coverage."
}
func (t *RecoveryFleetTool) Schema() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"action":{"type":"string","enum":["hosts","list","prepare","inspect","apply","recover","reconcile"]},"id":{"type":"string","pattern":"^[0-9a-f]{32}$"},"digest":{"type":"string","pattern":"^[0-9a-f]{64}$"},"operations":{"type":"array","minItems":1,"maxItems":32,"items":{"type":"object","properties":{"host":{"type":"string"},"id":{"type":"string"},"digest":{"type":"string"}},"required":["host","id","digest"],"additionalProperties":false}}},"required":["action"],"additionalProperties":false}`)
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
	if err := decodeRecoveryStrict(raw, 64<<10, &a); err != nil {
		return a, fmt.Errorf("fleet arguments: %w", err)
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
		for _, ref := range a.Operations {
			if ref.Host == "" || !hexString(ref.ID, 32) || !hexString(ref.Digest, 64) {
				return a, fmt.Errorf("each reference needs a host and the exact operation id and digest")
			}
		}
	case "inspect":
		if !hexString(a.ID, 32) || a.Digest != "" || len(a.Operations) != 0 {
			return a, fmt.Errorf("inspection requires only the exact batch id")
		}
	case "apply", "recover", "reconcile":
		if !hexString(a.ID, 32) || !hexString(a.Digest, 64) || len(a.Operations) != 0 {
			return a, fmt.Errorf("%s requires only the exact batch id and digest", a.Action)
		}
	default:
		return a, fmt.Errorf("unknown fleet action")
	}
	return a, nil
}

// Precheck refuses malformed arguments before any approval is sought.
func (t *RecoveryFleetTool) Precheck(raw json.RawMessage) error {
	if _, err := decodeFleet(raw); err != nil {
		return err
	}
	if t.cfg.Engine == nil {
		return errRecoveryUnconstructed
	}
	return nil
}

// recoveryFleetEffects classifies a call. Local reads of saved evidence are
// commands.read. Every call that opens an SSH session declares one remote
// effect per host it contacts, with the host as target: remote.read when
// it only reads target journals, remote.mutations when it changes target
// state. remote.* covers the SSH connection itself (no network.outbound),
// and the operator-configured SSH identity is used by path, never read
// into output, so no credential-access effect applies. Local batch
// evidence is filesystem.create.
func recoveryFleetEffects(action string, hosts []string) []sp.Effect {
	var out []sp.Effect
	remote := func(setting, detail string) {
		for _, h := range hosts {
			out = append(out, sp.Effect{Setting: setting, Detail: detail, Target: h})
		}
	}
	switch action {
	case "hosts", "list", "inspect":
		return []sp.Effect{effect(sp.SettingReadCommands, "saved fleet manifest and operator transport inspection")}
	case "prepare":
		remote(sp.SettingRemoteRead, "exact remote operation inspection over the pinned SSH transport")
		out = append(out, effect(sp.SettingFileCreate, "durable bounded batch evidence"))
	case "reconcile":
		remote(sp.SettingRemoteRead, "remote journal inspection over the pinned SSH transport; never resumes a rollout")
	case "apply":
		remote(sp.SettingRemoteMutation, "serial dispatch of the reviewed operation through the target's own executor")
	case "recover":
		remote(sp.SettingRemoteMutation, "reverse-order restoration through the target's own executor")
	}
	return out
}

// Effects classifies the call; invalid arguments fail closed. For an
// action on a saved batch the hosts come from its verified manifest.
func (t *RecoveryFleetTool) Effects(raw json.RawMessage) ([]sp.Effect, error) {
	a, err := decodeFleet(raw)
	if err != nil {
		return nil, err
	}
	var hosts []string
	switch a.Action {
	case "prepare":
		for _, ref := range a.Operations {
			hosts = append(hosts, ref.Host)
		}
	case "apply", "recover", "reconcile":
		if t.cfg.Engine == nil {
			return nil, errRecoveryUnconstructed
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		b, err := t.batch(ctx, a)
		if err != nil {
			return nil, err
		}
		hosts = batchHosts(b)
	}
	return recoveryFleetEffects(a.Action, hosts), nil
}

// batch reads the saved batch a call acts on, refusing a digest mismatch.
func (t *RecoveryFleetTool) batch(ctx context.Context, a FleetArguments) (recovery.FleetBatch, error) {
	b, err := t.cfg.Engine.InspectBatch(ctx, a.ID)
	if err == nil && a.Digest != b.Digest {
		err = fmt.Errorf("reviewed batch digest does not match")
	}
	return b, err
}

// Review builds the approval card from the saved batch for apply/recover,
// refusing a digest mismatch.
func (t *RecoveryFleetTool) Review(ctx context.Context, raw json.RawMessage) (approval.EffectCard, error) {
	a, err := decodeFleet(raw)
	if err != nil {
		return approval.EffectCard{}, err
	}
	if t.cfg.Engine == nil {
		return approval.EffectCard{}, errRecoveryUnconstructed
	}
	if a.Action != "apply" && a.Action != "recover" {
		card := approval.EffectCard{Action: RecoveryFleetName, Summary: "recovery fleet " + a.Action, Reversibility: approval.Recoverable, Tier: approval.Tier1}
		for _, ref := range a.Operations {
			card.Changes = append(card.Changes, approval.Change{Kind: approval.ChangeRemote, Subject: ref.Host, Action: "inspect", After: "operation " + short(ref.ID)})
		}
		card.Target.Host = t.cfg.Session.Host
		return card, nil
	}
	b, err := t.batch(ctx, a)
	if err != nil {
		return approval.EffectCard{}, err
	}
	card := FleetCard(a.Action, b)
	card.Target.Host = t.cfg.Session.Host
	return card, nil
}

// FleetCard is the minimal honest card for dispatching a saved batch: a
// short digest-bound batch identifier (the Tier 2 confirmation target), then
// each host and the files and services its operation changes.
func FleetCard(action string, b recovery.FleetBatch) approval.EffectCard {
	label := BatchLabel(b.Digest)
	card := approval.EffectCard{
		Action: RecoveryFleetName, Reversibility: approval.Recoverable, Tier: approval.Tier1, SalientTarget: label,
		Summary: fmt.Sprintf("%s batch %s (%s): %d host(s), %d file(s), %d bytes, %d service(s); serial dispatch, at most %d repair attempts per target",
			action, label, b.Status, b.Plan.Impact.Hosts, b.Plan.Impact.Files, b.Plan.Impact.Bytes, b.Plan.Impact.Services, b.Plan.Limits.MaxRepairAttempts),
	}
	card.Changes = append(card.Changes, approval.Change{Kind: approval.ChangeOther, Subject: label, Action: action,
		After: fmt.Sprintf("batch %s, digest %s; affects the hosts and paths listed below", b.ID, b.Digest)})
	for i, en := range b.Plan.Entries {
		host := en.Host.Config
		card.Changes = append(card.Changes, approval.Change{Kind: approval.ChangeRemote, Subject: host.Name, Action: action,
			Before: b.Outcomes[i].State, After: fmt.Sprintf("%s:%d executor %s operation %s", host.Address, host.Port, short(en.Operation.Target), OperationLabel(en.Operation.Digest))})
		for _, file := range en.Operation.Plan.Entries {
			card.Changes = append(card.Changes, approval.Change{Kind: approval.ChangeFile, Subject: host.Name + ":" + file.Path, Action: file.Action, Before: fingerprintLine(file.Before), After: fingerprintLine(file.After)})
		}
		if s := en.Operation.Plan.Service; s != nil {
			card.Changes = append(card.Changes, approval.Change{Kind: approval.ChangeService, Subject: host.Name + ":nginx:" + s.Config.Name, Action: "reload", After: "target-local validation, health check and bounded rollback"})
		}
	}
	return card
}

// fleetTaint labels output that carries remote-derived text: the hosts
// whose executors supplied manifests, statuses or diagnostics.
func fleetTaint(hosts []string) string {
	seen := map[string]bool{}
	var names []string
	for _, h := range hosts {
		if h != "" && !seen[h] {
			seen[h] = true
			names = append(names, h)
		}
	}
	if len(names) == 0 {
		return RecoveryFleetName + ":remote"
	}
	sort.Strings(names)
	return RecoveryFleetName + ":" + strings.Join(names, ",")
}

func batchHosts(b recovery.FleetBatch) []string {
	var hosts []string
	for _, en := range b.Plan.Entries {
		hosts = append(hosts, en.Host.Config.Name)
	}
	return hosts
}

// Run executes an authorized call. Output is masked, then bounded. Output
// that carries text target executors supplied (their manifests, statuses or
// diagnostics, in a batch or the saved batch list) is tainted with the
// hosts it came from.
func (t *RecoveryFleetTool) Run(ctx context.Context, raw json.RawMessage) (Result, error) {
	if err := t.Precheck(raw); err != nil {
		return Result{}, err
	}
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
		if _, err = t.batch(ctx, a); err == nil {
			result, err = e.ReconcileBatch(ctx, a.ID)
		}
	}
	failed, detail := err != nil, ""
	// remote reports whether the output carries text a target executor
	// supplied, and from which hosts.
	remote, hosts := false, []string(nil)
	if list, ok := result.([]recovery.BatchRecord); ok && len(list) > 0 {
		remote = true
	}
	if b, ok := result.(recovery.FleetBatch); ok {
		remote, hosts = len(b.Plan.Entries) > 0 || len(b.Remote) > 0, batchHosts(b)
		if a.Action == "apply" || a.Action == "recover" {
			auditRecovery(ctx, t.cfg.Authority, RecoveryFleetName, a.Action, b.ID, b.Status, err)
		}
		want := map[string]string{"apply": recovery.Committed, "recover": recovery.Recovered, "prepare": recovery.Ready}[a.Action]
		if want != "" && b.ID != "" && b.Status != want {
			failed, detail = true, "batch "+BatchLabel(b.Digest)+" is "+b.Status
		}
	}
	if failed && detail == "" {
		detail = a.Action + " failed: " + err.Error()
	}
	out, mErr := recoveryResult(result, t.cfg.OutputBytes, err)
	if remote {
		out.Taint = fleetTaint(hosts)
	}
	if failed {
		out.Failed, out.FailDetail = true, oneLineDetail(detail)
	}
	return out, mErr
}
