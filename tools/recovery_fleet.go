package tools

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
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

func (*RecoveryFleetTool) LocalReadOnly() bool { return false }

// ReadOnlyCall implements ReadOnlyCall: the enrolled hosts and the saved
// batch evidence are read in process; every call that opens an SSH session
// is not a verified read.
func (*RecoveryFleetTool) ReadOnlyCall(raw json.RawMessage) bool {
	a, err := decodeFleet(raw)
	if err != nil {
		return false
	}
	switch a.Action {
	case "hosts", "list", "inspect":
		return true
	}
	return false
}

func (t *RecoveryFleetTool) Name() string { return RecoveryFleetName }
func (t *RecoveryFleetTool) Description() string {
	return "Controller for operator-enrolled remote CvkeHarness executors. hosts lists pinned SSH targets. prepare with requests (per host: exact file changes and an optional operator-defined NGINX service) has each target's own executor validate and prepare its plan under its own roots, protected paths, budgets and service rules, verifies the returned manifest and digest are exactly the reviewed plan, and binds the results into a batch; prepare with operations binds exact host/id/digest references already prepared on the targets. Both enforce aggregate host/file/byte/service limits. prepare's optional rollout (soak_seconds <= 1800, health_unit, health_files) is part of the reviewed batch: after each host applies, apply waits the soak, then requires the unit active and/or the changed files to match their reviewed fingerprints before dispatching the next host. A rollout whose soaks plus one transport timeout per host cannot finish inside one tool run is refused before approval; the operator runs such a batch with \"cvkeharness recovery fleet apply\". Review the returned batch and exact digest before apply. Hosts run serially; any uncertain or failed outcome, including a failed or uncertain health gate, stops rollout and the batch reports which hosts are applied, where it halted and which never started. Never retry apply on a dispatched batch. reconcile (exact batch id and digest) only inspects remote journals and never resumes. recover restores dispatched operations in reverse order with a durable per-target repair-attempt ceiling; conflicting writers are preserved. inspect/list show saved evidence without contacting targets. diag_service (unit: active/sub state, result, since), diag_logs (unit, lines <= 200: the newest system journal records, one per entry however many lines a message has) and diag_fingerprint (path inside the target's recovery roots: size, mode, mtime, SHA-256, never content) are typed read-only diagnostics on one host; their output is untrusted remote text. No model/provider is needed for the same recovery fleet CLI. This tool explicitly names enrolled remote hosts and never applies their changes locally. Each target runs only its own executor through a forced fleet-dispatch command that accepts a fixed request grammar; the target re-checks every rule and applies its own security policy to every prepare, apply and recover: a change it denies is refused as policy_denied, and unless the target's operator set remote.mutations: allow every such request is refused as local_approval_required (report that to the operator; do not retry). The operator-configured SSH identity file is used by path for authentication and is never read into output. SSH listener changes and snapshots are currently outside batch coverage."
}
func (t *RecoveryFleetTool) Schema() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"action":{"type":"string","enum":["hosts","list","prepare","inspect","apply","recover","reconcile","diag_service","diag_logs","diag_fingerprint"]},"id":{"type":"string","pattern":"^[0-9a-f]{32}$"},"digest":{"type":"string","pattern":"^[0-9a-f]{64}$"},"operations":{"type":"array","minItems":1,"maxItems":32,"items":{"type":"object","properties":{"host":{"type":"string"},"id":{"type":"string"},"digest":{"type":"string"}},"required":["host","id","digest"],"additionalProperties":false}},"requests":{"type":"array","minItems":1,"maxItems":32,"items":{"type":"object","properties":{"host":{"type":"string"},"service":{"type":"string"},"changes":{"type":"array","items":{"type":"object","properties":{"action":{"type":"string","enum":["replace","create","delete"]},"path":{"type":"string"},"content":{"type":"string"},"expected_sha256":{"type":"string"},"mode":{"type":"integer"}},"required":["action","path"],"additionalProperties":false}}},"required":["host","changes"],"additionalProperties":false}},"host":{"type":"string","description":"diag_*: enrolled host name"},"unit":{"type":"string","description":"diag_service/diag_logs: systemd unit"},"lines":{"type":"integer","minimum":1,"maximum":200},"path":{"type":"string","description":"diag_fingerprint: absolute path inside the target's recovery roots"},"rollout":{"type":"object","description":"prepare: inter-host gate covered by the batch digest","properties":{"soak_seconds":{"type":"integer","minimum":0,"maximum":1800},"health_unit":{"type":"string"},"health_files":{"type":"boolean"}},"additionalProperties":false}},"required":["action"],"additionalProperties":false}`)
}

// FleetArguments are recovery_fleet's arguments.
type FleetArguments struct {
	Action     string                         `json:"action"`
	ID         string                         `json:"id,omitempty"`
	Digest     string                         `json:"digest,omitempty"`
	Operations []recovery.FleetReference      `json:"operations,omitempty"`
	Requests   []recovery.FleetPrepareRequest `json:"requests,omitempty"`
	Host       string                         `json:"host,omitempty"`
	Unit       string                         `json:"unit,omitempty"`
	Lines      int                            `json:"lines,omitempty"`
	Path       string                         `json:"path,omitempty"`
	// Rollout is prepare's reviewed inter-host gate.
	Rollout recovery.FleetRollout `json:"rollout,omitzero"`
}

// fleetDiagVerbs maps the diagnostic actions to their protocol verbs.
var fleetDiagVerbs = map[string]string{"diag_service": recovery.FleetDiagService, "diag_logs": recovery.FleetDiagLogs, "diag_fingerprint": recovery.FleetDiagFingerprint}

// diagnostic is the protocol request of a diag_* call.
func (a FleetArguments) diagnostic() recovery.FleetCommand {
	return recovery.FleetCommand{Verb: fleetDiagVerbs[a.Action], Unit: a.Unit, Lines: a.Lines, Path: a.Path}
}

// fleetHostsNamed are the hosts a call names in its arguments.
func (a FleetArguments) hosts() []string {
	var out []string
	for _, ref := range a.Operations {
		out = append(out, ref.Host)
	}
	for _, r := range a.Requests {
		out = append(out, r.Host)
	}
	if a.Host != "" {
		out = append(out, a.Host)
	}
	return out
}

func decodeFleet(raw json.RawMessage) (FleetArguments, error) {
	var a FleetArguments
	if err := decodeRecoveryStrict(raw, 12<<20, &a); err != nil {
		return a, fmt.Errorf("fleet arguments: %w", err)
	}
	diag := a.Host != "" || a.Unit != "" || a.Lines != 0 || a.Path != ""
	if _, ok := fleetDiagVerbs[a.Action]; ok {
		if a.ID != "" || a.Digest != "" || len(a.Operations) != 0 || len(a.Requests) != 0 || a.Host == "" {
			return a, fmt.Errorf("%s takes only an enrolled host and its typed arguments", a.Action)
		}
		if err := recovery.CheckFleetDiagnostic(a.diagnostic()); err != nil {
			return a, err
		}
		return a, nil
	}
	if diag {
		return a, fmt.Errorf("host, unit, lines and path are diagnostic arguments")
	}
	if a.Rollout != (recovery.FleetRollout{}) && a.Action != "prepare" {
		return a, fmt.Errorf("rollout is part of the batch plan and is set only at prepare")
	}
	if err := a.Rollout.Validate(); err != nil {
		return a, err
	}
	switch a.Action {
	case "hosts", "list":
		if a.ID != "" || a.Digest != "" || len(a.Operations) != 0 || len(a.Requests) != 0 {
			return a, fmt.Errorf("discovery takes no operation arguments")
		}
	case "prepare":
		if a.ID != "" || a.Digest != "" || (len(a.Operations) == 0) == (len(a.Requests) == 0) || len(a.Operations) > 32 {
			return a, fmt.Errorf("prepare takes either bounded exact target references or reviewed host plans")
		}
		for _, ref := range a.Operations {
			if ref.Host == "" || !hexString(ref.ID, 32) || !hexString(ref.Digest, 64) {
				return a, fmt.Errorf("each reference needs a host and the exact operation id and digest")
			}
		}
		if len(a.Requests) > 0 {
			if err := recovery.CheckFleetPrepare(a.Requests); err != nil {
				return a, err
			}
		}
	case "inspect":
		if !hexString(a.ID, 32) || a.Digest != "" || len(a.Operations) != 0 || len(a.Requests) != 0 {
			return a, fmt.Errorf("inspection requires only the exact batch id")
		}
	case "apply", "recover", "reconcile":
		if !hexString(a.ID, 32) || !hexString(a.Digest, 64) || len(a.Operations) != 0 || len(a.Requests) != 0 {
			return a, fmt.Errorf("%s requires only the exact batch id and digest", a.Action)
		}
	default:
		return a, fmt.Errorf("unknown fleet action")
	}
	return a, nil
}

// errFleetHost is the refusal cause for a host that is not enrolled.
var errFleetHost = errors.New("not an operator-enrolled fleet host")

// errFleetBudget is the refusal cause for a rollout longer than one tool run.
var errFleetBudget = errors.New("rollout cannot finish inside the tool deadline")

// checkBudget refuses a rollout across hosts that cannot finish inside one
// tool run. The operator CLI has no such deadline.
func (t *RecoveryFleetTool) checkBudget(r recovery.FleetRollout, hosts []recovery.FleetHost) error {
	budget := t.cfg.RunBudget
	if budget <= 0 {
		budget = DefaultRecoveryRunBudget
	}
	need := r.ApplyBudget(hosts)
	if need <= budget {
		return nil
	}
	return &RefusalError{Tool: RecoveryFleetName, Cause: errFleetBudget,
		Reason: fmt.Sprintf("this rollout needs up to %s (soaks between %d host(s) plus one transport timeout per host), longer than the %s tool deadline. Shorten soak_seconds or split the batch, or have the operator run it from a terminal with \"cvkeharness recovery fleet apply <batch-id>\", which has no tool deadline", need, len(hosts), budget)}
}

// batchHostConfigs are the saved transport configurations of b's hosts, in
// rollout order.
func batchHostConfigs(b recovery.FleetBatch) []recovery.FleetHost {
	var out []recovery.FleetHost
	for _, en := range b.Plan.Entries {
		out = append(out, en.Host.Config)
	}
	return out
}

// Precheck refuses malformed arguments, and (as a final refusal no
// approval could change) a host the operator has not enrolled, before any
// approval is sought.
func (t *RecoveryFleetTool) Precheck(raw json.RawMessage) error {
	a, err := decodeFleet(raw)
	if err != nil {
		return err
	}
	if t.cfg.Engine == nil {
		return errRecoveryUnconstructed
	}
	enrolled := map[string]bool{}
	for _, h := range t.cfg.Engine.FleetHosts() {
		if h.ExpectedTarget != t.cfg.Engine.Target() {
			enrolled[h.Name] = true
		}
	}
	for _, h := range a.hosts() {
		if !enrolled[h] {
			return &RefusalError{Tool: RecoveryFleetName, Target: h, Cause: errFleetHost, Reason: fmt.Sprintf("%q is not an operator-enrolled fleet host; recovery_fleet reaches only hosts in recovery.fleet.hosts", h)}
		}
	}
	switch a.Action {
	case "prepare":
		configs := map[string]recovery.FleetHost{}
		for _, h := range t.cfg.Engine.FleetHosts() {
			configs[h.Name] = h
		}
		var hosts []recovery.FleetHost
		for _, name := range a.hosts() {
			hosts = append(hosts, configs[name])
		}
		return t.checkBudget(a.Rollout, hosts)
	case "apply":
		// An unreadable batch is refused by Effects and Review.
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if b, err := t.batch(ctx, a); err == nil {
			return t.checkBudget(b.Plan.Rollout, batchHostConfigs(b))
		}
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
	case "prepare_remote":
		remote(sp.SettingRemoteMutation, "the target's own executor validates the reviewed plan and stores private backups and candidates")
		out = append(out, effect(sp.SettingFileCreate, "durable bounded batch evidence"))
	case "diag_service", "diag_logs", "diag_fingerprint":
		remote(sp.SettingRemoteRead, "typed read-only remote diagnostic over the pinned SSH transport")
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
	hosts, kind := a.hosts(), a.Action
	if len(a.Requests) > 0 {
		kind = "prepare_remote"
	}
	switch a.Action {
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
		if a.Action == "recover" {
			hosts = fleetRestoreHosts(b)
		}
	}
	return recoveryFleetEffects(kind, hosts), nil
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
	if err := t.Precheck(raw); err != nil {
		return approval.EffectCard{}, err
	}
	if a.Action != "apply" && a.Action != "recover" {
		card := approval.EffectCard{Action: RecoveryFleetName, Summary: "recovery fleet " + a.Action, Reversibility: approval.Recoverable, Tier: approval.Tier1}
		for _, ref := range a.Operations {
			card.Changes = append(card.Changes, approval.Change{Kind: approval.ChangeRemote, Subject: ref.Host, Action: "inspect", After: "operation " + short(ref.ID)})
		}
		if len(a.Requests) > 0 {
			card = FleetPrepareCard(a.Requests)
		}
		if a.Host != "" {
			card.Summary += " on " + a.Host
			card.Changes = append(card.Changes, approval.Change{Kind: approval.ChangeRemote, Subject: a.Host, Action: a.diagnostic().Verb, After: "read-only: " + strings.TrimPrefix(a.diagnostic().String(), recovery.FleetProtocol+" "+a.diagnostic().Verb+" ")})
		}
		card.Effects, err = t.Effects(raw)
		card.Target = t.fleetTarget(card.Effects)
		return card, err
	}
	b, err := t.batch(ctx, a)
	if err != nil {
		return approval.EffectCard{}, err
	}
	card := FleetCard(a.Action, b)
	card.Target = t.fleetTarget(card.Effects)
	return card, nil
}

// fleetTarget is the card target of a call: the session host for a local
// read of saved evidence; for a call that reaches fleet hosts (a remote.*
// effect per host), the hosts themselves, never the controller. Such a
// target is never verified (the controller's enrollment says nothing about
// the targets) and is PROD when a host's name or pinned expected target
// names a production environment (fleet hosts carry no environment label).
func (t *RecoveryFleetTool) fleetTarget(effects []sp.Effect) approval.Target {
	var hosts []string
	for _, e := range effects {
		if strings.HasPrefix(e.Setting, "remote.") && e.Target != "" && !slices.Contains(hosts, e.Target) {
			hosts = append(hosts, e.Target)
		}
	}
	if len(hosts) == 0 {
		return approval.Target{Host: t.cfg.Session.Host}
	}
	expected := map[string]string{}
	if t.cfg.Engine != nil {
		for _, h := range t.cfg.Engine.FleetHosts() {
			expected[h.Name] = h.ExpectedTarget
		}
	}
	target := approval.Target{Host: fleetHeader(hosts)}
	for _, h := range hosts {
		for _, label := range []string{h, expected[h]} {
			if prod, _ := approval.ClassifyEnvironment(label); prod {
				target.Environment = "prod"
			}
		}
	}
	return target
}

// fleetHeader names up to three hosts and how many there are, within the
// 64 bytes a card header shows.
func fleetHeader(hosts []string) string {
	shown := hosts[:min(3, len(hosts))]
	head := "fleet " + strings.Join(shown, ", ")
	if more := len(hosts) - len(shown); more > 0 {
		head += fmt.Sprintf(" +%d more", more)
	}
	if len(head) > 48 {
		head = "fleet " + hosts[0]
		if len(head) > 48 {
			head = "fleet"
		}
		if len(hosts) > 1 {
			head += fmt.Sprintf(" +%d more", len(hosts)-1)
		}
	}
	noun := "hosts"
	if len(hosts) == 1 {
		noun = "host"
	}
	return fmt.Sprintf("%s (%d %s)", head, len(hosts), noun)
}

// FleetPrepareCard is the card for preparing reviewed plans on their
// targets: every host, path, action and candidate content digest.
func FleetPrepareCard(reqs []recovery.FleetPrepareRequest) approval.EffectCard {
	files := 0
	for _, r := range reqs {
		files += len(r.Changes)
	}
	card := approval.EffectCard{Action: RecoveryFleetName, Reversibility: approval.Recoverable, Tier: approval.Tier1,
		Summary: fmt.Sprintf("prepare %d file change(s) on %d host(s); each target's own executor validates its plan and writes backups and candidates to its private recovery store only; nothing is applied", files, len(reqs))}
	for _, r := range reqs {
		if r.Service != "" {
			card.Changes = append(card.Changes, approval.Change{Kind: approval.ChangeService, Subject: r.Host + ":nginx:" + r.Service, Action: "plan reload"})
		}
		for _, ch := range r.Changes {
			card.Changes = append(card.Changes, recoveryCandidate(r.Host+":", ch))
		}
	}
	return card
}

func sha256Hex(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

// FleetCard is the minimal honest card for dispatching a saved batch: a
// short digest-bound batch identifier (the Tier 2 confirmation target), then
// each host and the files and services its operation changes.
func FleetCard(action string, b recovery.FleetBatch) approval.EffectCard {
	label := BatchLabel(b.Digest)
	card := approval.EffectCard{
		Action: RecoveryFleetName, Reversibility: approval.Recoverable, Operation: &approval.OperationBinding{Digest: b.Digest, Batch: true},
		Summary: fmt.Sprintf("%s batch %s (%s): %d host(s), %d file(s), %d bytes, %d service(s); %s; at most %d repair attempts per target",
			action, label, b.Status, b.Plan.Impact.Hosts, b.Plan.Impact.Files, b.Plan.Impact.Bytes, b.Plan.Impact.Services, fleetOrder(action, b), b.Plan.Limits.MaxRepairAttempts),
	}
	card.Command = action + " " + b.ID + " " + b.Digest
	card.Undo = "Use fleet recover with this batch ID and digest to restore dispatched hosts."
	restore := action == "recover"
	if restore {
		card.Undo = "Restores captured states. To roll out again, prepare a fresh batch."
	}
	hosts := batchHosts(b)
	if restore {
		hosts = fleetRestoreHosts(b)
	}
	for pos := range b.Plan.Entries {
		i := pos
		if restore {
			i = len(b.Plan.Entries) - 1 - pos
			if !b.Outcomes[i].Dispatched {
				continue
			}
		}
		en := b.Plan.Entries[i]
		host := en.Host.Config
		card.Changes = append(card.Changes, approval.Change{Kind: approval.ChangeRemote, Subject: host.Name, Action: action,
			Before: b.Outcomes[i].State, After: fmt.Sprintf("%s:%d executor %s operation %s", host.Address, host.Port, short(en.Operation.Target), OperationLabel(en.Operation.Digest))})
		for _, file := range en.Operation.Plan.Entries {
			card.Changes = append(card.Changes, recoveryFileChange(host.Name+":", file, restore))
		}
		if s := en.Operation.Plan.Service; s != nil {
			card.Changes = append(card.Changes, approval.Change{Kind: approval.ChangeService, Subject: host.Name + ":nginx:" + s.Config.Name, Action: "reload", After: "target-local validation, health check and bounded rollback"})
		}
	}
	card.Effects = recoveryFleetEffects(action, hosts)
	card.Tier = approval.MinimumTier(card)
	return card
}

// fleetOrder states how the action visits the hosts: apply follows the
// reviewed rollout gate, recover visits dispatched hosts in reverse order.
func fleetOrder(action string, b recovery.FleetBatch) string {
	if action == "recover" {
		return "restore dispatched hosts in reverse order"
	}
	return b.Plan.Rollout.Describe(len(b.Plan.Entries))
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

func fleetRestoreHosts(b recovery.FleetBatch) []string {
	var hosts []string
	for i := len(b.Plan.Entries) - 1; i >= 0; i-- {
		if b.Outcomes[i].Dispatched {
			hosts = append(hosts, b.Plan.Entries[i].Host.Config.Name)
		}
	}
	return hosts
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
		if len(a.Requests) > 0 {
			result, err = e.PrepareRemoteBatch(ctx, a.Requests, a.Rollout)
		} else {
			result, err = e.PrepareBatch(ctx, a.Operations, a.Rollout)
		}
	case "diag_service", "diag_logs", "diag_fingerprint":
		result, err = e.FleetDiagnose(ctx, a.Host, a.diagnostic())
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
	var auditErr error
	// remote reports whether the output carries text a target executor
	// supplied, and from which hosts.
	remote, hosts := false, []string(nil)
	if list, ok := result.([]recovery.BatchRecord); ok && len(list) > 0 {
		remote = true
	}
	if d, ok := result.(recovery.FleetDiagnostic); ok {
		remote, hosts = true, []string{d.Host}
		if err == nil && d.Status != recovery.FleetOK {
			failed, detail = true, d.Verb+" on "+d.Host+" "+d.Status+": "+d.Code
		}
	}
	if b, ok := result.(recovery.FleetBatch); ok {
		remote, hosts = len(b.Plan.Entries) > 0 || len(b.Remote) > 0, append(batchHosts(b), a.hosts()...)
		if a.Action == "apply" || a.Action == "recover" {
			auditErr = auditRecovery(ctx, t.cfg.Authority, RecoveryFleetName, a.Action, b.ID, b.Status, err)
		}
		want := map[string]string{"apply": recovery.Committed, "recover": recovery.Recovered, "prepare": recovery.Ready}[a.Action]
		if want != "" && b.ID != "" && b.Status != want {
			failed, detail = true, "batch "+BatchLabel(b.Digest)+" is "+b.Status
			if b.Summary != "" {
				detail += "; " + b.Summary
			}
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
	return withAuditWarning(ctx, out, auditErr), mErr
}
