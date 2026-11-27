package approval

import (
	"context"
	"errors"
	"os"
	"time"

	"github.com/glebenator/cvkeharness/securitypolicy"
)

// Tier is the confirmation strength an action requires (plan 2.7).
type Tier int

const (
	// Tier0 covers confined reads and prepare/dry-run steps: no prompt.
	Tier0 Tier = 0
	// Tier1 covers reversible, untainted mutations: a single-key "approve
	// once" bound to the exact grant digest (15 minute TTL).
	Tier1 Tier = 1
	// Tier2 covers PROD targets, destructive deletes, stateful compose
	// updates and tainted declassification: a high-contrast card and the
	// operator must re-type EffectCard.SalientTarget.
	Tier2 Tier = 2
)

// String returns "tier0", "tier1" or "tier2".
func (t Tier) String() string {
	switch t {
	case Tier0:
		return "tier0"
	case Tier1:
		return "tier1"
	case Tier2:
		return "tier2"
	default:
		return "tier?"
	}
}

// Reversibility states how a change can be undone.
type Reversibility string

const (
	// Reversible changes can be undone by an inverse operation with no data
	// loss (for example re-enabling a unit).
	Reversible Reversibility = "reversible"
	// Recoverable changes are journaled by recovery/ (prepare -> apply ->
	// verify -> recover) or snapshotted before apply.
	Recoverable Reversibility = "recoverable"
	// Irreversible changes lose data or state that cannot be restored.
	Irreversible Reversibility = "irreversible"
	// ReversibilityUnknown must be treated like Irreversible.
	ReversibilityUnknown Reversibility = ""
)

// Target identifies where an action takes effect.
type Target struct {
	// Host is the machine the action runs against ("localhost" for local).
	Host string `json:"host"`
	// Environment is the operator-assigned environment label (prod, staging,
	// lab, ...); empty means unknown.
	Environment string `json:"environment,omitempty"`
	// Verified is true only when Host/Environment came from operator-pinned
	// configuration or target memory, never from model text.
	Verified bool `json:"verified"`
	// Local marks an operator action on this machine's harness state
	// (policy ack, job repin, memory reseal), not a tool action on a target.
	Local bool `json:"local,omitempty"`
}

// OperatorTarget is this machine as the target of a local operator action.
func OperatorTarget() Target {
	host, _ := os.Hostname()
	return Target{Host: host, Local: true}
}

// TaintSource names untrusted content that influenced the current session
// (plan 2.6 TaintTracker; displayed as [TAINTED BY: <Label>]).
type TaintSource struct {
	// Label is a short provenance label such as "web_fetch:example.com" or
	// "log_inspect:/var/log/nginx/error.log".
	Label string `json:"label"`
	// At is when the taint was first observed.
	At time.Time `json:"at,omitzero"`
}

// ChangeKind classifies the object a Change touches.
type ChangeKind string

const (
	ChangeFile      ChangeKind = "file"
	ChangeContainer ChangeKind = "container"
	ChangePackage   ChangeKind = "package"
	ChangeService   ChangeKind = "service"
	ChangeSchedule  ChangeKind = "schedule"
	ChangeRemote    ChangeKind = "remote"
	ChangeOther     ChangeKind = "other"
)

// Change is one concrete, previewable modification.
type Change struct {
	Kind ChangeKind `json:"kind"`
	// Subject is the object changed: a path, container/service name,
	// package name, unit, cron line id, ... For a path reached through a
	// symlink it is the resolved path (what is really changed).
	Subject string `json:"subject"`
	// Via is the path as the action spells it when that differs from the
	// resolved Subject (a symlink); the card shows "Via -> Subject". It is
	// never set for a protected or credential target, whose resolved name
	// is never shown.
	Via string `json:"via,omitempty"`
	// Action is the verb: create, modify, delete, restart, upgrade, ...
	Action string `json:"action"`
	// Before and After are short state summaries (versions, digests,
	// active state) when a full diff does not apply.
	Before string `json:"before,omitempty"`
	After  string `json:"after,omitempty"`
	// Diff is a unified diff for file-like changes, already masked.
	Diff string `json:"diff,omitempty"`
	// Stateful marks changes touching writable named volumes, bind mounts or
	// databases (forces Tier2, plan 2.5).
	Stateful bool `json:"stateful,omitempty"`
}

// EffectCard is the structured, broker-verified description of an action
// shown to the operator before approval. Tools build it via tools.Reviewer;
// the agent fills Target and Taint from verified session state.
type EffectCard struct {
	// Action is the tool name (or "shell") that would run.
	Action string `json:"action"`
	// Summary is a one-line description of the action.
	Summary string `json:"summary"`
	// Command is the exact command line or argument payload, masked.
	Command       string                  `json:"command,omitempty"`
	Target        Target                  `json:"target"`
	Taint         []TaintSource           `json:"taint,omitempty"`
	Changes       []Change                `json:"changes,omitempty"`
	Effects       []securitypolicy.Effect `json:"effects,omitempty"`
	Undo          string                  `json:"undo,omitempty"`
	Reversibility Reversibility           `json:"reversibility"`
	// ReversibilityNote optionally qualifies Reversibility in a few words
	// the tool chooses, such as "Restart — the previous process state is
	// not restored", so a level that holds only in its own sense (a
	// restarted unit runs again, but its process state is gone) is not
	// read as more than it is. Renderers show it in place of the level's
	// generic description (ReversibilityText); it never changes the level,
	// its colour, the tier or the policy decision. Tools set a fixed
	// string, never model text; renderers still sanitise and cap it like
	// every other card field. Empty means the generic description.
	ReversibilityNote string `json:"reversibility_note,omitempty"`
	// Tier is the tier proposed by the card's producer; the broker applies
	// the plan 2.7 floor and may only raise it.
	Tier Tier `json:"tier"`
	// SalientTarget is the producer's suggestion for the text a Tier 2
	// approval is re-typed against. It is a hint only: the broker always
	// derives the re-type target itself with SalientTarget(card), the
	// highest-risk target of the action, and the hint never changes it.
	SalientTarget string `json:"salient_target,omitempty"`
	// Operation binds confirmation to a verified recovery manifest.
	Operation *OperationBinding `json:"operation,omitempty"`
	// PlanDigest binds a typed execution plan to the grant.
	PlanDigest string `json:"plan_digest,omitempty"`
	// Confined is true only when the caller has verified that the action
	// actually runs under Tier A OS confinement (Landlock/Seatbelt sandbox),
	// never because a tool or the model claims so. It is one of the two
	// pieces of evidence that allow Tier 0; false is the strict default.
	Confined bool `json:"confined,omitempty"`
	// DryRun is true only when the caller has verified that the action runs
	// in a mode that cannot change state (a prepare / --dry-run / plan step).
	// It is the other piece of evidence that allows Tier 0; false is the
	// strict default.
	DryRun bool `json:"dry_run,omitempty"`
}

// Tainted reports whether any untrusted source influenced this action.
func (c EffectCard) Tainted() bool { return len(c.Taint) > 0 }

// Request asks a Broker to decide one action.
type Request struct {
	// ID is a stable identifier so a deferred request can be resumed.
	ID   string     `json:"id"`
	Card EffectCard `json:"card"`
	// Reason explains which policy decision required approval.
	Reason string `json:"reason,omitempty"`
	// GrantDigest identifies the exact authority grant an approval would
	// mint; shown so the operator can see approvals are single-use.
	GrantDigest string `json:"grant_digest,omitempty"`
	// Advice is optional plain-language guidance from the Fast/Advisor
	// model. It is untrusted and never changes the decision.
	Advice string `json:"advice,omitempty"`
	// ExpiresAt bounds how long an approval for this request stays valid.
	ExpiresAt time.Time `json:"expires_at,omitzero"`
}

// Outcome is the result of a broker decision.
type Outcome string

const (
	// Approved means the operator approved this exact request once.
	Approved Outcome = "approved"
	// Rejected means the operator declined.
	Rejected Outcome = "rejected"
	// Deferred means no operator is present; the headless queue persisted the
	// request as waiting_approval and the caller must stop and resume later.
	Deferred Outcome = "deferred"
	// Cancelled means the operator pressed Ctrl-C at the prompt: nothing is
	// approved and the whole turn must stop, not just this action. Decide
	// returns it together with ErrOperatorCancelled.
	Cancelled Outcome = "cancelled"
)

// ErrOperatorCancelled is returned by Broker.Decide (with Outcome
// Cancelled) when the operator interrupted the prompt with Ctrl-C. A raw
// mode terminal delivers Ctrl-C as the byte 0x03 instead of SIGINT, so the
// broker reports it explicitly; the agent loop must end the turn.
var ErrOperatorCancelled = errors.New("approval: operator cancelled the turn (Ctrl-C)")

// Decision is a Broker's answer.
type Decision struct {
	Outcome Outcome `json:"outcome"`
	// Tier is the tier the decision was made at (after the broker floor).
	Tier Tier `json:"tier"`
	// Channel names the broker that decided: "cli", "tui" or "queue".
	Channel string `json:"channel"`
	// Note is an optional operator comment, untrusted.
	Note string `json:"note,omitempty"`
}

// Broker obtains a human decision for one action. Implementations must honour
// ctx cancellation, must not lower req.Card.Tier, and must never auto-approve
// Tier1 or Tier2 requests.
type Broker interface {
	Decide(ctx context.Context, req Request) (Decision, error)
}
