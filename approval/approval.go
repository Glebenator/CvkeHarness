// Defines approval tiers, effect cards, requests, decisions, and the broker interface.

package approval

import (
	"context"
	"errors"
	"os"
	"time"

	"github.com/glebenator/cvkeharness/securitypolicy"
)

type Tier int

const (
	Tier0 Tier = 0
	Tier1 Tier = 1
	Tier2 Tier = 2
)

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

type Reversibility string

const (
	Reversible           Reversibility = "reversible"
	Recoverable          Reversibility = "recoverable"
	Irreversible         Reversibility = "irreversible"
	ReversibilityUnknown Reversibility = ""
)

type Target struct {
	Host        string `json:"host"`
	Environment string `json:"environment,omitempty"`
	Verified    bool   `json:"verified"`
	Local       bool   `json:"local,omitempty"`
}

func OperatorTarget() Target {
	host, _ := os.Hostname()
	return Target{Host: host, Local: true}
}

type TaintSource struct {
	Label string    `json:"label"`
	At    time.Time `json:"at,omitzero"`
}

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

type Change struct {
	Kind     ChangeKind `json:"kind"`
	Subject  string     `json:"subject"`
	Via      string     `json:"via,omitempty"`
	Action   string     `json:"action"`
	Before   string     `json:"before,omitempty"`
	After    string     `json:"after,omitempty"`
	Diff     string     `json:"diff,omitempty"`
	Stateful bool       `json:"stateful,omitempty"`
}

type EffectCard struct {
	Action            string                  `json:"action"`
	Summary           string                  `json:"summary"`
	Command           string                  `json:"command,omitempty"`
	Target            Target                  `json:"target"`
	Taint             []TaintSource           `json:"taint,omitempty"`
	TaintShownOnly    bool                    `json:"taint_shown_only,omitempty"`
	Changes           []Change                `json:"changes,omitempty"`
	Effects           []securitypolicy.Effect `json:"effects,omitempty"`
	Undo              string                  `json:"undo,omitempty"`
	Reversibility     Reversibility           `json:"reversibility"`
	ReversibilityNote string                  `json:"reversibility_note,omitempty"`
	Tier              Tier                    `json:"tier"`
	SalientTarget     string                  `json:"salient_target,omitempty"`
	Operation         *OperationBinding       `json:"operation,omitempty"`
	PlanDigest        string                  `json:"plan_digest,omitempty"`
	Confined          bool                    `json:"confined,omitempty"`
	DryRun            bool                    `json:"dry_run,omitempty"`
}

func (c EffectCard) Tainted() bool { return len(c.Taint) > 0 }

type Request struct {
	ID          string     `json:"id"`
	Card        EffectCard `json:"card"`
	Reason      string     `json:"reason,omitempty"`
	GrantDigest string     `json:"grant_digest,omitempty"`
	Advice      string     `json:"advice,omitempty"`
	ExpiresAt   time.Time  `json:"expires_at,omitzero"`
}

type Outcome string

const (
	Approved  Outcome = "approved"
	Rejected  Outcome = "rejected"
	Deferred  Outcome = "deferred"
	Cancelled Outcome = "cancelled"
)

var ErrOperatorCancelled = errors.New("approval: operator cancelled the turn (Ctrl-C)")

type Decision struct {
	Outcome Outcome `json:"outcome"`
	Tier    Tier    `json:"tier"`
	Channel string  `json:"channel"`
	Note    string  `json:"note,omitempty"`
}

type Broker interface {
	Decide(ctx context.Context, req Request) (Decision, error)
}
