// Serializes in-session approval requests between the agent loop and the Bubble Tea UI.

package tui

import (
	"context"
	"errors"
	"sync"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/glebenator/cvkeharness/approval"
)

type PendingApproval struct {
	ID            string
	Source        string
	Request       approval.Request
	BlockedReason string
	Resolve       func(approval.Decision, error)
	ResolveCmd    func(approval.Decision, error) tea.Cmd
}

type ApprovalSource interface {
	PendingApprovals() []PendingApproval
}

type ApprovalRequestMsg struct {
	Seq     uint64
	Pending PendingApproval
}

type ApprovalWithdrawnMsg struct {
	Seq       uint64
	RequestID string
	Reason    string
}

type OpenApprovalMsg struct{ Pending PendingApproval }

type brokerState int

const (
	brokerIdle brokerState = iota
	brokerRunning
	brokerClosed
)

type brokerReply struct {
	decision approval.Decision
	err      error
}

type BrokerOption func(*Broker)

type Broker struct {
	clock         func() time.Time
	turn, notify  chan struct{}
	closedCh      chan struct{}
	mu            sync.Mutex
	state         brokerState
	seq           uint64
	activeSeq     uint64
	activePending *PendingApproval
	queue         []tea.Msg
}

func NewBroker(opts ...BrokerOption) *Broker {
	b := &Broker{clock: time.Now, turn: make(chan struct{}, 1), notify: make(chan struct{}, 1), closedCh: make(chan struct{})}
	for _, opt := range opts {
		if opt != nil {
			opt(b)
		}
	}
	return b
}

func (b *Broker) Start() {
	b.mu.Lock()
	if b.state == brokerIdle {
		b.state = brokerRunning
	}
	b.mu.Unlock()
}

func (b *Broker) Close() {
	b.mu.Lock()
	if b.state != brokerClosed {
		b.state, b.activePending = brokerClosed, nil
		close(b.closedCh)
		b.signalLocked()
	}
	b.mu.Unlock()
}

func (b *Broker) PendingApprovals() []PendingApproval {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.activePending == nil {
		return nil
	}
	return []PendingApproval{*b.activePending}
}

func (b *Broker) WaitCmd() tea.Cmd {
	return func() tea.Msg {
		for {
			b.mu.Lock()
			if len(b.queue) > 0 {
				msg := b.queue[0]
				b.queue = b.queue[1:]
				if len(b.queue) == 0 {
					b.queue = nil
				} else {
					b.signalLocked()
				}
				b.mu.Unlock()
				return msg
			}
			if b.state == brokerClosed {
				b.mu.Unlock()
				return nil
			}
			notify := b.notify
			b.mu.Unlock()
			<-notify
		}
	}
}

func (b *Broker) Decide(ctx context.Context, req approval.Request) (approval.Decision, error) {
	tier := approval.EffectiveTier(req.Card)
	reject := func(note string) approval.Decision {
		return approval.Decision{Outcome: approval.Rejected, Tier: tier, Channel: "tui", Note: note}
	}
	if err := ctx.Err(); err != nil {
		return reject(""), err
	}
	if tier == approval.Tier0 {
		return approval.Decision{Outcome: approval.Approved, Tier: approval.Tier0, Channel: "tui"}, nil
	}
	if note := b.unavailableNote(); note != "" {
		return reject(note), nil
	}

	select {
	case b.turn <- struct{}{}:
	case <-ctx.Done():
		return reject(""), ctx.Err()
	case <-b.closedCh:
		return reject("TUI is shutting down"), nil
	}
	defer func() { <-b.turn }()

	if err := ctx.Err(); err != nil {
		return reject(""), err
	}
	if note := b.unavailableNote(); note != "" {
		return reject(note), nil
	}
	if b.expired(req) {
		return reject("request expired"), nil
	}

	replyCh := make(chan brokerReply, 1)
	var once sync.Once
	var seq uint64
	resolve := func(dec approval.Decision, err error) {
		once.Do(func() {
			b.clearActive(seq)
			replyCh <- brokerReply{decision: dec, err: err}
		})
	}

	b.mu.Lock()
	if b.state != brokerRunning {
		b.mu.Unlock()
		return reject("TUI is shutting down"), nil
	}
	b.seq++
	seq = b.seq
	p := PendingApproval{ID: req.ID, Source: "session", Request: req, Resolve: resolve}
	b.activeSeq, b.activePending = seq, &p
	b.queue = append(b.queue, ApprovalRequestMsg{Seq: seq, Pending: p})
	b.signalLocked()
	b.mu.Unlock()
	defer b.clearActive(seq)

	var rep brokerReply
	select {
	case rep = <-replyCh:
	case <-ctx.Done():
		select {
		case rep = <-replyCh:
		default:
			b.withdraw(seq, req.ID, "cancelled")
			return reject(""), ctx.Err()
		}
	case <-b.closedCh:
		return reject("TUI is shutting down"), nil
	}

	switch {
	case errors.Is(rep.err, approval.ErrOperatorCancelled):
		return approval.Decision{Outcome: approval.Cancelled, Tier: tier, Channel: "tui", Note: rep.decision.Note}, approval.ErrOperatorCancelled
	case rep.err != nil:
		return reject(rep.decision.Note), rep.err
	case rep.decision.Outcome != approval.Approved:
		return reject(rep.decision.Note), nil
	case ctx.Err() != nil:
		return reject(""), ctx.Err()
	case b.unavailableNote() != "":
		return reject("TUI is shutting down"), nil
	case b.expired(req):
		return reject("request expired"), nil
	default:
		return approval.Decision{Outcome: approval.Approved, Tier: tier, Channel: "tui"}, nil
	}
}

func (b *Broker) unavailableNote() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.state == brokerIdle {
		return "TUI is not running"
	}
	if b.state == brokerClosed {
		return "TUI is shutting down"
	}
	return ""
}

func (b *Broker) clearActive(seq uint64) {
	b.mu.Lock()
	if b.activeSeq == seq {
		b.activePending = nil
	}
	b.mu.Unlock()
}

func (b *Broker) withdraw(seq uint64, reqID, reason string) {
	b.mu.Lock()
	if b.activeSeq == seq {
		b.activePending = nil
	}
	if b.state == brokerRunning {
		b.queue = append(b.queue, ApprovalWithdrawnMsg{Seq: seq, RequestID: reqID, Reason: reason})
		b.signalLocked()
	}
	b.mu.Unlock()
}

func (b *Broker) signalLocked() {
	select {
	case b.notify <- struct{}{}:
	default:
	}
}

func (b *Broker) expired(req approval.Request) bool {
	return !req.ExpiresAt.IsZero() && !b.clock().Before(req.ExpiresAt)
}
