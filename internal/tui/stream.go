// Buffers, coalesces, and bounds agent turn events delivered from background runs to the TUI.

package tui

import (
	"context"
	"sync"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/glebenator/cvkeharness/agent"
	"github.com/glebenator/cvkeharness/approval"
)

const (
	DefaultEventQueueCap        = 256
	DefaultMaxBufferedTextBytes = 512 << 10
	drainBatchLimit             = 32
)

type TurnRunner interface {
	Run(ctx context.Context, userText string) (agent.TurnResult, error)
	Taint() []approval.TaintSource
}

type BlockedCallAllower interface {
	AllowBlocked(callID string) bool
}

type AgentEventsMsg struct {
	Events                      []agent.Event
	DroppedEvents, DroppedBytes int
}

type TurnFinishedMsg struct {
	Result agent.TurnResult
	Err    error
	Taint  []approval.TaintSource
}

type StatusUpdateMsg struct{ Status StatusInfo }

type TaintUpdateMsg struct{ Sources []approval.TaintSource }

type EventBridge struct {
	maxEvents, maxTextBytes               int
	mu                                    sync.Mutex
	queue                                 []agent.Event
	bufferedText, droppedEvents, droppedB int
	finished                              *TurnFinishedMsg
	closed                                bool
	notify                                chan struct{}
}

func NewEventBridge(maxEvents, maxTextBytes int) *EventBridge {
	if maxEvents <= 0 {
		maxEvents = DefaultEventQueueCap
	}
	if maxTextBytes <= 0 {
		maxTextBytes = DefaultMaxBufferedTextBytes
	}
	return &EventBridge{maxEvents: maxEvents, maxTextBytes: maxTextBytes, notify: make(chan struct{}, 1)}
}

func (b *EventBridge) OnEvent(e agent.Event) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return
	}
	if e.Kind == agent.EventText {
		b.enqueueTextLocked(e.Text)
	} else {
		if len(b.queue) >= b.maxEvents {
			b.dropOneLocked()
		}
		b.queue = append(b.queue, e)
	}
	b.signalLocked()
}

func (b *EventBridge) enqueueTextLocked(delta string) {
	if delta == "" {
		return
	}
	if n := len(b.queue); n > 0 && b.queue[n-1].Kind == agent.EventText {
		b.queue[n-1].Text += delta
	} else {
		if len(b.queue) >= b.maxEvents {
			b.dropOneLocked()
		}
		b.queue = append(b.queue, agent.Event{Kind: agent.EventText, Text: delta})
	}
	b.bufferedText += len(delta)
	for b.bufferedText > b.maxTextBytes {
		idx := b.oldestTextIdxLocked()
		if idx < 0 {
			b.bufferedText = 0
			return
		}
		txt := b.queue[idx].Text
		if excess := b.bufferedText - b.maxTextBytes; excess >= len(txt) {
			b.bufferedText -= len(txt)
			b.droppedB += len(txt)
			b.queue = append(b.queue[:idx], b.queue[idx+1:]...)
		} else {
			cut := excess
			for cut < len(txt) && (txt[cut]&0xc0) == 0x80 {
				cut++
			}
			b.queue[idx].Text = txt[cut:]
			b.bufferedText -= cut
			b.droppedB += cut
		}
	}
}

func (b *EventBridge) oldestTextIdxLocked() int {
	for i := range b.queue {
		if b.queue[i].Kind == agent.EventText && len(b.queue[i].Text) > 0 {
			return i
		}
	}
	return -1
}

func (b *EventBridge) dropOneLocked() {
	if len(b.queue) == 0 {
		return
	}
	dropIdx := 0
	for i, ev := range b.queue {
		if ev.Kind == agent.EventUsage || ev.Kind == agent.EventNotice || ev.Kind == agent.EventText {
			dropIdx = i
			break
		}
	}
	if ev := b.queue[dropIdx]; ev.Kind == agent.EventText {
		b.bufferedText -= len(ev.Text)
		b.droppedB += len(ev.Text)
	} else {
		b.droppedEvents++
	}
	b.queue = append(b.queue[:dropIdx], b.queue[dropIdx+1:]...)
}

func (b *EventBridge) Finish(res agent.TurnResult, err error, taint []approval.TaintSource) {
	b.mu.Lock()
	b.finished = &TurnFinishedMsg{Result: res, Err: err, Taint: taint}
	b.signalLocked()
	b.mu.Unlock()
}

func (b *EventBridge) Close() {
	b.mu.Lock()
	b.closed = true
	b.signalLocked()
	b.mu.Unlock()
}

func (b *EventBridge) ResetForTurn() {
	b.mu.Lock()
	b.finished = nil
	b.mu.Unlock()
}

func (b *EventBridge) signalLocked() {
	select {
	case b.notify <- struct{}{}:
	default:
	}
}

func (b *EventBridge) WaitCmd() tea.Cmd {
	return func() tea.Msg {
		for {
			b.mu.Lock()
			if len(b.queue) > 0 || b.droppedEvents > 0 || b.droppedB > 0 {
				n := min(len(b.queue), drainBatchLimit)
				batch := append([]agent.Event(nil), b.queue[:n]...)
				for _, ev := range batch {
					if ev.Kind == agent.EventText {
						b.bufferedText -= len(ev.Text)
					}
				}
				b.queue = b.queue[n:]
				if len(b.queue) == 0 {
					b.queue = nil
				}
				msg := AgentEventsMsg{Events: batch, DroppedEvents: b.droppedEvents, DroppedBytes: b.droppedB}
				b.droppedEvents, b.droppedB = 0, 0
				if len(b.queue) > 0 || b.finished != nil {
					b.signalLocked()
				}
				b.mu.Unlock()
				return msg
			}
			if b.finished != nil {
				msg := *b.finished
				b.finished = nil
				b.mu.Unlock()
				return msg
			}
			if b.closed {
				b.mu.Unlock()
				return nil
			}
			notify := b.notify
			b.mu.Unlock()
			<-notify
		}
	}
}
