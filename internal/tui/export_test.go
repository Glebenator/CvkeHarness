package tui

import "time"

// Test-only accessors for the external tui_test package.

func (s *Shell) ActiveView() ViewID { return s.activeView }
func (s *Shell) HasModal() bool     { return len(s.modals) > 0 }

func (c *ChatView) Following() bool    { return c.follow }
func (c *ChatView) HasNewOutput() bool { return c.hasNewOutput }
func (c *ChatView) ToolCount() int     { return len(c.toolIndices) }
func (c *ChatView) SelectedToolExpanded() bool {
	return c.selectedTool >= 0 && c.selectedTool < len(c.toolIndices) && c.items[c.toolIndices[c.selectedTool]].tool.expanded
}

// WithBrokerClock overrides the clock used for expiry checks.
func WithBrokerClock(now func() time.Time) BrokerOption {
	return func(b *Broker) {
		if now != nil {
			b.clock = now
		}
	}
}

// Stats returns queued event count, buffered text bytes, and drop counters.
func (b *EventBridge) Stats() (queuedEvents, bufferedTextBytes, droppedEvents, droppedBytes int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.queue), b.bufferedText, b.droppedEvents, b.droppedB
}
