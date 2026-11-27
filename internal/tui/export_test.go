// Exposes internal shell, chat, broker, and event-bridge accessors for external tui_test tests.

package tui

import "time"

func (s *Shell) ActiveView() ViewID { return s.activeView }
func (s *Shell) HasModal() bool     { return len(s.modals) > 0 }

func (c *ChatView) Following() bool    { return c.follow }
func (c *ChatView) HasNewOutput() bool { return c.hasNewOutput }
func (c *ChatView) ToolCount() int     { return len(c.toolIndices) }
func (c *ChatView) SelectedToolExpanded() bool {
	return c.selectedTool >= 0 && c.selectedTool < len(c.toolIndices) && c.items[c.toolIndices[c.selectedTool]].tool.expanded
}

func WithBrokerClock(now func() time.Time) BrokerOption {
	return func(b *Broker) {
		if now != nil {
			b.clock = now
		}
	}
}

func (b *EventBridge) Stats() (queuedEvents, bufferedTextBytes, droppedEvents, droppedBytes int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.queue), b.bufferedText, b.droppedEvents, b.droppedB
}
