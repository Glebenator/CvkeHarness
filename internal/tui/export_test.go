// Exposes internal shell, chat, broker, and event-bridge accessors for external tui_test tests.

package tui

import (
	"testing"
	"time"

	"github.com/glebenator/cvkeharness/config"
)

func (s *Shell) ActiveView() ViewID { return s.activeView }
func (s *Shell) HasModal() bool     { return len(s.modals) > 0 }
func (s *Shell) HasInline() bool    { return s.inline != nil }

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

func (s *Shell) Running() bool { return s.running }

func PrivateTempDir(t *testing.T) string { return privateTempDir(t) }

func WrapConnectionSave(afterStore, afterSave func()) (restore func()) {
	prevStore, prevSave := storeNewKey, saveWithBackup
	storeNewKey = func(home, id, providerID, key string, now time.Time) (config.SecretRef, string, error) {
		ref, name, err := prevStore(home, id, providerID, key, now)
		if err == nil && afterStore != nil {
			afterStore()
		}
		return ref, name, err
	}
	saveWithBackup = func(dir string, cfg *config.Config, hash string, now time.Time) (string, string, error) {
		backup, next, err := prevSave(dir, cfg, hash, now)
		if err == nil && afterSave != nil {
			afterSave()
		}
		return backup, next, err
	}
	return func() { storeNewKey, saveWithBackup = prevStore, prevSave }
}
