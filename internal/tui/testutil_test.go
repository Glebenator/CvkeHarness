// Provides shared TUI test helpers for private temp homes and driving Shell commands.

package tui_test

import (
	"os"
	"path/filepath"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/tui"
)

func privateTempHome(t *testing.T) (home, cfgDir string) {
	t.Helper()
	base := t.TempDir()
	if !chainIsPrivate(base) {
		userHome, err := os.UserHomeDir()
		if err != nil {
			t.Skipf("no private temp home: %v", err)
		}
		base, err = os.MkdirTemp(userHome, ".cvkeharness-tuitest-")
		if err != nil {
			t.Skipf("no private temp home: %v", err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(base) })
		if !chainIsPrivate(base) {
			t.Skipf("neither temp nor home has a private ancestor chain")
		}
	}
	return base, filepath.Join(base, config.DirName)
}

func driveCmd(s *tui.Shell, cmd tea.Cmd) {
	if cmd == nil {
		return
	}
	msg := cmd()
	if msg == nil {
		return
	}
	if batch, ok := msg.(tea.BatchMsg); ok {
		for _, sub := range batch {
			driveCmd(s, sub)
		}
		return
	}
	_, next := s.Update(msg)
	if _, isOpenApproval := msg.(tui.OpenApprovalMsg); isOpenApproval {
		return
	}
	if next != nil {
		driveCmd(s, next)
	}
}

func sendKey(s *tui.Shell, k tea.KeyMsg) {
	_, cmd := s.Update(k)
	driveCmd(s, cmd)
}
