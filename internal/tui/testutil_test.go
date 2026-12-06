// Provides shared TUI test helpers for private temp homes and driving Shell commands.

package tui_test

import (
	"path/filepath"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/tui"
)

func privateTempHome(t *testing.T) (home, cfgDir string) {
	t.Helper()
	base := tui.PrivateTempDir(t)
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
