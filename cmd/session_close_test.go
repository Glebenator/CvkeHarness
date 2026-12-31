// Tests that closing a session reports a session cache that was kept.

package cmd

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/glebenator/cvkeharness/tools"
)

type failingCloser struct {
	tools.Tool
	err error
}

func (failingCloser) Name() string            { return "failing" }
func (failingCloser) Schema() json.RawMessage { return json.RawMessage(`{"type":"object"}`) }
func (c failingCloser) Close() error          { return c.err }

func closingSession(t *testing.T, err error) *session {
	t.Helper()
	reg := tools.NewRegistry()
	if err := reg.Register(failingCloser{err: err}); err != nil {
		t.Fatal(err)
	}
	return &session{registry: reg}
}

func TestSessionCloseWarnsAboutKeptCache(t *testing.T) {
	token := "ghp_" + strings.Repeat("a1B2", 9)
	got := closingSession(t, errors.New("it was kept: /tmp/cvkeharness-cache-1\nTOKEN="+token)).close()
	if !strings.Contains(got, "/tmp/cvkeharness-cache-1") || strings.Contains(got, token) || strings.Contains(got, "\n") {
		t.Errorf("warning %q", got)
	}
	if got := closingSession(t, nil).close(); got != "" {
		t.Errorf("warning without a problem: %q", got)
	}
}
