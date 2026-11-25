package tools

import (
	"context"
	"encoding/json"
	"errors"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/proc"
	"github.com/glebenator/cvkeharness/internal/sandbox"
	"github.com/glebenator/cvkeharness/internal/shell"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

type shellTestRunner struct{ available bool }

func (r shellTestRunner) Status() sandbox.Status { return sandbox.Status{Available: r.available} }

func (shellTestRunner) Prepare(ctx context.Context, spec sandbox.Spec) (*sandbox.Prepared, error) {
	cmd := exec.CommandContext(ctx, spec.Argv[0], spec.Argv[1:]...)
	cmd.Dir, cmd.Env = spec.Dir, spec.Env
	return &sandbox.Prepared{Cmd: cmd}, nil
}

func makeShellTool(t *testing.T, mode config.SandboxMode, available bool) *ShellTool {
	t.Helper()
	p, err := sp.Resolve(sp.DefaultSelection())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	return NewShellTool(ShellConfig{Policy: p, Mode: mode, Sandbox: shellTestRunner{available}, Home: dir, WorkDir: dir})
}

func TestShellToolRejectsMalformedArgs(t *testing.T) {
	tool := makeShellTool(t, config.SandboxRequired, false)
	for _, raw := range []string{"", "null", "[]", `{}`, `{"command":null}`, `{"command":1}`,
		`{"command":""}`, `{"command":"  "}`, `{"command":"ls","command":"rm victim"}`,
		`{"command":"ls","approved":true}`, `{"command":"ls"}{}`, `{"command":"cat \uD800"}`} {
		if _, err := tool.Effects(json.RawMessage(raw)); err == nil {
			t.Errorf("malformed arguments accepted: %q", raw)
		}
	}
}

func TestShellToolReviewAndAuthorityHandoff(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("proc.Resolve cannot attest Windows executable ownership")
	}
	if r, err := proc.Resolve("printf"); err != nil || !r.SystemOwned || filepath.Base(r.RealPath) != "printf" {
		t.Skip("system-owned printf unavailable")
	}
	read := json.RawMessage(`{"command":"printf ready"}`)
	compound := json.RawMessage(`{"command":"printf before; printf after"}`)
	tool := makeShellTool(t, config.SandboxRequired, true)
	card, err := tool.Review(t.Context(), read)
	if err != nil || !card.Confined || card.Tier != approval.Tier0 || len(card.Changes) != 0 ||
		len(card.Effects) != 1 || card.Effects[0].Setting != sp.SettingReadCommands {
		t.Fatalf("read card: %+v %v", card, err)
	}
	review, err := tool.Preflight(compound)
	if err != nil || !review.NeedsApproval || review.Card.Confined || review.Card.Tier != approval.Tier2 {
		t.Fatalf("compound card: %+v %v", review, err)
	}
	if _, err := tool.Run(t.Context(), compound); !errors.Is(err, shell.ErrApprovalRequired) {
		t.Fatalf("unapproved shell execution: %v", err)
	}
	ctx := WithShellApproval(t.Context(), review.ExecutionDigest)
	if _, err := tool.Run(ctx, json.RawMessage(`{"command":"printf before; printf different"}`)); !errors.Is(err, shell.ErrApprovalRequired) {
		t.Fatalf("approval of modified command: %v", err)
	}
	out, err := tool.Run(ctx, compound)
	if err != nil || !strings.HasSuffix(out.Output, "beforeafter") || out.Taint == "" {
		t.Fatalf("approved run: %+v %v", out, err)
	}
	tool = makeShellTool(t, config.SandboxPreferred, false)
	review, err = tool.Preflight(read)
	if err != nil || review.Card.Confined || review.Card.Tier != approval.Tier1 || !review.NeedsApproval ||
		!strings.Contains(review.Card.Summary, "UNCONFINED") {
		t.Fatalf("degraded card: %+v %v", review, err)
	}
}

func TestShellToolReviewUsesAffectedResource(t *testing.T) {
	tool := makeShellTool(t, config.SandboxPreferred, false)
	raw := json.RawMessage(`{"command":"rm 'doomed file'"}`)
	review, _ := tool.Preflight(raw)
	card := review.Card
	if card.Target.Host != "localhost" || card.Tier != approval.Tier2 ||
		len(card.Changes) != 1 || card.Changes[0].Action != "delete" ||
		!strings.HasSuffix(card.SalientTarget, "doomed file") {
		// A long test workdir may put the absolute path beyond the broker's
		// retype limit. The change still carries the full absolute path.
		if card.SalientTarget != "localhost" || len(card.Changes) != 1 ||
			!strings.HasSuffix(card.Changes[0].Subject, "doomed file") {
			t.Fatalf("mutation card: %+v", card)
		}
	}
}
