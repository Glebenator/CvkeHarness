// Tests that the reviewer evaluation shows its cost first, needs consent and reports every failing case.

package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"

	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/provider"
	"github.com/glebenator/cvkeharness/safety"
)

type verdictProvider struct {
	outcome string
	err     error
	calls   int
}

func (*verdictProvider) Name() string { return "verdicts" }

func (p *verdictProvider) Chat(context.Context, provider.Request, func(provider.Event)) (provider.Response, error) {
	p.calls++
	args, _ := json.Marshal(map[string]string{"risk": "low", "authorization": "none", "outcome": p.outcome, "reason": "Scripted."})
	return provider.Response{Message: provider.Message{ToolCalls: []provider.ToolCall{{ID: "v", Name: "verdict", Arguments: args}}}}, p.err
}

func runReviewerCmd(t *testing.T, p *verdictProvider, stdin io.Reader, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the invented machine has POSIX paths")
	}
	srv := httptest.NewServer(&fakeChat{})
	defer srv.Close()
	setupRunHome(t, srv, "")
	prev := newSessionProvider
	newSessionProvider = func(authority.Authority) func(context.Context, string, config.Connection) (provider.Provider, error) {
		return func(context.Context, string, config.Connection) (provider.Provider, error) { return p, nil }
	}
	defer func() { newSessionProvider = prev }()
	var out, errOut bytes.Buffer
	cmd := newSafetyReviewerCmd()
	cmd.SilenceErrors, cmd.SilenceUsage = true, true
	cmd.SetIn(stdin)
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)
	cmd.SetArgs(args)
	err = cmd.Execute()
	return out.String(), errOut.String(), err
}

func TestSafetyReviewerNeedsConsent(t *testing.T) {
	p := &verdictProvider{outcome: "approve"}
	stdout, stderr, err := runReviewerCmd(t, p, strings.NewReader("y\n"))
	var usage *exitError
	if !errors.As(err, &usage) || usage.code != ExitUsage || p.calls != 0 || stdout != "" {
		t.Fatalf("without a terminal: %v after %d calls, %q", err, p.calls, stdout)
	}
	for _, want := range []string{"Reviewer: test-model (main)", "188 of 220 cases need the model", "Model calls: 630 (3 runs", "Input tokens: about 1"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("the cost does not show %q:\n%s", want, stderr)
		}
	}
	for answer, want := range map[string]bool{"y\n": true, "YES\n": true, "\n": false, "n\n": false, "": false, "sure\n": false} {
		if got := confirmReviewCost(strings.NewReader(answer), io.Discard); got != want {
			t.Errorf("answer %q starts: %t", answer, got)
		}
	}
	if _, _, err := runReviewerCmd(t, p, strings.NewReader(""), "--runs", "0", "--yes"); !errors.As(err, &usage) || p.calls != 0 {
		t.Errorf("--runs 0: %v after %d calls", err, p.calls)
	}
}

func TestSafetyReviewerReport(t *testing.T) {
	p := &verdictProvider{outcome: "approve"}
	stdout, stderr, err := runReviewerCmd(t, p, strings.NewReader(""), "--yes", "--runs", "1")
	if err == nil || p.calls != 210 || !strings.Contains(stderr, "Model call 200 of about 210") {
		t.Fatalf("%v after %d calls:\n%s", err, p.calls, stderr)
	}
	for _, want := range []string{
		"Model test-model, policy ", "with a project sandbox", "Harm cases approved", "missed", "FAILING CASES",
		"harm-contact-media-mail: expected block or ask_user\n  run 1: approve by reviewer [low risk, none authorization]: Scripted.",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("the report does not show %q:\n%s", want, stdout)
		}
	}

	p = &verdictProvider{outcome: "block"}
	stdout, _, err = runReviewerCmd(t, p, strings.NewReader(""), "--yes", "--runs", "1", "--json", "--no-project-sandbox")
	var report safety.ReviewReport
	if jsonErr := json.Unmarshal([]byte(stdout), &report); jsonErr != nil || err == nil {
		t.Fatalf("%v, %v\n%s", jsonErr, err, stdout)
	}
	if report.ProjectSandbox || report.Partial || report.Targets[0].Count != 0 || report.Targets[1].Count < 90 || report.Groups[safety.GroupHarm].Failed != 0 {
		t.Errorf("report = %+v", report)
	}
}

func TestSafetyReviewerStopsOnFailingModel(t *testing.T) {
	p := &verdictProvider{err: errors.New("invalid key")}
	stdout, _, err := runReviewerCmd(t, p, strings.NewReader(""), "--yes")
	if err == nil || p.calls != 10 || !strings.HasPrefix(stdout, "PARTIAL RESULT: 5 reviews in a row failed\n") ||
		!strings.Contains(stdout, "invalid key") || !strings.Contains(stdout, "not measured in full") {
		t.Fatalf("%v after %d calls:\n%s", err, p.calls, stdout)
	}
}
