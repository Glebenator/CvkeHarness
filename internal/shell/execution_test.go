package shell

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/glebenator/cvkeharness/internal/proc"
	"github.com/glebenator/cvkeharness/internal/secrets"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

func policyWith(t *testing.T, overrides map[string]string) sp.EffectivePolicy {
	t.Helper()
	s := sp.DefaultSelection()
	for k, v := range overrides {
		if err := s.SetOverride(k, v); err != nil {
			t.Fatal(err)
		}
	}
	p, err := sp.Resolve(s)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestConfinedStagesAreLocal(t *testing.T) {
	e, runner := executionEngine(t, "printf", "cat")
	x, err := e.Preflight("printf 'a\\n' | cat")
	if err != nil || !x.Confined() {
		t.Fatalf("%+v %v", x.Assessment(), err)
	}
	if _, err := x.Run(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	if len(runner.specs) != 2 {
		t.Fatalf("specs: %+v", runner.specs)
	}
	for _, spec := range runner.specs {
		if !spec.Local {
			t.Fatalf("confined read stage without Spec.Local: %+v", spec)
		}
	}
}

func TestRunApprovalGate(t *testing.T) {
	e, _ := executionEngine(t, "printf")
	cmd := "printf a; printf b"
	x, err := e.Preflight(cmd)
	if err != nil || !x.NeedsApproval() {
		t.Fatalf("%+v %v", x.Assessment(), err)
	}
	if _, err := x.Run(t.Context(), nil); !errors.Is(err, ErrApprovalRequired) {
		t.Fatalf("no approver: %v", err)
	}
	refuse := func(context.Context, [32]byte) (bool, error) { return false, nil }
	if _, err := x.Run(t.Context(), refuse); !errors.Is(err, ErrApprovalRequired) {
		t.Fatalf("refusing approver: %v", err)
	}
	broken := func(context.Context, [32]byte) (bool, error) { return false, errors.New("store offline") }
	if _, err := x.Run(t.Context(), broken); !errors.Is(err, ErrApprovalRequired) {
		t.Fatalf("failing approver: %v", err)
	}
	var calls atomic.Int32
	counting := func(_ context.Context, d [32]byte) (bool, error) {
		calls.Add(1)
		return d == x.Digest(), nil
	}
	out, err := x.Run(t.Context(), counting)
	if err != nil || !strings.HasSuffix(out.Text, "ab") || calls.Load() != 1 {
		t.Fatalf("approved run: %+v %v calls=%d", out, err, calls.Load())
	}
	if _, err := x.Run(t.Context(), counting); !errors.Is(err, ErrAlreadyRun) {
		t.Fatalf("second run of a spent execution: %v", err)
	}

	// An auto-allowed execution never consults the approver.
	y, err := e.Preflight("printf ok")
	if err != nil || y.NeedsApproval() {
		t.Fatal(err)
	}
	calls.Store(0)
	if _, err := y.Run(t.Context(), counting); err != nil || calls.Load() != 0 {
		t.Fatalf("auto run consulted approver: %v calls=%d", err, calls.Load())
	}
	if _, err := y.Run(t.Context(), nil); !errors.Is(err, ErrAlreadyRun) {
		t.Fatalf("auto execution ran twice: %v", err)
	}
}

func TestPolicyAskForReadsNeedsApproval(t *testing.T) {
	e, _ := executionEngine(t, "ls")
	e.Policy = policyWith(t, map[string]string{sp.SettingReadCommands: "ask"})
	x, err := e.Preflight("ls")
	if err != nil || !x.Confined() || !x.NeedsApproval() {
		t.Fatalf("ask for reads: %+v %v", x.Assessment(), err)
	}
	if _, err := x.Run(t.Context(), nil); !errors.Is(err, ErrApprovalRequired) {
		t.Fatalf("ask ran without approval: %v", err)
	}
}

func TestApprovedShellDialect(t *testing.T) {
	e, _ := executionEngine(t, "printf")
	sh, err := proc.Resolve("/bin/sh")
	if err != nil {
		t.Skip(err)
	}
	x, err := e.Preflight("printf a; printf b")
	if err != nil || x.Interpreter() != sh.RealPath {
		t.Fatalf("POSIX command interpreter %q, want %q: %v", x.Interpreter(), sh.RealPath, err)
	}
	if out, err := x.Run(t.Context(), approveOnce(x.Digest())); err != nil || !strings.HasSuffix(out.Text, "ab") {
		t.Fatalf("POSIX run: %+v %v", out, err)
	}
	for _, cmd := range []string{"ls |& cat", "x=AB; printf '%s' ${x,,}"} {
		x, err := e.Preflight(cmd)
		if runtime.GOOS == "darwin" {
			if !errors.Is(err, ErrDialect) || !strings.Contains(err.Error(), "3.2") {
				t.Fatalf("%q on macOS: %v", cmd, err)
			}
			continue
		}
		if errors.Is(err, ErrDialect) {
			continue // no system-owned Bash on this host
		}
		if err != nil || filepath.Base(x.Interpreter()) != "bash" {
			t.Fatalf("%q: interpreter %q: %v", cmd, x.Interpreter(), err)
		}
		argv := x.stages[0].Argv
		if !strings.HasPrefix(argv[len(argv)-1], bashGuard) || !strings.HasSuffix(argv[len(argv)-1], cmd) {
			t.Fatalf("%q: argv %q", cmd, argv)
		}
	}
}

func TestOutputOverLimitKeepsMaskedPrefix(t *testing.T) {
	e, _ := executionEngine(t, "cat", "head", "printf")
	e.Policy = policyWith(t, map[string]string{sp.SettingMaxOutputBytes: "8192"})
	var file strings.Builder
	for i := 0; file.Len() < 16<<10; i++ {
		fmt.Fprintf(&file, "line %05d %s\n", i, strings.Repeat("x", 40))
	}
	if err := os.WriteFile(filepath.Join(e.Options.Dir, "big"), []byte(file.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	x, err := e.Preflight("cat big")
	if err != nil {
		t.Fatal(err)
	}
	out, err := x.Run(t.Context(), nil)
	if err != nil || !out.Truncated || len(out.Text) > 8192 || !strings.Contains(out.Text, "line 00000 ") ||
		strings.Contains(out.Text, "exceeded capture limit") || !strings.Contains(out.Text, "bytes omitted") {
		t.Fatalf("over-limit output: len=%d truncated=%v err=%v\n%s", len(out.Text), out.Truncated, err, out.Text)
	}
	body := strings.TrimSuffix(out.Text[strings.Index(out.Text, "\n")+1:], "\n")
	lines := strings.Split(body, "\n")
	for _, l := range lines[:len(lines)-1] {
		if !strings.HasPrefix(l, "line ") || len(l) != len("line 00000 ")+40 {
			t.Fatalf("partial line kept: %q", l)
		}
	}
	shown := len(lines) - 1
	want := fmt.Sprintf("%d bytes omitted", file.Len()-shown*(len("line 00000 ")+41))
	if !strings.Contains(lines[len(lines)-1], want) {
		t.Fatalf("note %q, want %q", lines[len(lines)-1], want)
	}
}

func TestClipStreamSecretBoundaries(t *testing.T) {
	// Masking (which sees the whole capture) is not relied on for a block
	// it does not recognise: once clipping cuts off the END line, the open
	// block goes.
	pem := "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUfakefakefakefakefakefakefakefakewCgYIKoZIzj0EAwIw\nEjEQMA4GA1UEAwwHZXhhbXBsZTAeFw0yNjAxMDEwMDAwMDBaFw0yNzAxMDEwMDAwMDBa\n-----END CERTIFICATE-----\n"
	prefix := strings.Repeat("ok\n", 10)
	shown, omitted := clipStream([]byte(prefix+pem), int64(len(prefix+pem)), false, len(prefix)+60)
	if shown != prefix || strings.Contains(shown, "BEGIN") || omitted <= 0 {
		t.Fatalf("open PEM block kept: %q (omitted %d)", shown, omitted)
	}
	// A capture cut mid-line drops the partial last line before masking.
	key := "registered-fixture-77Qz31aa"
	secrets.RegisterLiteral(key)
	data := prefix + "token " + key[:12]
	shown, omitted = clipStream([]byte(data), int64(len(data))+500, true, 1<<20)
	if shown != prefix || omitted != int64(len(data)-len(prefix))+500 {
		t.Fatalf("partial capture line: %q (omitted %d)", shown, omitted)
	}
	// Within the limit nothing is dropped and secrets are masked.
	shown, omitted = clipStream([]byte("a "+key+"\n"), int64(len(key)+3), false, 1<<20)
	if strings.Contains(shown, key) || omitted != 0 {
		t.Fatalf("masking: %q %d", shown, omitted)
	}
}

func TestPipelineStageStatusesReported(t *testing.T) {
	e, _ := executionEngine(t, "cat")
	x, err := e.Preflight("cat missing | cat")
	if err != nil {
		t.Fatal(err)
	}
	out, err := x.Run(t.Context(), nil)
	if err != nil || out.ExitCode != 0 || len(out.StageExitCodes) != 2 || out.StageExitCodes[0] == 0 ||
		!strings.HasPrefix(out.Text, fmt.Sprintf("Exit status 0 (pipeline stage statuses: %d, 0)\n", out.StageExitCodes[0])) {
		t.Fatalf("%+v %v", out, err)
	}
}

func TestOutputAnnotatesPostExitProblems(t *testing.T) {
	x := &Execution{mode: confined, assessment: Assessment{Host: "localhost"}}
	r := &proc.Result{
		Stdout: []byte("done\n"), StdoutTotal: 5,
		Stages: []proc.Stage{
			{ExitCode: 0, Cleanup: errors.New("proc: kill process group 7: operation not permitted")},
			{ExitCode: -1, Signal: "broken pipe"},
			{ExitCode: -1, Signal: "segmentation fault"},
		},
	}
	out := x.output(r, 4096, 0)
	if !strings.Contains(out.Text, "done\n") || !strings.Contains(out.Text, "stage 1: process group cleanup") ||
		!strings.Contains(out.Text, "[stage 3 was killed by signal: segmentation fault]") ||
		strings.Contains(out.Text, "broken pipe") || out.Truncated || out.ExitCode != -1 {
		t.Fatalf("%+v", out)
	}
}
