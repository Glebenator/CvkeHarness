//go:build windows

package sandbox

import (
	"context"
	"errors"
	"testing"

	"github.com/glebenator/cvkeharness/internal/proc"
)

func TestWindowsStubStatusAndPrepare(t *testing.T) {
	r := Default()
	st := r.Status()
	if st.Available {
		t.Fatal("Windows stub reported Available=true, want false")
	}
	if st.Mechanism != "none" {
		t.Fatalf("Mechanism = %q, want %q", st.Mechanism, "none")
	}
	if st.Reason == "" {
		t.Fatal("expected non-empty Reason explaining UNCONFINED status")
	}

	// Tier A must refuse with ErrUnavailable.
	if _, err := r.Prepare(context.Background(), Spec{
		Tier: TierA,
		Argv: []string{`C:\Windows\System32\cmd.exe`, "/c", "echo", "hi"},
	}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Tier A Prepare err = %v, want ErrUnavailable", err)
	}

	// Tier B must prepare an unconfined command that runs through internal/proc.
	env, err := proc.Env(proc.TierB, proc.EnvOptions{})
	if err != nil {
		t.Fatalf("proc.Env: %v", err)
	}
	defer env.Cleanup()

	cmdPath, err := proc.LookPath("cmd")
	if err != nil {
		t.Fatalf("proc.LookPath(cmd): %v", err)
	}
	prep, err := r.Prepare(context.Background(), Spec{
		Tier: TierB,
		Argv: []string{cmdPath, "/c", "echo", "tier-b-ok"},
		Env:  env.Vars,
	})
	if err != nil {
		t.Fatalf("Tier B Prepare failed: %v", err)
	}
	defer prep.Cleanup()

	if prep.TempDir != "" {
		t.Fatalf("Tier B TempDir = %q, want empty", prep.TempDir)
	}
	res, err := proc.Run(context.Background(), proc.Options{Tier: proc.TierB}, prep.Cmd)
	if err != nil {
		t.Fatalf("proc.Run Tier B: %v", err)
	}
	if res.ExitCode() != 0 {
		t.Fatalf("Tier B exit code = %d, stderr=%q", res.ExitCode(), res.Stderr)
	}
}
