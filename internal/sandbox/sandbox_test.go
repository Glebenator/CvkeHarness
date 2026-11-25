package sandbox

import (
	"context"
	"errors"
	"os"
	"runtime"
	"testing"
)

func TestDefaultRunnerNeverSilentlyRunsTierAUnconfined(t *testing.T) {
	r := Default()
	status := r.Status()
	prep, err := r.Prepare(context.Background(), Spec{Tier: TierA, Argv: []string{"/bin/true"}})
	if prep != nil {
		tmp := prep.TempDir
		prep.Cleanup()
		if tmp != "" {
			if _, statErr := os.Stat(tmp); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("Cleanup left TempDir %q: %v", tmp, statErr)
			}
		}
	}
	if !status.Available && !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unavailable sandbox prepared tier A: err=%v", err)
	}
}

func TestPrepareRejectsUnknownTierAndEmptyArgv(t *testing.T) {
	r := Default()
	if _, err := r.Prepare(context.Background(), Spec{Tier: "C", Argv: []string{"/bin/true"}}); err == nil {
		t.Fatal("unknown tier accepted")
	}
	if _, err := r.Prepare(context.Background(), Spec{Tier: TierB}); err == nil {
		t.Fatal("empty argv accepted")
	}
}

// The Spec contract says Argv[0] is absolute; a relative name would be
// resolved against the child's PATH, which may contain ".".
func TestPrepareRejectsRelativeArgv0(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "windows" {
		t.Skip("enforced by the darwin and windows runners")
	}
	r := Default()
	for _, tier := range []Tier{TierA, TierB} {
		for _, argv0 := range []string{"cat", "./cat", `bin\cat.exe`} {
			prep, err := r.Prepare(context.Background(), Spec{Tier: tier, Argv: []string{argv0}, Env: []string{"PATH=."}})
			if prep != nil {
				prep.Cleanup()
			}
			if err == nil {
				t.Fatalf("tier %s accepted relative argv[0] %q", tier, argv0)
			}
			if errors.Is(err, ErrUnavailable) {
				t.Fatalf("tier %s returned ErrUnavailable before rejecting %q", tier, argv0)
			}
		}
	}
}
