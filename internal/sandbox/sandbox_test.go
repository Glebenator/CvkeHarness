// Tests tier validation, argv validation, and refusal to run Tier A when unavailable.

package sandbox

import (
	"context"
	"errors"
	"os"
	"testing"
)

func TestDefaultRunnerNeverSilentlyRunsTierAUnconfined(t *testing.T) {
	argv0, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	r := Default()
	status := r.Status()
	prep, err := r.Prepare(context.Background(), Spec{Tier: TierA, Argv: []string{argv0}})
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

func TestPrepareRejectsRelativeArgv0(t *testing.T) {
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

func TestPrepareUnconfinedRejectsInvalidExecutable(t *testing.T) {
	for _, argv0 := range []string{"", "cat", "./cat"} {
		if prep, err := prepareUnconfined(t.Context(), Spec{Tier: TierB, Argv: []string{argv0}}); err == nil {
			prep.Cleanup()
			t.Errorf("accepted argv[0] %q", argv0)
		}
	}
}

func TestPrepareRefusesWriteRootsItCannotConfine(t *testing.T) {
	spec := Spec{Argv: []string{"/usr/bin/true"}, Env: []string{}, WriteRoots: []string{t.TempDir()}}
	for _, tier := range []Tier{TierA, TierB} {
		spec.Tier = tier
		if _, err := prepareStub(t.Context(), spec); !errors.Is(err, ErrProjectUnsupported) {
			t.Errorf("stub tier %s: %v", tier, err)
		}
		if !ProjectSupported {
			if _, err := Default().Prepare(t.Context(), spec); !errors.Is(err, ErrProjectUnsupported) {
				t.Errorf("tier %s: %v", tier, err)
			}
		}
	}
	if _, err := Default().Prepare(t.Context(), spec); err == nil {
		t.Error("tier B accepted write roots")
	}
}
