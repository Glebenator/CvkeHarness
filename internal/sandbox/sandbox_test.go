package sandbox

import (
	"context"
	"errors"
	"testing"
)

func TestDefaultRunnerNeverSilentlyRunsTierAUnconfined(t *testing.T) {
	r := Default()
	status := r.Status()
	_, err := r.Prepare(context.Background(), Spec{Tier: TierA, Argv: []string{"/bin/true"}})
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
