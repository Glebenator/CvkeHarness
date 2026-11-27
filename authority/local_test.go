// Tests secret resolution through the local authority.

package authority

import (
	"context"
	"errors"
	"testing"

	"github.com/glebenator/cvkeharness/internal/secrets"
)

func TestResolveSecret(t *testing.T) {
	const ref, value = "testref://token", "test-masking-literal-1729"
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	resolverErr := errors.New("resolver unavailable")
	a := testAuthority(t, testStore(t), Options{
		ResolveSecret: func(got context.Context, name string) (string, error) {
			if got != ctx {
				t.Error("resolver did not receive caller context")
			}
			if name != ref {
				return value, resolverErr
			}
			return value, nil
		},
	})
	if got, err := a.ResolveSecret(ctx, ref); err != nil || got != value {
		t.Fatalf("ResolveSecret returned error %v or wrong value", err)
	}
	if secrets.Mask(value) != "REDACTED" {
		t.Fatal("resolved secret was not registered with the masker")
	}
	if got, err := a.ResolveSecret(ctx, "other"); !errors.Is(err, resolverErr) || got != "" {
		t.Fatalf("ResolveSecret failure returned error %v or nonempty value", err)
	}
}
