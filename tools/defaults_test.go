package tools

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/state"
)

func TestNewDefaultRegistry(t *testing.T) {
	home := t.TempDir()
	if real, err := filepath.EvalSymlinks(home); err == nil {
		home = real
	}
	t.Setenv("CVKE_TEST_TAVILY", "tvly-test-key-0123456789")
	cfg := config.DefaultConfig()
	policy, err := cfg.EffectiveSecurity()
	if err != nil {
		t.Fatal(err)
	}
	store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	auth, err := authority.New(t.Context(), store, authority.Options{Policy: policy, ResolveSecret: cfg.SecretResolver().ResolveSecret})
	if err != nil {
		t.Fatal(err)
	}
	build := func() []string {
		reg, err := NewDefaultRegistry(t.Context(), DefaultsConfig{
			Config: cfg, Authority: auth, Sandbox: shellTestRunner{}, Home: home, WorkDir: home, Principal: "operator",
		})
		if err != nil {
			t.Fatal(err)
		}
		return reg.Names()
	}
	base := []string{"file_read", "file_search", "log_inspect", "service_inspect", "shell"}
	if got := build(); !slices.Equal(got, base) {
		t.Fatalf("without a Tavily key: %v", got)
	}
	cfg.Tools.TavilyAPIKey = "env://CVKE_TEST_TAVILY"
	if got := build(); !slices.Equal(got, append(base, "web_fetch", "web_search")) {
		t.Fatalf("with a Tavily key: %v", got)
	}
	cfg.Tools.TavilyAPIKey = "env://CVKE_TEST_TAVILY_UNSET"
	if _, err := NewDefaultRegistry(t.Context(), DefaultsConfig{Config: cfg, Authority: auth, Home: home, WorkDir: home}); err == nil {
		t.Fatal("unresolvable Tavily key accepted")
	}
	if _, err := NewDefaultRegistry(t.Context(), DefaultsConfig{Config: cfg}); err == nil {
		t.Fatal("missing Authority accepted")
	}
}
