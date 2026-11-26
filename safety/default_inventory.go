package safety

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/sandbox"
	"github.com/glebenator/cvkeharness/memory"
	"github.com/glebenator/cvkeharness/recovery"
	"github.com/glebenator/cvkeharness/state"
	"github.com/glebenator/cvkeharness/tools"
)

// InventoryRun reports the default tool contracts in one feature configuration.
type InventoryRun struct {
	TavilyEnabled bool `json:"tavily_enabled"`
	Report
}

// DefaultInventory checks the real default registry with and without the web
// tools. All authority state and paths are ephemeral and no tool is run.
func DefaultInventory(ctx context.Context) ([]InventoryRun, error) {
	var runs []InventoryRun
	err := visitDefaultRegistries(ctx, false, func(enabled bool, reg *tools.Registry, runner *inventoryRunner) {
		report := InventoryRegistry(reg)
		if runner.prepares != 0 {
			report.Failures = append(report.Failures, "inventory attempted to prepare a subprocess")
		}
		runs = append(runs, InventoryRun{TavilyEnabled: enabled, Report: report})
	})
	if err != nil {
		return nil, err
	}
	return runs, nil
}

func visitDefaultRegistries(ctx context.Context, unattended bool, visit func(bool, *tools.Registry, *inventoryRunner)) error {
	root, err := os.MkdirTemp("", "cvkeharness-inventory-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(root)
	home, work := filepath.Join(root, "home"), filepath.Join(root, "work")
	for _, dir := range []string{home, work} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			return err
		}
	}

	store, err := state.Open(filepath.Join(root, "state.db"))
	if err != nil {
		return err
	}
	defer store.Close()
	cfg := config.DefaultConfig()
	policy, err := cfg.EffectiveSecurity()
	if err != nil {
		return err
	}
	const tavilyRef config.SecretRef = "env://CVKE_INVENTORY_TAVILY_KEY"
	auth, err := authority.New(ctx, store, authority.Options{
		Policy: policy,
		ResolveSecret: func(_ context.Context, ref string) (string, error) {
			if ref != string(tavilyRef) {
				return "", errors.New("inventory: unexpected secret reference")
			}
			return "cvke-inventory-fake-tavily-key", nil
		},
	})
	if err != nil {
		return err
	}

	var engine *recovery.Engine
	if recovery.Supported() {
		engine, err = recovery.New(ctx, store, recovery.Options{Roots: []string{work}, Policy: policy.Hash})
		if err != nil {
			return err
		}
	}
	mem, err := memory.New(ctx, store, auth, memory.Options{})
	if err != nil {
		return err
	}
	for _, enabled := range []bool{false, true} {
		snapshot := cfg.Clone()
		if enabled {
			snapshot.Tools.TavilyAPIKey = tavilyRef
		}
		runner := &inventoryRunner{}
		reg, err := tools.NewDefaultRegistry(ctx, tools.DefaultsConfig{
			Config: snapshot, Authority: auth, Sandbox: runner, Unattended: unattended,
			Home: home, WorkDir: work, LogDir: work, Principal: "inventory", Recovery: engine,
			Memory: tools.MemoryToolsConfig{Store: mem, SessionID: "inventory", Target: memory.TargetRef{ID: "inventory", Environment: "lab"}},
		})
		if err != nil {
			return fmt.Errorf("build default registry (Tavily enabled=%t): %w", enabled, err)
		}
		visit(enabled, reg, runner)
	}
	return nil
}

type inventoryRunner struct{ prepares int }

func (*inventoryRunner) Status() sandbox.Status {
	return sandbox.Status{Available: true, Mechanism: "inventory fixture"}
}

func (r *inventoryRunner) Prepare(context.Context, sandbox.Spec) (*sandbox.Prepared, error) {
	r.prepares++
	return nil, errors.New("inventory must never prepare commands")
}
