//go:build unix

// Tests daemon approval requests through the CLI on a Unix pseudo-terminal.

package cmd

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/scheduler"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
	"github.com/glebenator/cvkeharness/tools"
)

type queuedTestTool struct{ executions *atomic.Int32 }

func (queuedTestTool) Name() string            { return "queued_fixture" }
func (queuedTestTool) Description() string     { return "Change test state" }
func (queuedTestTool) Schema() json.RawMessage { return json.RawMessage(`{"type":"object"}`) }
func (queuedTestTool) Effects(json.RawMessage) ([]sp.Effect, error) {
	return []sp.Effect{{Setting: sp.SettingFileOverwrite, Target: "fixture.txt"}}, nil
}
func (queuedTestTool) Review(context.Context, json.RawMessage) (approval.EffectCard, error) {
	return approval.EffectCard{Summary: "Change fixture.txt", Reversibility: approval.Reversible}, nil
}
func (tool queuedTestTool) Run(context.Context, json.RawMessage) (tools.Result, error) {
	tool.executions.Add(1)
	return tools.Result{Output: "changed"}, nil
}

func TestDaemonApprovalThroughCLIOnPTY(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "text/event-stream")
		if lastToolContent(req) != "" {
			_, _ = io.WriteString(w, sseText("Fixture updated."))
			return
		}
		_, _ = io.WriteString(w, sseToolCall("a", "queued_fixture", `{}`))
	}))
	defer srv.Close()
	_, work := setupRunHome(t, srv, "")
	var executions atomic.Int32
	prev := newRegistry
	newRegistry = func(_ context.Context, cfg tools.DefaultsConfig) (*tools.Registry, error) {
		if !cfg.Unattended || cfg.Config.EffectiveSandboxMode(true) != "required" {
			t.Error("scheduled session was not sandbox-required and unattended")
		}
		reg := tools.NewRegistry()
		return reg, reg.Register(queuedTestTool{&executions})
	}
	defer func() { newRegistry = prev }()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	db, s, err := openJobs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	cfg, err := loadJobConfig()
	if err != nil {
		t.Fatal(err)
	}
	auth, err := jobAuthority(ctx, db, cfg)
	if err != nil {
		t.Fatal(err)
	}
	j, err := s.CreatePinnedProbe(ctx, scheduler.Definitions{Name: "Fixture", Schedule: "at 2000-01-01T00:00:00Z", Prompt: "Change fixture.txt"},
		[]string{"queued_fixture"}, nil, auth)
	if err != nil {
		t.Fatal(err)
	}
	run, err := newDaemonRunner(db, s, work, nil)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- s.Serve(ctx, run, scheduler.WorkerOptions{Poll: 10 * time.Millisecond, ShutdownGrace: time.Second})
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	wait := func(status scheduler.RunStatus) scheduler.Run {
		t.Helper()
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		for {
			runs, err := s.Runs(ctx, j.ID, 3)
			if err != nil {
				t.Fatalf("wait for %s: %v", status, err)
			}
			if len(runs) == 1 && runs[0].Status == status {
				return runs[0]
			}
			if len(runs) > 0 && runs[0].Status == scheduler.Failed {
				t.Fatalf("worker failed: %+v", runs[0])
			}
			select {
			case <-ticker.C:
			case <-ctx.Done():
				t.Fatalf("waiting for %s, last runs: %+v", status, runs)
			}
		}
	}
	first := wait(scheduler.WaitingApproval)
	if executions.Load() != 0 {
		t.Fatal("tool ran before approval")
	}
	pending, err := s.Pending(ctx)
	if err != nil || len(pending) != 1 {
		t.Fatalf("pending: %+v, %v", pending, err)
	}
	term := startREPL(t, "jobs", "approve", pending[0].Request.ID)
	term.waitFor("Press [a] to approve once", 1)
	term.send("a")
	if code := term.exitCode(); code != 0 {
		t.Fatalf("approve exited %d: %s", code, term.output())
	}
	result := wait(scheduler.Succeeded)
	if result.ID != first.ID || !strings.Contains(result.Summary, "Fixture updated") || executions.Load() != 1 {
		t.Fatalf("unexpected replay result: %+v, executions=%d", result, executions.Load())
	}
	var grants, consumed int
	if err := db.QueryRow(ctx, `SELECT count(*),sum(consumed) FROM authority_grants`).Scan(&grants, &consumed); err != nil || grants != 1 || consumed != 1 {
		t.Fatalf("grants %d, consumed %d, error %v", grants, consumed, err)
	}
}
