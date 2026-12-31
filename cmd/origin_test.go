// Tests that each way into a session labels its prompts with where they came from.

package cmd

import (
	"context"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/glebenator/cvkeharness/agent"
	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/provider"
	"github.com/glebenator/cvkeharness/scheduler"
)

type originProvider struct{ seen *[]agent.Origin }

func (originProvider) Name() string { return "origins" }

func (p originProvider) Chat(ctx context.Context, _ provider.Request, _ func(provider.Event)) (provider.Response, error) {
	*p.seen = append(*p.seen, agent.OriginFrom(ctx))
	return provider.Response{Message: provider.Message{Role: provider.RoleAssistant, Content: "ok"}, FinishReason: "stop"}, nil
}

func TestPromptOrigins(t *testing.T) {
	srv := httptest.NewServer(&fakeChat{})
	defer srv.Close()
	home, work := setupRunHome(t, srv, "")
	var seen []agent.Origin
	prev := newSessionProvider
	newSessionProvider = func(authority.Authority) func(context.Context, string, config.Connection) (provider.Provider, error) {
		return func(context.Context, string, config.Connection) (provider.Provider, error) {
			return originProvider{&seen}, nil
		}
	}
	t.Cleanup(func() { newSessionProvider = prev })
	expect := func(name string, want ...agent.Origin) {
		t.Helper()
		if !slices.Equal(seen, want) {
			t.Errorf("%s: origins %v, want %v", name, seen, want)
		}
		seen = nil
	}

	task := filepath.Join(home, "task.txt")
	if err := os.WriteFile(task, []byte("from a file"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, stdin string
		args        []string
		want        agent.Origin
	}{
		{"argument", "ignored", []string{"run", "--workdir", work, "hello"}, agent.OriginTyped},
		{"file", "", []string{"run", "--workdir", work, "--file", task}, agent.OriginPiped},
		{"stdin", "from a pipe", []string{"run", "--workdir", work}, agent.OriginPiped},
	} {
		if code, _, stderr := runWithStdin(t, c.stdin, c.args...); code != ExitOK {
			t.Fatalf("%s: exit %d: %s", c.name, code, stderr)
		}
		expect(c.name, c.want)
	}

	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	s, err := openAgentSession(t.Context(), cfg, sessionOptions{workDir: work, broker: approval.NewDeferredBroker()})
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	if err := runREPL(t.Context(), s, strings.NewReader("one\ntwo\n/exit\n"), io.Discard, nil, newRenderer(io.Discard, io.Discard), 5); err != nil {
		t.Fatal(err)
	}
	expect("interactive session", agent.OriginTyped, agent.OriginTyped)
	if _, err := (tuiTurns{s}).Run(agent.WithOrigin(t.Context(), agent.OriginTyped), "hello"); err != nil {
		t.Fatal(err)
	}
	expect("terminal UI", agent.OriginTyped)
	if _, err := (tuiTurns{s}).Run(t.Context(), "hello"); err != nil {
		t.Fatal(err)
	}
	expect("terminal UI, fixed message", agent.OriginPiped)

	db, store, err := openJobs(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	run, err := newDaemonRunner(db, store, work, nil)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := jobAuthority(t.Context(), db, cfg)
	if err != nil {
		t.Fatal(err)
	}
	job, err := store.CreatePinnedProbe(t.Context(), scheduler.Definitions{Name: "Origin", Schedule: "every 1h", Prompt: "check"},
		[]string{"file_read"}, nil, auth)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RunNow(t.Context(), job.ID); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if err := store.Serve(ctx, func(ctx context.Context, claim scheduler.Claim) (scheduler.Result, error) {
		defer cancel()
		return run(ctx, claim)
	}, scheduler.WorkerOptions{}); err != nil {
		t.Fatal(err)
	}
	expect("scheduled job", agent.OriginScheduled)
}
