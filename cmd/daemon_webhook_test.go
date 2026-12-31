// Tests webhook draining, delivery failure counts, and retry idempotency.

package cmd

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/scheduler"
)

func TestWebhookDrainsAndCountsUndeliveredEvents(t *testing.T) {
	for _, slow := range []bool{false, true} {
		name := "drain"
		if slow {
			name = "deadline"
		}
		t.Run(name, func(t *testing.T) {
			setupCmdHome(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			db, store, err := openJobs(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			cfg := config.DefaultConfig()
			auth, err := jobAuthority(ctx, db, cfg)
			if err != nil {
				t.Fatal(err)
			}
			var received atomic.Int32
			started := make(chan struct{}, 3)
			done := make(chan struct{})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				received.Add(1)
				started <- struct{}{}
				if slow {
					select {
					case <-r.Context().Done():
					case <-done:
					}
					return
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			defer server.Close()
			defer close(done)
			webhook := newDaemonWebhook(&config.WebhookConfig{URL: server.URL}, auth, store, func(msg string) { t.Error(msg) })
			if slow {
				webhook.drainTimeout = 100 * time.Millisecond
			}
			notify, stop := webhook.start(ctx)
			defer stop()
			for range 3 {
				notify(scheduler.TripwireNotification(time.Now()))
			}
			select {
			case <-started:
			case <-time.After(5 * time.Second):
				t.Fatal("webhook delivery did not start")
			}
			cancel()
			stop()
			status, err := store.Status(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if slow {
				if got := status.WebhookFailure; got == nil || got.Count != 3 {
					t.Fatalf("undelivered count = %+v, want 3", got)
				}
			} else if received.Load() != 3 || status.WebhookFailure != nil {
				t.Fatalf("received %d with failures %+v", received.Load(), status.WebhookFailure)
			}
		})
	}
}

func TestWebhookRetryReusesIdempotencyKey(t *testing.T) {
	keys := make(chan string, 3)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		keys <- r.Header.Get("Idempotency-Key")
		if len(keys) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	webhook := newDaemonWebhook(&config.WebhookConfig{URL: srv.URL}, nil, nil, nil)
	event := scheduler.TripwireNotification(time.Now())
	if err := webhook.send(t.Context(), event); err != nil {
		t.Fatal(err)
	}
	if err := webhook.send(t.Context(), event); err != nil {
		t.Fatal(err)
	}
	if len(keys) != 3 {
		t.Fatalf("got %d requests, want 3", len(keys))
	}
	first, retry, next := <-keys, <-keys, <-keys
	if first == "" || retry != first || next == first || next == "" {
		t.Fatalf("keys = %q, %q, %q", first, retry, next)
	}
}
