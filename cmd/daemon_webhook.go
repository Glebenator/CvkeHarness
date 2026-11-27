package cmd

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/httputil"
	"github.com/glebenator/cvkeharness/scheduler"
)

type daemonWebhook struct {
	cfg          *config.WebhookConfig
	auth         authority.Authority
	store        *scheduler.Store
	client       *httputil.Client
	report       func(string)
	drainTimeout time.Duration
}

func newDaemonWebhook(cfg *config.WebhookConfig, auth authority.Authority, store *scheduler.Store, report func(string)) *daemonWebhook {
	return &daemonWebhook{cfg: cfg, auth: auth, store: store, report: report, drainTimeout: 2 * time.Second, client: httputil.New(httputil.Options{
		Timeout: time.Second, Retry: httputil.RetryPolicy{MaxAttempts: 2, BaseDelay: 100 * time.Millisecond,
			MaxDelay: 200 * time.Millisecond, MaxRetryAfter: 200 * time.Millisecond},
	})}
}

func (w *daemonWebhook) send(ctx context.Context, event scheduler.Notification) error {
	// Include secret resolution (which can invoke a configured helper) in
	// the same deadline as request creation and bounded delivery.
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	body, err := json.Marshal(event)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(httputil.WithReplaySafe(ctx, true), http.MethodPost, w.cfg.URL, bytes.NewReader(body))
	if err != nil {
		return errors.New("cannot construct webhook request")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", rand.Text())
	if !w.cfg.SecretRef.IsZero() {
		secret, err := w.auth.ResolveSecret(ctx, string(w.cfg.SecretRef))
		if err != nil {
			return errors.New("cannot resolve webhook signature secret")
		}
		mac := hmac.New(sha256.New, []byte(secret))
		_, _ = mac.Write(body)
		req.Header.Set("X-Cvkeharness-Signature", fmt.Sprintf("sha256=%x", mac.Sum(nil)))
	}
	res, err := w.client.Do(req)
	if err != nil {
		return errors.New("webhook delivery failed")
	}
	_ = res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return fmt.Errorf("webhook returned HTTP %d", res.StatusCode)
	}
	return nil
}

func (w *daemonWebhook) deliver(ctx context.Context, event scheduler.Notification) {
	if w.cfg != nil {
		if err := w.send(ctx, event); err != nil {
			w.failed(ctx, event, err.Error())
		}
	}
}

func (w *daemonWebhook) failed(ctx context.Context, event scheduler.Notification, reason string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	if err := w.store.RecordWebhookFailure(ctx); err != nil {
		w.report("could not record webhook delivery failure in daemon status")
	}
	if err := w.auth.Audit(ctx, authority.AuditEvent{Kind: authority.AuditWebhookFailed, Target: event.JobID(), Reason: reason}); err != nil {
		w.report("could not audit webhook delivery failure")
	}
}

func (w *daemonWebhook) start(ctx context.Context) (func(scheduler.Notification), func()) {
	if w.cfg == nil {
		return nil, func() {}
	}
	// The scheduler stops emitting before calling stop. Keep delivery
	// alive through its shutdown grace and give the queue a bounded drain.
	ctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	queue := make(chan scheduler.Notification, 32)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for event := range queue {
			err := ctx.Err()
			if err == nil {
				err = w.send(ctx, event)
			}
			if err == nil {
				continue
			}
			if ctx.Err() == nil {
				w.failed(ctx, event, err.Error())
				continue
			}
			logCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
			if err := w.store.RecordWebhookFailures(logCtx, 1+len(queue)); err != nil {
				w.report("could not record undelivered webhook events in daemon status")
			}
			stop()
			return
		}
	}()
	var mu sync.Mutex
	stopped := false
	notify := func(event scheduler.Notification) {
		mu.Lock()
		reason := "webhook sender stopped"
		if !stopped {
			select {
			case queue <- event:
				mu.Unlock()
				return
			default:
				reason = "webhook delivery queue full"
			}
		}
		mu.Unlock()
		w.failed(ctx, event, reason)
	}
	return notify, func() {
		mu.Lock()
		if !stopped {
			stopped = true
			close(queue)
		}
		mu.Unlock()
		timer := time.AfterFunc(w.drainTimeout, cancel)
		defer timer.Stop()
		<-done
		cancel()
	}
}
