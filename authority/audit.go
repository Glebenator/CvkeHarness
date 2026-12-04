// Writes audit events and records failures to persist automatic audit entries.

package authority

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/glebenator/cvkeharness/internal/privfile"
	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/internal/termui"
)

const (
	AuditGrantMinted       = "grant.minted"
	AuditGrantConsumed     = "grant.consumed"
	AuditGrantTamper       = "grant.tamper"
	AuditGrantRevoked      = "grant.revoked"
	AuditApprovalDecided   = "approval.decided"
	AuditPolicyLoaded      = "policy.loaded"
	AuditPolicyTripwire    = "policy.tripwire"
	AuditWebhookFailed     = "notification.webhook_failed"
	AuditToolDenied        = "tool.denied"
	AuditRecoveryOutcome   = "recovery.outcome"
	AuditSystemCronOutcome = "systemcron.outcome"
	AuditToolCrashed       = "tool.crashed"
	AuditToolUnapproved    = "tool.ran_unapproved"
)

const (
	auditFile             = "audit.jsonl"
	maxAuditField         = 4 << 10
	auditTruncated        = "...[truncated]"
	automaticAuditTimeout = 2 * time.Second
)

type AuditFailureReporter interface {
	AuditFailures() (count uint64, last error)
}

type auditFailures struct {
	mu    sync.Mutex
	count uint64
	last  error
}

func (a *localAuthority) AuditFailures() (uint64, error) {
	a.auditFailures.mu.Lock()
	defer a.auditFailures.mu.Unlock()
	return a.auditFailures.count, a.auditFailures.last
}

func (a *localAuthority) auditAutomatic(ctx context.Context, events ...AuditEvent) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), automaticAuditTimeout)
	defer cancel()
	for _, event := range events {
		if err := a.Audit(ctx, event); err != nil {
			a.auditFailures.mu.Lock()
			a.auditFailures.count++
			a.auditFailures.last = err
			a.auditFailures.mu.Unlock()
		}
	}
}

func (a *localAuthority) Audit(ctx context.Context, event AuditEvent) error {
	switch event.Kind {
	case AuditGrantMinted, AuditGrantConsumed, AuditGrantTamper, AuditGrantRevoked, AuditApprovalDecided,
		AuditPolicyLoaded, AuditToolDenied, AuditToolCrashed, AuditRecoveryOutcome, AuditSystemCronOutcome,
		AuditPolicyTripwire, AuditWebhookFailed, AuditToolUnapproved:
	default:
		return errors.New("authority: unknown audit event kind")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if event.Time.IsZero() {
		event.Time = a.now()
	}
	event.Time = event.Time.UTC()
	event.Kind = auditText(event.Kind)
	event.ActionKind = auditText(event.ActionKind)
	event.Target = auditText(event.Target)
	event.Decision = auditText(event.Decision)
	event.Reason = auditText(event.Reason)
	event.GrantID = auditText(event.GrantID)
	event.Tier = auditText(event.Tier)
	event.Channel = auditText(event.Channel)

	journalErr := os.ErrNotExist
	if a.journalSocket != "" {
		journalErr = writeJournal(ctx, a.journalSocket, event)
		if journalErr == nil {
			return nil
		}
	}
	err := appendJSONL(filepath.Join(a.stateDir, auditFile), event)
	if err == nil {
		return nil
	}
	if !errors.Is(journalErr, os.ErrNotExist) {
		err = errors.Join(fmt.Errorf("journal: %w", journalErr), fmt.Errorf("fallback: %w", err))
	}
	return fmt.Errorf("authority: write audit event: %w", err)
}

func auditText(s string) string {
	return capAuditText(secrets.Mask(termui.SanitizeLine(secrets.Mask(s))))
}

func capAuditText(s string) string {
	if len(s) <= maxAuditField {
		return s
	}
	cut := maxAuditField - len(auditTruncated)
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + auditTruncated
}

func appendJSONL(path string, event AuditEvent) error {
	record, err := json.Marshal(event)
	if err != nil {
		return err
	}
	file, err := privfile.Open(path, privfile.Append)
	if err != nil {
		return err
	}
	_, err = file.Write(append(record, '\n'))
	return errors.Join(err, file.Close())
}
