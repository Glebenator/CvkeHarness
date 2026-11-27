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

	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/internal/termui"
)

// Audit event kinds accepted by Authority.Audit.
const (
	AuditGrantMinted   = "grant.minted"
	AuditGrantConsumed = "grant.consumed"
	// AuditGrantTamper records a grant row that failed MAC verification or
	// an authentic row restored after it was spent. It carries the row id.
	AuditGrantTamper = "grant.tamper"
	// AuditGrantRevoked records a minted grant retired unconsumed (see
	// Authority.RevokeGrant).
	AuditGrantRevoked    = "grant.revoked"
	AuditApprovalDecided = "approval.decided"
	AuditPolicyLoaded    = "policy.loaded"
	AuditPolicyTripwire  = "policy.tripwire"
	AuditWebhookFailed   = "notification.webhook_failed"
	AuditToolDenied      = "tool.denied"
	// AuditRecoveryOutcome records the journaled status a recovery
	// mutation (apply, recover, confirm, fleet dispatch) ended in, from the
	// agent tool or the operator CLI. Target carries the operation or batch
	// id and Decision the status (committed, recovered, outcome_unknown,
	// recovery_failed, ...), so the audit trail does not depend on the
	// recovery journal in the same database it describes.
	AuditRecoveryOutcome = "recovery.outcome"
	// AuditSystemCronOutcome records an applied, aborted, or failed crontab mutation.
	AuditSystemCronOutcome = "systemcron.outcome"
	// AuditToolCrashed records a tool whose Run panicked: its outcome on
	// the host is unknown.
	AuditToolCrashed    = "tool.crashed"
	AuditToolUnapproved = "tool.ran_unapproved"
)

const (
	auditFile = "audit.jsonl"
	// maxAuditField bounds each text field after masking so one oversized
	// value cannot exceed the journal datagram limit.
	maxAuditField  = 4 << 10
	auditTruncated = "...[truncated]"
	// automaticAuditTimeout bounds the post-commit grant events, which run
	// detached from the caller's cancellation.
	automaticAuditTimeout = 2 * time.Second
)

// AuditFailureReporter is implemented by the Authority that New returns.
// The automatic grant.minted, grant.consumed and grant.tamper events are
// written after the database commit and cannot fail the grant operation,
// so a delivery failure of both journald and the JSONL fallback is counted
// here instead. Callers such as doctor or a daemon health check can type
// assert to this interface. Explicit Audit calls return their error and are
// not counted.
type AuditFailureReporter interface {
	// AuditFailures returns how many automatic audit events were lost and
	// the most recent delivery error, or 0 and nil.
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

// auditAutomatic emits a post-commit event that must survive the caller
// cancelling its context once the grant operation has committed.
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

	// Any journal failure (absent or stale socket, permissions, message
	// size, timeout) falls back to the JSONL file so the event is kept.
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
	// Mask both before and after neutralization because masking can match
	// multiline credentials and control sequences can split a credential.
	// Cap last: truncation only removes already-masked text.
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
	file, err := openPrivate(path, appendAudit)
	if err != nil {
		return err
	}
	_, err = file.Write(append(record, '\n'))
	return errors.Join(err, file.Close())
}
