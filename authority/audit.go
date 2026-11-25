package authority

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/internal/termui"
)

// Audit event kinds accepted by Authority.Audit.
const (
	AuditGrantMinted     = "grant.minted"
	AuditGrantConsumed   = "grant.consumed"
	AuditApprovalDecided = "approval.decided"
	AuditPolicyLoaded    = "policy.loaded"
	AuditToolDenied      = "tool.denied"
)

const auditFile = "audit.jsonl"

func (a *localAuthority) Audit(ctx context.Context, event AuditEvent) error {
	switch event.Kind {
	case AuditGrantMinted, AuditGrantConsumed, AuditApprovalDecided, AuditPolicyLoaded, AuditToolDenied:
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

	err := writeJournal(ctx, a.journalSocket, event)
	if errors.Is(err, os.ErrNotExist) {
		err = appendJSONL(filepath.Join(a.stateDir, auditFile), event)
	}
	if err != nil {
		return fmt.Errorf("authority: write audit event: %w", err)
	}
	return nil
}

func auditText(s string) string {
	// Mask both before and after neutralization because masking can match
	// multiline credentials and control sequences can split a credential.
	return secrets.Mask(termui.SanitizeLine(secrets.Mask(s)))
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
