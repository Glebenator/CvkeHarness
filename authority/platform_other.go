//go:build !linux

// Supplies platform fallbacks for process hardening and journald delivery.

package authority

import (
	"context"
	"os"
)

func HardenProcess() error { return nil }

func writeJournal(context.Context, string, AuditEvent) error { return os.ErrNotExist }
